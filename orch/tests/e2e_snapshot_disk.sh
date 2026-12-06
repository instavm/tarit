#!/usr/bin/env bash
# Prove that a snapshot owns its disk state and that each restore receives a
# separate writable upper. Requires Linux, KVM, root, and prepared guest assets.
set -euo pipefail

ROOT="${ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
TARITD="${TARITD_BIN:-$ROOT/orch/target/release/taritd}"
VMM="${TARIT_VMM_BIN:-$ROOT/vmm/target/release/vmm}"
KERNEL="${TARIT_KERNEL:-/tmp/vmlinux.microvm}"
ROOTFS="${TARIT_ROOTFS:-/tmp/vsock-rootfs.ext4}"
KEY="snapshot-disk-e2e-key"
PORT="${SNAPSHOT_DISK_E2E_PORT:-}"

for required in curl python3 setsid ps; do
  command -v "$required" >/dev/null || {
    echo "FAIL: required command '$required' is missing" >&2
    exit 1
  }
done
if [ -z "$PORT" ]; then
  PORT=$(python3 - <<'PY'
import socket
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    print(listener.getsockname()[1])
PY
)
fi
DIR=$(mktemp -d "${TMPDIR:-/tmp}/tarit-snapshot-disk-e2e.XXXXXX")
BASE_URL="http://127.0.0.1:$PORT"
mkdir -p "$DIR/sockets"

cleanup() {
  if [ -n "${TARITD_PGID:-}" ] && kill -0 -- "-$TARITD_PGID" 2>/dev/null; then
    kill -TERM -- "-$TARITD_PGID" 2>/dev/null || true
    for _ in $(seq 1 50); do
      kill -0 -- "-$TARITD_PGID" 2>/dev/null || break
      sleep 0.1
    done
    kill -KILL -- "-$TARITD_PGID" 2>/dev/null || true
  fi
  [ -z "${TARITD_PID:-}" ] || wait "$TARITD_PID" 2>/dev/null || true
  rm -rf -- "$DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

api() {
  curl -fsS --max-time 60 -H "X-API-Key: $KEY" "$@"
}

json_field() {
  python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"
}

snapshot_artifact_path() {
  # Resolve the public handle through this test's local store for file checks.
  python3 - "$DIR/fleet.db" "$1" <<'PY'
from pathlib import Path
import sqlite3
import sys

with sqlite3.connect(Path(sys.argv[1]).resolve().as_uri() + "?mode=ro", uri=True) as db:
    row = db.execute(
        "SELECT path FROM snapshots WHERE snapshot_id = ?", (sys.argv[2],)
    ).fetchone()
if row is None:
    raise SystemExit("FAIL: snapshot is missing from the local test database")
print(row[0])
PY
}

vm_overlay_path() {
  # Restore uppers use snapshot-specific names; the runtime record is canonical.
  python3 - "$DIR/fleet.db" "$1" <<'PY'
from pathlib import Path
import sqlite3
import sys

with sqlite3.connect(Path(sys.argv[1]).resolve().as_uri() + "?mode=ro", uri=True) as db:
    row = db.execute(
        "SELECT runtime_overlay_path FROM vms WHERE id = ?", (sys.argv[2],)
    ).fetchone()
if row is None or not row[0]:
    raise SystemExit("FAIL: VM has no recorded runtime overlay")
print(row[0])
PY
}

exec_json() {
  local vm_id=$1 command=$2
  api -H 'Content-Type: application/json' \
    -d "$(python3 -c 'import json,sys; print(json.dumps({"vm_id":sys.argv[1],"command":sys.argv[2],"timeout_ms":30000}))' "$vm_id" "$command")" \
    "$BASE_URL/v1/execute"
}

TARIT_API_KEY="$KEY" \
TARIT_LISTEN="127.0.0.1:$PORT" \
TARIT_RPC_ADDR="$BASE_URL" \
TARIT_ALLOW_INSECURE_PEER_HTTP=1 \
TARIT_VMM_BIN="$VMM" \
TARIT_KERNEL="$KERNEL" \
TARIT_ROOTFS="$ROOTFS" \
TARIT_ROOTFS_READONLY=0 \
TARIT_ENABLE_NET=0 \
TARIT_SOCKET_DIR="$DIR/sockets" \
TARIT_DB="$DIR/fleet.db" \
TARIT_CONFIG="$DIR/none.toml" \
TARIT_WARM_POOL=0 \
TARIT_MAX_VMS=4 \
TARIT_MAX_VCPUS=4 \
TARIT_MAX_MEMORY_MIB=2048 \
TARIT_REAP_ON_SHUTDOWN=true \
TARIT_PRODUCTION=0 \
RUST_LOG=taritd=info \
setsid "$TARITD" serve >"$DIR/taritd.log" 2>&1 &
TARITD_PID=$!
TARITD_PGID=$TARITD_PID

ready=0
for _ in $(seq 1 60); do
  if curl -fsS --max-time 1 "$BASE_URL/health" >/dev/null 2>&1; then
    ready=1
    break
  fi
  kill -0 "$TARITD_PID" 2>/dev/null || break
  sleep 0.25
done
if [ "$ready" -ne 1 ]; then
  echo "FAIL: taritd did not become healthy"
  tail -80 "$DIR/taritd.log"
  exit 1
fi
ACTUAL_PGID=$(ps -o pgid= -p "$TARITD_PID" | tr -d ' ')
[ "$ACTUAL_PGID" = "$TARITD_PGID" ] || {
  echo "FAIL: taritd did not start in its own process group"
  TARITD_PGID=
  exit 1
}

echo "== create source and checkpoint disk =="
SOURCE_JSON=$(api -H 'Content-Type: application/json' \
  -d '{"vcpus":1,"memory_mib":256}' "$BASE_URL/v1/vms")
SOURCE_ID=$(printf '%s' "$SOURCE_JSON" | json_field id)
SOURCE_OVERLAY=$(vm_overlay_path "$SOURCE_ID")
[ -f "$SOURCE_OVERLAY" ]
exec_json "$SOURCE_ID" "sh -c 'echo snapshot-checkpoint > /root/tarit-snapshot-state; sync'" |
  grep -q '"exit_code":0'

echo "== snapshot, mutate source, then delete it =="
SNAPSHOT_START_MS=$(python3 -c 'import time; print(time.monotonic_ns() // 1000000)')
SNAPSHOT_JSON=$(api -H 'Content-Type: application/json' -d '{"diff":false}' \
  "$BASE_URL/v1/vms/$SOURCE_ID/snapshot")
SNAPSHOT_END_MS=$(python3 -c 'import time; print(time.monotonic_ns() // 1000000)')
SNAPSHOT_CAPTURE_MS=$((SNAPSHOT_END_MS - SNAPSHOT_START_MS))
SNAPSHOT_ID=$(printf '%s' "$SNAPSHOT_JSON" | json_field snapshot_id)
SNAPSHOT_PATH=$(snapshot_artifact_path "$SNAPSHOT_ID")
[ -f "$SNAPSHOT_PATH" ]

echo "== damaged snapshot rejects restore and leaves the source usable =="
# This daemon and this snapshot belong to the disposable fixture. Flip one
# byte in its signed manifest without changing the file's size or identity.
# Never follow a link or mutate an artifact outside the fixture directory.
flip_fixture_manifest() {
  python3 - "$DIR" "$SNAPSHOT_PATH.integrity" <<'PYMANIFEST'
import os
import stat
import sys
from pathlib import Path

base = Path(sys.argv[1]).resolve(strict=True)
path = Path(sys.argv[2])
if base not in path.parent.resolve(strict=True).parents:
    raise SystemExit("refusing to modify manifest outside private test tree")
fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not st.st_size:
        raise SystemExit("expected a nonempty private regular manifest")
    original = os.pread(fd, 1, 0)
    if not original or os.pwrite(fd, bytes([original[0] ^ 1]), 0) != 1:
        raise SystemExit("failed to change fixture manifest")
    os.fsync(fd)
finally:
    os.close(fd)
PYMANIFEST
}
RETRY_ID=$(python3 -c 'import uuid; print(uuid.uuid4())')
RESTORE_BODY=$(python3 -c 'import json,sys; print(json.dumps({"snapshot_id":sys.argv[1],"id":sys.argv[2]}))' "$SNAPSHOT_ID" "$RETRY_ID")
flip_fixture_manifest
CORRUPT_STATUS=$(curl -sS --max-time 60 -o "$DIR/rejected.json" -w '%{http_code}' \
  -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d "$RESTORE_BODY" "$BASE_URL/v1/restore")
[ "$CORRUPT_STATUS" = 400 ] && grep -Fq 'snapshot integrity manifest authentication failed' "$DIR/rejected.json" || {
  echo "FAIL: corrupted manifest did not produce an integrity rejection (HTTP $CORRUPT_STATUS)"
  exit 1
}
[ "$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' -H "X-API-Key: $KEY" "$BASE_URL/v1/vms/$RETRY_ID")" = 404 ] || {
  echo "FAIL: rejected restore left a published VM"
  exit 1
}
exec_json "$SOURCE_ID" 'cat /root/tarit-snapshot-state' | python3 -c '
import json,sys
r=json.load(sys.stdin)
if r.get("exit_code") != 0 or r.get("stdout","").strip() != "snapshot-checkpoint":
    raise SystemExit("source lost checkpoint marker after rejected restore")
'
# Later in this same gate, restore again with the SAME id: this catches leaked
# claims that a read returning 404 alone cannot distinguish.
flip_fixture_manifest

exec_json "$SOURCE_ID" "sh -c 'echo post-snapshot-mutation > /root/tarit-snapshot-state; sync'" |
  grep -q '"exit_code":0'
api -X DELETE "$BASE_URL/v1/vms/$SOURCE_ID" >/dev/null
[ -f "$SNAPSHOT_PATH" ]
[ ! -e "$SOURCE_OVERLAY" ] || {
  echo "FAIL: source VM overlay survived deletion"
  exit 1
}

echo "== restore twice from the snapshot-owned disk artifact =="
RESTORE_A=$(api -H 'Content-Type: application/json' -d "$RESTORE_BODY" "$BASE_URL/v1/restore")
RESTORE_B=$(api -H 'Content-Type: application/json' \
  -d "$(python3 -c 'import json,sys; print(json.dumps({"snapshot_id":sys.argv[1]}))' "$SNAPSHOT_ID")" \
  "$BASE_URL/v1/restore")
A_ID=$(printf '%s' "$RESTORE_A" | json_field id)
B_ID=$(printf '%s' "$RESTORE_B" | json_field id)
[ "$A_ID" = "$RETRY_ID" ] && [ "$A_ID" != "$B_ID" ] || { echo "FAIL: wrong restored identities"; exit 1; }
A_OVERLAY=$(vm_overlay_path "$A_ID")
B_OVERLAY=$(vm_overlay_path "$B_ID")
for overlay in "$A_OVERLAY" "$B_OVERLAY"; do
  [ -f "$overlay" ] || {
    echo "FAIL: restored VM overlay is missing"
    exit 1
  }
done
[ "$A_OVERLAY" != "$B_OVERLAY" ] || {
  echo "FAIL: restored VMs shared a writable overlay"
  exit 1
}

exec_json "$A_ID" 'cat /root/tarit-snapshot-state' | grep -q 'snapshot-checkpoint'
exec_json "$B_ID" 'cat /root/tarit-snapshot-state' | grep -q 'snapshot-checkpoint'
exec_json "$A_ID" "sh -c 'echo restore-a-private > /root/tarit-snapshot-state; sync'" |
  grep -q '"exit_code":0'
exec_json "$A_ID" 'cat /root/tarit-snapshot-state' | grep -q 'restore-a-private'
B_STATE=$(exec_json "$B_ID" 'cat /root/tarit-snapshot-state')
if printf '%s' "$B_STATE" | grep -q 'restore-a-private'; then
  echo "FAIL: restored VMs shared writable disk state"
  exit 1
fi
printf '%s' "$B_STATE" | grep -q 'snapshot-checkpoint'

api -X DELETE "$BASE_URL/v1/vms/$A_ID" >/dev/null
api -X DELETE "$BASE_URL/v1/vms/$B_ID" >/dev/null
echo "RESULT: SNAPSHOT_DISK_PASS source=$SOURCE_ID restore_a=$A_ID restore_b=$B_ID snapshot_capture_ms=$SNAPSHOT_CAPTURE_MS"
