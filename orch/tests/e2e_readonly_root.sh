#!/usr/bin/env bash
# VMs with a read-only root (TARIT_ROOTFS_READONLY=1) get the node's resolvers
# (TARIT_GUEST_DNS) on every path that restores one: the warm pool, a fork and
# the wake from hibernation. The guest agent cannot write /etc/resolv.conf there
# and mounts a file over it.
#
#   sudo TARIT_KERNEL=... TARIT_ROOTFS=... bash tests/e2e_readonly_root.sh
#
# TARIT_ROOTFS needs the current guest agent and an /etc/resolv.conf.
# TARIT_TEST_UPLINK names the uplink when there is no default route.
set -uo pipefail

ROOT="${ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
TARITD_BIN="${TARITD_BIN:-$ROOT/orch/target/release/taritd}"
VMM_BIN="${TARIT_VMM_BIN:-$ROOT/vmm/target/release/vmm}"
KERNEL="${TARIT_KERNEL:?set TARIT_KERNEL to a KVM guest kernel}"
ROOTFS="${TARIT_ROOTFS:?set TARIT_ROOTFS to an agent-enabled ext4 rootfs}"
DIR="$(mktemp -d "${TARIT_TEST_SOCKET_ROOT:-${TMPDIR:-/tmp}}/ro.XXXXXX")"
URL="http://127.0.0.1:${TARIT_TEST_PORT:-18097}"
FAILED=0
DAEMON=

cleanup() {
  if [ -n "$DAEMON" ]; then
    kill "$DAEMON" 2>/dev/null
    wait "$DAEMON" 2>/dev/null
  fi
  rm -rf -- "$DIR"
}
trap cleanup EXIT

api() { curl -sS --max-time 60 -H 'X-API-Key: ro-key' -H 'content-type: application/json' "$@"; }
field() { python3 -c 'import json, sys; print(json.load(sys.stdin).get(sys.argv[1], ""))' "$1"; }
check() { # NAME GOT WANT
  if [ "$2" = "$3" ]; then
    echo "  ok   $1"
  else
    echo "  FAIL $1: got '$2', want '$3'"
    FAILED=1
  fi
}
guest() { # VM COMMAND
  api -d "$(python3 -c 'import json, sys; print(json.dumps({"vm_id": sys.argv[1], "command": sys.argv[2], "timeout_ms": 20000}))' "$1" "$2")" \
    "$URL/v1/execute" | field stdout
}
check_guest() { # NAME VM
  check "$1: the root is read-only" "$(guest "$2" 'touch /etc/probe 2>/dev/null && echo writable || echo read-only')" read-only
  check "$1: the guest has the node's resolvers" "$(guest "$2" 'cat /etc/resolv.conf')" $'nameserver 192.0.2.53\nnameserver 192.0.2.54'
  check "$1: other users can read them" "$(guest "$2" 'stat -L -c %a /etc/resolv.conf')" 644
  check "$1: one mount covers the file" "$(guest "$2" 'grep -c " /etc/resolv.conf " /proc/mounts')" 1
}

mkdir -p "$DIR/s"
cp --reflink=auto --sparse=always -- "$ROOTFS" "$DIR/rootfs.ext4"
cat >"$DIR/taritd.toml" <<'TOML'
[warm_pool]
enabled = true

[[warm_pool.class]]
vcpus = 1
memory_mib = 256
target = 1
hard_floor = 1
low_watermark = 1
TOML
env TARIT_API_KEY=ro-key "TARIT_LISTEN=${URL#http://}" "TARIT_VMM_BIN=$VMM_BIN" "TARIT_KERNEL=$KERNEL" \
  "TARIT_ROOTFS=$DIR/rootfs.ext4" TARIT_ROOTFS_READONLY=1 TARIT_GUEST_DNS=192.0.2.53,192.0.2.54 \
  TARIT_ENABLE_NET=1 ${TARIT_TEST_UPLINK:+"TARIT_UPLINK=$TARIT_TEST_UPLINK"} "TARIT_NET_STATE=$DIR/net.json" \
  "TARIT_SOCKET_DIR=$DIR/s" "TARIT_DB=$DIR/node.db" "TARIT_CONFIG=$DIR/taritd.toml" TARIT_MAX_VMS=8 \
  RUST_LOG=taritd=info "$TARITD_BIN" serve >"$DIR/log" 2>&1 &
DAEMON=$!

DEPTH=0
for _ in $(seq 150); do
  DEPTH="$(api "$URL/metrics" 2>/dev/null | awk '/^taritd_warm_pool_depth/ { depth += $2 } END { print depth + 0 }')"
  [ "$DEPTH" -ge 1 ] && break
  kill -0 "$DAEMON" 2>/dev/null || break
  sleep 0.2
done
check "the warm pool fills" "$([ "$DEPTH" -ge 1 ] && echo yes || echo no)" yes

CREATED="$(api -d '{"vcpus": 1, "memory_mib": 256}' "$URL/v1/vms")"
VM="$(field id <<<"$CREATED")"
check "a create takes a pooled VM" "$(field startup_path <<<"$CREATED")" warm
check_guest "pooled VM" "$VM"

FORK="$(api -d '{}' "$URL/v1/vms/$VM/fork" | tee "$DIR/fork.json" | python3 -c '
import json, sys
body = json.load(sys.stdin)
print(body.get("id") or (body.get("vm") or {}).get("id") or "")')"
check "the VM forks" "$([ -n "$FORK" ] && echo yes || head -c 200 "$DIR/fork.json")" yes
[ -n "$FORK" ] && check_guest "fork" "$FORK"

check "the VM hibernates" "$(api -o /dev/null -w '%{http_code}' -X POST "$URL/v1/vms/$VM/hibernate")" 200
check_guest "woken VM" "$VM"

for id in $VM $FORK; do
  check "delete" "$(api -o /dev/null -w '%{http_code}' -X DELETE "$URL/v1/vms/$id")" 204
done
check "taritd logged no failure" "$(grep -aE ' ERROR |resolv\.conf failed' "$DIR/log" | head -c 300)" ""

if [ "$FAILED" = 0 ]; then
  echo "RESULT: READONLY_ROOT_PASS"
else
  tail -20 "$DIR/log"
  echo "RESULT: READONLY_ROOT_FAIL"
  exit 1
fi
