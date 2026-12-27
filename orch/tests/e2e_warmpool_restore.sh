#!/usr/bin/env bash
# tests/e2e_warmpool_restore.sh — validate restore-from-golden warm-pool refill
# with per-clone disk isolation, on a Linux+KVM host (c8i). Run as root.
#
#   sudo bash tests/e2e_warmpool_restore.sh
set -uo pipefail

ORCH_ROOT="${ORCH_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
VMM_ROOT="${VMM_ROOT:-$ORCH_ROOT/../vmm}"
TARITD_HOME="${TARITD_HOME:-$HOME/.taritd}"
TARIT="${TARIT:-$ORCH_ROOT/target/debug/taritd}"
BASE_ROOTFS="${BASE_ROOTFS:-${TARIT_ROOTFS:-/tmp/vsock-rootfs.ext4}}"
ROOTFS=/tmp/warmpool-base.ext4
CONFIG="${CONFIG:-$TARITD_HOME/warmpool.toml}"
LOG=/tmp/taritd-warmpool.log

export TARIT_API_KEY="warm-e2e-key"
export TARIT_LISTEN="127.0.0.1:8080"
export TARIT_VMM_BIN="${TARIT_VMM_BIN:-$VMM_ROOT/target/debug/vmm}"
export TARIT_KERNEL="${TARIT_KERNEL:-/tmp/vmlinux.microvm}"
export TARIT_ROOTFS="$ROOTFS"
# The shared host base is always immutable through per-VM CoW. Keep the guest
# root writable so the isolation assertions below exercise each private layer.
export TARIT_ROOTFS_READONLY="0"
export TARIT_ENABLE_NET="0"
export TARIT_MAX_VMS="8"
export TARIT_SOCKET_DIR="${TARIT_SOCKET_DIR:-$TARITD_HOME/sockets}"
export TARIT_DB="${TARIT_DB:-$TARITD_HOME/fleet.db}"
export TARIT_CONFIG="$CONFIG"
export TARIT_BASE_URL="http://127.0.0.1:8080"
export RUST_LOG="info"

TARGET=2
CLASS='2vcpu'    # placeholder; real label computed below
PASS=1
mkdir -p "$TARIT_SOCKET_DIR"
rm -f "$TARIT_DB" "$LOG"
for p in $(pgrep -f 'target/debug/taritd' 2>/dev/null) $(pgrep -f 'vmm serve' 2>/dev/null); do kill "$p" 2>/dev/null || true; done
sleep 1

echo "=== bake read-only agent base rootfs ==="
make -C "$VMM_ROOT/guest/agent" >/dev/null 2>&1 || true
[ -x "$VMM_ROOT/guest/agent/vmm-agent" ] || { echo "FAIL: no vmm-agent"; exit 1; }
cp -f "$BASE_ROOTFS" "$ROOTFS"; e2fsck -fy "$ROOTFS" >/dev/null 2>&1 || true
sh "$VMM_ROOT/guest/agent/bake-agent.sh" "$ROOTFS" "$VMM_ROOT/guest/agent/vmm-agent" >/dev/null
# a shared read-only base must be journal-clean
e2fsck -fy "$ROOTFS" >/dev/null 2>&1 || true

cat > "$CONFIG" <<TOML
[warm_pool]
enabled = true
replenish_concurrency = 2

[[warm_pool.class]]
vcpus = 1
memory_mib = 512
target = $TARGET
restore = true
rootfs = "$ROOTFS"
TOML
LABEL_PREFIX="1vcpu_512mib_"

echo "=== taritd serve (restore warm pool) ==="
"$TARIT" serve >"$LOG" 2>&1 &
SP=$!
sleep 4
cleanup() { kill "$SP" 2>/dev/null || true; sleep 1; }
trap cleanup EXIT

echo "=== wait for warm pool to fill via restore (target=$TARGET) ==="
filled=0
for i in $(seq 1 90); do
  depth=$("$TARIT" metrics 2>/dev/null | awk -v prefix="$LABEL_PREFIX" \
    '$1 ~ ("^taritd_warm_pool_depth\\{class=\"" prefix) { print $2; exit }')
  echo "  [$i] warm_pool_depth{${LABEL_PREFIX}*}=${depth:-0}"
  if [ "${depth:-0}" -ge "$TARGET" ]; then filled=1; break; fi
  sleep 2
done
[ "$filled" = 1 ] || { echo "FAIL: warm pool did not fill; log:"; grep -iE 'golden|restore|warm|error|panic' "$LOG" | tail -20; PASS=0; }

echo "=== create 2 VMs (served from warm restored clones) ==="
A=$("$TARIT" --json vm create --vcpus 1 --memory-mib 512 | python3 -c 'import sys,json;print(json.load(sys.stdin).get("id",""))')
B=$("$TARIT" --json vm create --vcpus 1 --memory-mib 512 | python3 -c 'import sys,json;print(json.load(sys.stdin).get("id",""))')
echo "  A=$A  B=$B"
[ -n "$A" ] && [ -n "$B" ] || { echo "FAIL: create"; PASS=0; }
sleep 3

echo "=== isolation: write in A, assert absent in B (and vice versa) ==="
"$TARIT" exec "$A" "sh -c 'echo VM_A_DATA > /root/iso; sync; cat /root/iso'"
B_SEES_A=$("$TARIT" exec "$B" "sh -c 'cat /root/iso 2>&1'")
echo "  B reads /root/iso (want: absent): $B_SEES_A"
"$TARIT" exec "$B" "sh -c 'echo VM_B_DATA > /root/iso; sync'" >/dev/null
A_SEES=$("$TARIT" exec "$A" "sh -c 'cat /root/iso'")
echo "  A reads /root/iso (want: VM_A_DATA): $A_SEES"

echo "$B_SEES_A" | grep -q VM_A_DATA && { echo "FAIL: B saw A's write (NOT isolated)"; PASS=0; }
echo "$A_SEES"   | grep -q VM_A_DATA || { echo "FAIL: A lost its own data"; PASS=0; }
echo "$A_SEES"   | grep -q VM_B_DATA && { echo "FAIL: A saw B's write (NOT isolated)"; PASS=0; }

"$TARIT" vm delete "$A" >/dev/null 2>&1 || true
"$TARIT" vm delete "$B" >/dev/null 2>&1 || true

echo ""
echo "=== base image unchanged (read-only shared base) ==="
BASE_MD5=$(md5sum "$ROOTFS" | awk '{print $1}')
echo "  base md5=$BASE_MD5"

# A class with require_post_fork_hook pools a clone only after the guest's hook
# succeeded. The prewarm command puts the hook into the golden, or makes sure
# that there is none, so each clone starts that way. If it cannot, there is no
# golden and the case fails. The golden is not restored and never runs the hook.
HOOK=/usr/libexec/tarit/post-fork
metric() {
  "$TARIT" metrics 2>/dev/null | awk -v prefix="$1{class=\"$LABEL_PREFIX" \
    'index($1, prefix) == 1 { print $2; exit }'
}
CLASS_EXTRA=
start_with_hook() { # $1: line of the hook script; empty for no hook
  kill "$SP" 2>/dev/null; wait "$SP" 2>/dev/null
  LOG_START=$(($(wc -l < "$LOG") + 1))
  local prewarm="rm -f $HOOK && test ! -e $HOOK && test ! -L $HOOK"
  [ -z "$1" ] || prewarm="mkdir -p ${HOOK%/*} && printf '#!/bin/sh\\n%s\\n' '$1' > $HOOK && chmod 0755 $HOOK && test -x $HOOK"
  cat > "$CONFIG" <<TOML
[warm_pool]
enabled = true
learn_classes = 0

[[warm_pool.class]]
vcpus = 1
memory_mib = 512
target = 1
rootfs = "$ROOTFS"
require_post_fork_hook = true
$CLASS_EXTRA
prewarm = '''
$prewarm
'''
TOML
  "$TARIT" serve >>"$LOG" 2>&1 &
  SP=$!
}
logged() { # every argument on one line that this taritd logged
  local lines word
  lines=$(tail -n "+$LOG_START" "$LOG")
  for word in "$@"; do lines=$(grep -aF -- "$word" <<<"$lines"); done
  [ -n "$lines" ]
}
wait_for() { # $1: metric, $2: least value, $3: seconds
  local value
  for _ in $(seq 1 "$3"); do
    value=$(metric "$1")
    [ "${value:-0}" -ge "$2" ] && return 0
    sleep 1
  done
  return 1
}
create() { # sets VM and STARTED
  local answer
  answer=$("$TARIT" --json vm create --vcpus 1 --memory-mib 512)
  VM=$(python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])' <<<"$answer")
  STARTED=$(python3 -c 'import sys,json;print(json.load(sys.stdin)["startup_path"])' <<<"$answer")
}
fail() { echo "FAIL: $*"; PASS=0; }

for hook in "" "exit 1" "sleep 600"; do
  echo ""
  echo "=== class requires the hook; hook: '${hook:-missing}' ==="
  start_with_hook "$hook"
  wait_for taritd_warm_pool_restore_failures_total 1 75 || fail "no failed restore was counted"
  logged "warm golden snapshot created" || fail "the golden was not made as the case needs it"
  # "userspace" is the step of the repair that runs the hook.
  logged "warm restore spawn failed" "clone repair failed" "at stage userspace" \
    || fail "the restore did not fail in the hook"
  [ "$(metric taritd_warm_pool_depth)" = 0 ] || fail "a clone without its hook is in the pool"
  create
  [ "$STARTED" = cold ] || fail "the create was not booted cold: $STARTED"
  "$TARIT" vm delete "$VM" >/dev/null 2>&1 || true
done

echo ""
echo "=== an empty pool restores for a create; the hook fails from now on ==="
# No clone may have failed before this create, or it would boot cold without
# trying one. So the hook succeeds until a point in time, and the pool fills.
# With room for three VMs a refill, which leaves room for two, stops for good
# once one VM exists; only a create restores then.
FAILS_FROM=$(($(date +%s) + 60))
export TARIT_MAX_VMS=3
start_with_hook "[ \$(date +%s) -lt $FAILS_FROM ]"
wait_for taritd_warm_pool_depth 1 55 || fail "the pool did not fill while the hook succeeded"
create; FIRST=$VM
[ "$STARTED" = warm ] || fail "the create was not served from the pool: $STARTED"
while [ "$(date +%s)" -le "$((FAILS_FROM + 1))" ]; do sleep 1; done
[ "$(metric taritd_warm_pool_depth)" = 0 ] || fail "the pool was refilled"
[ "$(metric taritd_warm_pool_restore_failures_total)" = 0 ] || fail "a restore failed too early"
create
[ "$STARTED" = cold ] || fail "the create was not booted cold: $STARTED"
[ "$(metric taritd_warm_pool_restore_failures_total)" = 1 ] || fail "the create did not try one restore"
logged "on-demand warm restore failed" "clone repair failed" "at stage userspace" \
  || fail "the restore for the create did not fail in the hook"
"$TARIT" vm delete "$VM" >/dev/null 2>&1 || true
"$TARIT" vm delete "$FIRST" >/dev/null 2>&1 || true
export TARIT_MAX_VMS=8

echo ""
echo "=== class requires the hook; the hook succeeds ==="
start_with_hook ": > /run/pool-hook-ran"
wait_for taritd_warm_pool_depth 1 75 || fail "the pool did not fill"
create
[ "$STARTED" = warm ] || fail "the create was not served from the pool: $STARTED"
"$TARIT" exec "$VM" "test -e /run/pool-hook-ran && echo HOOK_RAN" | grep -q HOOK_RAN \
  || fail "the hook did not run in the pooled VM"
# The class says nothing about what its VMs become: without a hook, and on a
# node that requires none, this one still sleeps and wakes.
"$TARIT" exec "$VM" "rm -f $HOOK && test ! -e $HOOK && echo HOOK_GONE" | grep -q HOOK_GONE \
  || fail "the hook was not removed"
curl -fsS --max-time 120 -H "X-API-Key: $TARIT_API_KEY" -H 'Content-Type: application/json' -d '{}' \
  "$TARIT_BASE_URL/v1/vms/$VM/hibernate" | grep -q '"status":"hibernated"' \
  || fail "hibernate without a hook"
"$TARIT" exec "$VM" "test ! -e $HOOK && echo AWAKE" | grep -q AWAKE \
  || fail "wake without a hook"
"$TARIT" vm delete "$VM" >/dev/null 2>&1 || true

echo ""
echo "=== the hook hands a text to the create ==="
CLASS_EXTRA="handover = true"
SECRET="handed-over-$$"
start_with_hook "umask 077; echo \"\$TARIT_CLONE_ID\" > /run/tarit/handover; echo $SECRET-\$TARIT_CLONE_ID >> /run/tarit/handover"
wait_for taritd_warm_pool_depth 1 75 || fail "the pool did not fill"
ANSWER=$(curl -fsS --max-time 60 -H "X-API-Key: $TARIT_API_KEY" -H 'Content-Type: application/json' \
  -d '{"vcpus":1,"memory_mib":512}' "$TARIT_BASE_URL/v1/vms")
VM=$(python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])' <<<"$ANSWER")
GIVEN=$(python3 -c 'import sys,json;print(json.load(sys.stdin).get("handover"))' <<<"$ANSWER")
"$TARIT" exec "$VM" 'echo "ID=$(cat /run/tarit/clone-id)"; test ! -e /run/tarit/handover && echo REMOVED' >/tmp/warmpool-handover.txt
CLONE_ID=$(tr -d '\r' </tmp/warmpool-handover.txt | sed -n 's/^ID=\([0-9a-f]\{32\}\)$/\1/p')
[ -n "$CLONE_ID" ] && [ "$GIVEN" = "$SECRET-$CLONE_ID" ] || fail "the create did not get the text of its VM"
grep -q REMOVED /tmp/warmpool-handover.txt || fail "the file is still in the guest"
curl -fsS --max-time 10 -H "X-API-Key: $TARIT_API_KEY" "$TARIT_BASE_URL/v1/vms/$VM" | grep -q handover \
  && fail "the text is returned again"
"$TARIT" vm delete "$VM" >/dev/null 2>&1 || true
start_with_hook "true"
wait_for taritd_warm_pool_restore_failures_total 1 75 || fail "a missing text was accepted"
logged "warm restore spawn failed" "post-fork handover" || fail "the restore did not fail for the missing text"
[ "$(metric taritd_warm_pool_depth)" = 0 ] || fail "a clone without its text is in the pool"
grep -qaF -- "$GIVEN" "$LOG" "$TARIT_DB"* && fail "the text is in the log or the database"

echo ""
if [ "$PASS" = 1 ]; then echo "RESULT: WARMPOOL_RESTORE_PASS"; exit 0; else echo "RESULT: WARMPOOL_RESTORE_FAIL"; exit 1; fi
