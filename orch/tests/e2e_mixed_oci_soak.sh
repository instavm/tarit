#!/usr/bin/env bash
# Bounded real-KVM lifecycle soak across explicit kernel and OCI-rootfs cases.
set -Eeuo pipefail
umask 077

ROOT="${ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
STATE_GATE="${TARIT_STATE_GATE:-$ROOT/orch/tests/e2e_lifecycle_state_machine.sh}"
TARITD="${TARITD_BIN:-$ROOT/orch/target/release/taritd}"
VMM="${TARIT_VMM_BIN:-$ROOT/vmm/target/release/vmm}"
SOCKET_ROOT="${TARIT_TEST_SOCKET_ROOT:-${TMPDIR:-/tmp}}"
ROUNDS="${TARIT_SOAK_ROUNDS_PER_CASE:-1}"
STEPS="${TARIT_SOAK_STEPS:-40}"
SEEDS="${TARIT_SOAK_SEEDS:-7,202609,424242}"
MAX_SNAPSHOTS="${TARIT_SOAK_MAX_SNAPSHOTS:-8}"
CASES="${TARIT_SOAK_CASES:?set TARIT_SOAK_CASES to newline-separated name|kernel|rootfs entries}"
MIN_FREE_BYTES="${TARIT_SOAK_MIN_FREE_BYTES:-1073741824}"
CAPACITY_TOLERANCE_BYTES="${TARIT_SOAK_CAPACITY_TOLERANCE_BYTES:-134217728}"

for required in df findmnt pgrep python3 sync; do
  command -v "$required" >/dev/null || { echo "FAIL: missing $required" >&2; exit 1; }
done
[ "$(id -u)" -eq 0 ] || { echo "FAIL: mixed OCI soak must run as root" >&2; exit 1; }
[[ "$ROUNDS" =~ ^[1-9][0-9]*$ ]] || { echo "FAIL: invalid soak round count" >&2; exit 1; }
[[ "$STEPS" =~ ^[1-9][0-9]*$ ]] || { echo "FAIL: invalid soak step count" >&2; exit 1; }
[[ "$MAX_SNAPSHOTS" =~ ^[1-9][0-9]*$ ]] || { echo "FAIL: invalid snapshot limit" >&2; exit 1; }
[[ "$MIN_FREE_BYTES" =~ ^[0-9]+$ ]] || { echo "FAIL: invalid minimum free bytes" >&2; exit 1; }
[[ "$CAPACITY_TOLERANCE_BYTES" =~ ^[0-9]+$ ]] || { echo "FAIL: invalid capacity tolerance" >&2; exit 1; }
[ -x "$STATE_GATE" ] || { echo "FAIL: state gate is not executable: $STATE_GATE" >&2; exit 1; }
[ -x "$TARITD" ] || { echo "FAIL: taritd is not executable: $TARITD" >&2; exit 1; }
[ -x "$VMM" ] || { echo "FAIL: VMM is not executable: $VMM" >&2; exit 1; }
[ -c /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ] || {
  echo "FAIL: worker /dev/kvm is unavailable" >&2
  exit 1
}
grep -Eq '\b(vmx|svm)\b' /proc/cpuinfo || {
  echo "FAIL: worker nested virtualization is unavailable" >&2
  exit 1
}

LOG_DIR=$(mktemp -d "${TMPDIR:-/tmp}/tarit-mixed-soak.XXXXXX")
chmod 700 "$LOG_DIR"
KEEP_LOGS=0
cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    KEEP_LOGS=1
    echo "FAIL: retained soak logs at $LOG_DIR" >&2
  fi
  if [ "$KEEP_LOGS" -eq 0 ]; then
    find "$LOG_DIR" -depth -delete 2>/dev/null || true
  fi
  return "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

available_bytes() {
  df --output=avail -B1 "$SOCKET_ROOT" | tail -n 1 | tr -d ' '
}
trim_storage() {
  local mount_target
  sync -f "$SOCKET_ROOT" >/dev/null 2>&1 || true
  mount_target=$(findmnt -n -o TARGET -T "$SOCKET_ROOT" 2>/dev/null || true)
  if [ -n "$mount_target" ] && command -v fstrim >/dev/null 2>&1; then
    fstrim "$mount_target" >/dev/null 2>&1 || true
  fi
}
# PIDs of `vmm serve` processes whose argv contains $1, running the configured
# VMM or the private copy taritd stages in each jail (<jail>/vmm with the same
# SHA-256 as the configured binary; the rule lifecycle_state_machine.py uses).
vmm_serve_pids() {
  python3 - "$VMM" "${1:-}" <<'PY'
import hashlib
import os
import sys

vmm, needle = os.path.realpath(sys.argv[1]), sys.argv[2].encode()
with open(vmm, "rb") as f:
    want = hashlib.sha256(f.read()).digest()
for pid in filter(str.isdigit, os.listdir("/proc")):
    try:
        argv = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
        exe = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
        if len(argv) < 2 or argv[1] != b"serve" or needle not in b" ".join(argv):
            continue
        if exe != vmm:
            if os.path.basename(exe) != "vmm" or "/tarit-" not in exe:
                continue
            # /proc/<pid>/exe still reads a copy whose jail was removed.
            with open(f"/proc/{pid}/exe", "rb") as f:
                if hashlib.sha256(f.read()).digest() != want:
                    continue
    except OSError:
        continue
    print(pid)
PY
}
assert_no_test_runtime() {
  if [ -n "$(vmm_serve_pids)" ]; then
    echo "FAIL: soak round leaked the candidate VMM" >&2
    return 1
  fi
  if pgrep -f -- "^${TARITD//./\\.} serve" >/dev/null; then
    echo "FAIL: soak round leaked the candidate taritd" >&2
    return 1
  fi
  if findmnt -rn -o TARGET | grep -F '/tarit-sm.' >/dev/null; then
    echo "FAIL: soak round leaked a lifecycle mount" >&2
    return 1
  fi
}

IFS=',' read -r -a seed_values <<<"$SEEDS"
[ "${#seed_values[@]}" -gt 0 ] || { echo "FAIL: no soak seeds" >&2; exit 1; }
for seed in "${seed_values[@]}"; do
  [[ "$seed" =~ ^[0-9]+$ ]] || { echo "FAIL: invalid soak seed: $seed" >&2; exit 1; }
done

trim_storage
BASELINE_FREE=$(available_bytes)
[ "$BASELINE_FREE" -ge "$MIN_FREE_BYTES" ] || {
  echo "FAIL: only $BASELINE_FREE bytes free before soak" >&2
  exit 1
}

case_index=0
completed=0
while IFS='|' read -r name kernel rootfs; do
  [ -n "$name" ] || continue
  [[ "$name" =~ ^[a-zA-Z0-9._-]+$ ]] || { echo "FAIL: invalid case name: $name" >&2; exit 1; }
  [ -r "$kernel" ] || { echo "FAIL: unreadable kernel for $name: $kernel" >&2; exit 1; }
  [ -r "$rootfs" ] || { echo "FAIL: unreadable rootfs for $name: $rootfs" >&2; exit 1; }
  for round in $(seq 1 "$ROUNDS"); do
    seed=${seed_values[$((case_index % ${#seed_values[@]}))]}
    log="$LOG_DIR/${name}-round-${round}-seed-${seed}.log"
    echo "== soak case=$name round=$round seed=$seed steps=$STEPS =="
    env \
      TARITD_BIN="$TARITD" \
      TARIT_VMM_BIN="$VMM" \
      TARIT_KERNEL="$kernel" \
      TARIT_ROOTFS="$rootfs" \
      TARIT_TEST_SOCKET_ROOT="$SOCKET_ROOT" \
      TARIT_LIFECYCLE_SEEDS="$seed" \
      TARIT_LIFECYCLE_STEPS="$STEPS" \
      TARIT_LIFECYCLE_MAX_SNAPSHOTS="$MAX_SNAPSHOTS" \
      "$STATE_GATE" >"$log" 2>&1 || {
        tail -240 "$log" >&2
        exit 1
      }
    sentinel=$(grep -m1 "LIFECYCLE_STATE_MACHINE_PASS .*seeds=$seed steps_per_seed=$STEPS" "$log" || true)
    [ -n "$sentinel" ] || {
      echo "FAIL: $name round $round did not emit its pass sentinel" >&2
      tail -80 "$log" >&2
      exit 1
    }
    if [ "${TARIT_SOAK_TENANT_ISOLATION:-0}" = 1 ]; then
      tenant_log="$LOG_DIR/${name}-round-${round}-tenants.log"
      (
        set -e
        # A second gate owns its daemon, SQLite DB, socket tree and process group.
        # Its local_block files also belong to this round.
        tenant_images=$(mktemp -d "$SOCKET_ROOT/tarit-tenant-images.XXXXXX")
        trap 'find "$tenant_images" -depth -delete' EXIT
        secret=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
        export TARIT_SOAK_KEY_A="$secret-a" TARIT_SOAK_KEY_B="$secret-b"
        export TARIT_SOAK_SERVICE_KEY="$secret-service" TARIT_SOAK_SERVICE_NAMESPACE=soak-svc
        export TARIT_API_KEYS="$TARIT_SOAK_KEY_A:soak-a:user:2,$TARIT_SOAK_KEY_B:soak-b:user:2,$TARIT_SOAK_SERVICE_KEY:$TARIT_SOAK_SERVICE_NAMESPACE:service:2"
        export TARIT_SERVICE_SHELL_ACCESS=1 TARIT_IMAGES_DIR="$tenant_images"
        env TARITD_BIN="$TARITD" TARIT_VMM_BIN="$VMM" TARIT_KERNEL="$kernel" \
          TARIT_ROOTFS="$rootfs" TARIT_TEST_SOCKET_ROOT="$SOCKET_ROOT" \
          TARIT_LIFECYCLE_MAX_VMS=6 TARIT_LIFECYCLE_MAX_VCPUS=6 \
          TARIT_LIFECYCLE_MAX_MEMORY_MIB=1536 TARIT_LIFECYCLE_SEEDS="$seed" \
          TARIT_LIFECYCLE_STEPS="$STEPS" TARIT_LIFECYCLE_DRIVER_ARGS='' \
          TARIT_LIFECYCLE_DRIVER="$ROOT/orch/tests/soak_phases/tenant_isolation.py" \
          "$STATE_GATE"
        test -z "$(find "$tenant_images" -type f -print -quit)"
      ) >"$tenant_log" 2>&1
      grep -Fx "TENANT_ISOLATION_PASS seed=$seed steps=$STEPS" "$tenant_log"
    fi
    assert_no_test_runtime
    trim_storage
    current_free=$(available_bytes)
    [ "$current_free" -ge "$MIN_FREE_BYTES" ] || {
      echo "FAIL: only $current_free bytes free after $name round $round" >&2
      exit 1
    }
    consumed=$((BASELINE_FREE - current_free))
    if [ "$consumed" -gt "$CAPACITY_TOLERANCE_BYTES" ]; then
      echo "FAIL: $name round $round retained $consumed bytes after cleanup" >&2
      exit 1
    fi
    completed=$((completed + 1))
    case_index=$((case_index + 1))
    echo "   $sentinel free_bytes=$current_free"
  done
done <<<"$CASES"

[ "$completed" -gt 0 ] || { echo "FAIL: no soak cases ran" >&2; exit 1; }
if [ -n "${TARIT_SOAK_PHASES:-}" ]; then
  # Optional, off by default: time-bounded soak phases and host leak checks.
  # shellcheck source=orch/tests/soak_phases/mixed_soak_phases.sh
  . "$ROOT/orch/tests/soak_phases/mixed_soak_phases.sh"
fi
assert_no_test_runtime
echo "MIXED_OCI_SOAK_PASS rounds=$completed steps_per_round=$STEPS seeds=$SEEDS"
