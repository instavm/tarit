# shellcheck shell=bash
# Sourced by orch/tests/e2e_mixed_oci_soak.sh after its rounds, only when
# TARIT_SOAK_PHASES is set. Runs the listed soak phases (orch/tests/soak_phases)
# for a bounded time against one fresh taritd, started and removed by the
# lifecycle gate with the phase driver as TARIT_LIFECYCLE_DRIVER.
#
# Uses from the soak script: ROOT STATE_GATE TARITD VMM SOCKET_ROOT CASES SEEDS
# MAX_SNAPSHOTS MIN_FREE_BYTES CAPACITY_TOLERANCE_BYTES LOG_DIR BASELINE_FREE,
# and its assert_no_test_runtime, trim_storage and available_bytes.
#
# Settings:
#   TARIT_SOAK_PHASES            comma-separated phases, e.g. sandbox_ops
#   TARIT_SOAK_DURATION_SECS     how long to keep starting steps (3600)
#   TARIT_SOAK_PHASE_STEPS       steps of each phase per round (5)
#   TARIT_SOAK_SEEDS             seeds, one per round, round-robin (the soak's)
#   TARIT_SOAK_LEAK_CHECK_SECS   host leak check interval (600), and at the end
#   TARIT_SOAK_PHASE_CASE        case of TARIT_SOAK_CASES to boot (the first)
#   TARIT_SOAK_PHASE_MAX_VMS     taritd VM, vCPU (x1) and MiB (x256) limit (12)
#   TARIT_SOAK_GUEST_AGENT_BIN   agent installed in the staged rootfs; default
#                                vmm/guest/agent/vmm-agent. Empty: rootfs as is,
#                                and phases needing guest_agent are skipped.
#   TARIT_SOAK_PHASE_MODE        sequential (default): each phase alone for its
#                                share of the duration; together: interleaved
#   TARIT_SOAK_CAPABILITIES      extra capabilities, e.g. service_key
#   TARIT_SOAK_PHASE_ARGS        extra driver flags (python3 -m soak_phases --help)
# Networking is off under the lifecycle gate (TARIT_ENABLE_NET=0), so a phase
# that requires "net" is skipped with its reason printed.

phase_duration="${TARIT_SOAK_DURATION_SECS:-3600}"
phase_steps="${TARIT_SOAK_PHASE_STEPS:-5}"
phase_leak_secs="${TARIT_SOAK_LEAK_CHECK_SECS:-600}"
phase_max_vms="${TARIT_SOAK_PHASE_MAX_VMS:-12}"
phase_case="${TARIT_SOAK_PHASE_CASE:-}"
phase_agent="${TARIT_SOAK_GUEST_AGENT_BIN-$ROOT/vmm/guest/agent/vmm-agent}"
phase_caps="jail"
[[ "$TARIT_SOAK_PHASES" =~ ^[a-z0-9_,]+$ ]] || { echo "FAIL: invalid TARIT_SOAK_PHASES" >&2; exit 1; }
for value in "$phase_duration" "$phase_steps" "$phase_leak_secs" "$phase_max_vms"; do
  [[ "$value" =~ ^[1-9][0-9]*$ ]] || { echo "FAIL: invalid soak phase setting: $value" >&2; exit 1; }
done
if [ -n "${TARIT_SOAK_CAPABILITIES:-}" ]; then
  [[ "$TARIT_SOAK_CAPABILITIES" =~ ^[a-z0-9_,]+$ ]] || {
    echo "FAIL: invalid TARIT_SOAK_CAPABILITIES" >&2
    exit 1
  }
  phase_caps="$phase_caps,$TARIT_SOAK_CAPABILITIES"
fi

phase_kernel=""
phase_rootfs=""
while IFS='|' read -r name kernel rootfs; do
  [ -n "$name" ] || continue
  if [ -z "$phase_case" ] || [ "$name" = "$phase_case" ]; then
    phase_case=$name
    phase_kernel=$kernel
    phase_rootfs=$rootfs
    break
  fi
done <<<"$CASES"
[ -n "$phase_kernel" ] || { echo "FAIL: soak phase case not found: $phase_case" >&2; exit 1; }

if [ -n "$phase_agent" ]; then
  [ -x "$phase_agent" ] || { echo "FAIL: guest agent not executable: $phase_agent" >&2; exit 1; }
  phase_caps="$phase_caps,guest_agent"
fi

phase_log="$LOG_DIR/phases-${phase_case}.log"
phase_args="--phases $TARIT_SOAK_PHASES --duration-seconds $phase_duration"
phase_args+=" --leak-check-seconds $phase_leak_secs --taritd $TARITD"
phase_args+=" --capabilities $phase_caps --storage-path $SOCKET_ROOT"
phase_args+=" --min-free-bytes $MIN_FREE_BYTES --disk-tolerance-bytes $CAPACITY_TOLERANCE_BYTES"
phase_args+=" ${TARIT_SOAK_PHASE_ARGS:-}"
echo "== soak phases=$TARIT_SOAK_PHASES case=$phase_case duration_s=$phase_duration" \
  "steps=$phase_steps seeds=$SEEDS capabilities=$phase_caps"
env \
  TARITD_BIN="$TARITD" \
  TARIT_VMM_BIN="$VMM" \
  TARIT_KERNEL="$phase_kernel" \
  TARIT_ROOTFS="$phase_rootfs" \
  TARIT_TEST_SOCKET_ROOT="$SOCKET_ROOT" \
  TARIT_TEST_GUEST_AGENT_BIN="$phase_agent" \
  TARIT_LIFECYCLE_DRIVER="$ROOT/orch/tests/soak_phases/__main__.py" \
  TARIT_LIFECYCLE_DRIVER_ARGS="$phase_args" \
  TARIT_LIFECYCLE_SEEDS="$SEEDS" \
  TARIT_LIFECYCLE_STEPS="$phase_steps" \
  TARIT_LIFECYCLE_MAX_VMS="$phase_max_vms" \
  TARIT_LIFECYCLE_MAX_SNAPSHOTS="$MAX_SNAPSHOTS" \
  PYTHONDONTWRITEBYTECODE=1 \
  "$STATE_GATE" >"$phase_log" 2>&1 || {
    tail -240 "$phase_log" >&2
    exit 1
  }
grep '^SOAK_PHASE_SKIP ' "$phase_log" || true
phase_sentinel=$(grep -m1 '^SOAK_PHASES_PASS ' "$phase_log" || true)
[ -n "$phase_sentinel" ] && grep -q '^LIFECYCLE_DURATION_PASS ' "$phase_log" || {
  echo "FAIL: soak phases did not emit their pass sentinel" >&2
  tail -120 "$phase_log" >&2
  exit 1
}
assert_no_test_runtime
trim_storage
phase_free=$(available_bytes)
[ "$phase_free" -ge "$MIN_FREE_BYTES" ] || {
  echo "FAIL: only $phase_free bytes free after the soak phases" >&2
  exit 1
}
[ $((BASELINE_FREE - phase_free)) -le "$CAPACITY_TOLERANCE_BYTES" ] || {
  echo "FAIL: soak phases retained $((BASELINE_FREE - phase_free)) bytes after cleanup" >&2
  exit 1
}
echo "   $phase_sentinel free_bytes=$phase_free"
