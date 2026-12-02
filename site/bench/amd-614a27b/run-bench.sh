#!/usr/bin/env bash
# Runs the same benchmark steps as the "KVM lifecycle and performance gates"
# job in .github/workflows/kvm.yml, on this host, as root (as CI does).
# Binaries, the guest agent and the guest kernel are built beforehand as the
# regular user; this script compiles nothing.
set -uo pipefail

B=/var/tmp/tarit-bench
S=$B/src
R=$B/results
OWNER=${SUDO_USER:?run with sudo}
export PATH=/home/$OWNER/.cargo/bin:$PATH

mkdir -p "$R"
exec > >(tee "$R/run.log") 2>&1

echo "== host =="
date -u +%Y-%m-%dT%H:%M:%SZ
hostname
uname -a
lscpu | grep -E 'Model name|^CPU\(s\)|Thread|Socket|MHz|Hypervisor' || true
free -m | head -2
cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || true
uptime
git -C "$S" rev-parse HEAD
echo

echo "== guest root disk (setup-guest.sh, kernel already built) =="
OUT_DIR=$B/guest VMM=$S/vmm/target/release/vmm KERNEL_DOWNLOAD=0 \
  bash "$S/scripts/setup-guest.sh" || { echo "setup-guest failed"; exit 1; }
install -m 0644 "$B/guest/vmlinux" /tmp/vmlinux.microvm
install -m 0644 "$B/guest/rootfs.ext4" /tmp/vsock-rootfs.ext4
sha256sum /tmp/vmlinux.microvm /tmp/vsock-rootfs.ext4
echo

common=(
  TARIT_KERNEL=/tmp/vmlinux.microvm
  TARIT_ROOTFS=/tmp/vsock-rootfs.ext4
  TARIT_VMM_BIN="$S/vmm/target/release/vmm"
  BENCHMARK_MODE=sequential N=100 MEM=256 CMD=true MIN_SUCCESS_PERCENT=100
)

echo "== taritd cold create to first exec =="
env "${common[@]}" MODE=direct TARGET=1 MAX_P99_MS=5000 RESULTS_DIR="$R/cold" \
  bash "$S/orch/scripts/bench-warmpool.sh"
echo "exit: $?"
echo

echo "== taritd warm create to first exec =="
env "${common[@]}" MODE=restore TARGET=32 MAX_P99_MS=1000 RESULTS_DIR="$R/warm" \
  bash "$S/orch/scripts/bench-warmpool.sh"
echo "exit: $?"
echo

echo "== vmm perf gates =="
(cd "$S/vmm" && env VMM="$PWD/target/release/vmm" KERNEL=/tmp/vmlinux.microvm \
  ROOTFS=/tmp/vsock-rootfs.ext4 VMM_PERF_STRICT=1 bash ci/perf-gates.sh) 2>&1 |
  tee "$R/perf-results.txt"
echo "exit: ${PIPESTATUS[0]}"

chown -R "$OWNER:$OWNER" "$R"
echo "== done =="
