#!/usr/bin/env bash
# Real-KVM check that a snapshot of a VM that keeps writing holds the disk and
# the memory of one moment: each is restored, some are forked, and the guest
# compares its disk with what it remembers (see live_snapshot_e2e.py). VM jails
# are on. Run as root, with the binaries and guest assets of e2e_jail_pool.sh.
#
#   LIVE_SNAPSHOT_SOURCES   VMs that write at the same time (default 2)
#   LIVE_SNAPSHOT_ROUNDS    snapshots and restores of each (default 25)
#   TARIT_TEST_SOCKET_ROOT  where the run directory is made; must be on a file
#                           system with reflinks, which forks need
#   TARIT_TEST_KEEP_DIR=1   keep the run directory, taritd log included
set -Eeuo pipefail

ROOT="${ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
export TARITD_BIN="${TARITD_BIN:-$ROOT/orch/target/release/taritd}"
export TARIT_VMM_BIN="${TARIT_VMM_BIN:-$ROOT/vmm/target/release/vmm}"
: "${TARIT_KERNEL:?set TARIT_KERNEL to a KVM guest kernel}"
: "${TARIT_ROOTFS:?set TARIT_ROOTFS to an ext4 rootfs with the guest agent as init}"
[ "$(id -u)" -eq 0 ] || { echo "FAIL: run as root: VM jails need it" >&2; exit 1; }

DIR=$(mktemp -d "${TARIT_TEST_SOCKET_ROOT:-/tmp}/live-snap.XXXXXX")
chmod 700 "$DIR"
STATUS=0
python3 "$(dirname "$0")/live_snapshot_e2e.py" "$DIR" || STATUS=$?
if [ "$STATUS" -ne 0 ] && [ -f "$DIR/taritd.log" ]; then
  echo "--- last lines of $DIR/taritd.log" >&2
  tail -60 "$DIR/taritd.log" >&2
fi
if [ "${TARIT_TEST_KEEP_DIR:-0}" = 1 ]; then
  echo "kept run directory $DIR" >&2
else
  find "$DIR" -depth -delete 2>/dev/null || true
fi
[ "$STATUS" -eq 0 ] || { echo "FAIL: live snapshots" >&2; exit 1; }
echo "RESULT: LIVE_SNAPSHOT_PASS"
