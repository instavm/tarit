#!/usr/bin/env bash
# Real-KVM check of the warm pool with VM jails on, as production mode requires.
# Fills a pool, serves a burst from it, takes pooled VMs through their whole
# life, kills taritd under them, and checks what the jails share and what not.
#
# Build first, as your own user (never under sudo):
#   make build && sudo make guest
#
# Then, as root:
#   TARIT_KERNEL=guest-assets/vmlinux TARIT_ROOTFS=guest-assets/rootfs.ext4 \
#     orch/tests/e2e_jail_pool.sh
#
# Settings:
#   TARITD_BIN, TARIT_VMM_BIN  binaries; the release builds in this checkout
#   JAIL_POOL_SIZE             pooled VMs, and creates in one burst (default 6)
#   JAIL_POOL_BURSTS           bursts to serve and time (default 1)
#   TARIT_TEST_ENABLE_NET=1    per-VM networking; needs ip, nft and
#                              TARIT_UPLINK if there is no default route
#   TARIT_TEST_SOCKET_ROOT     where the run directory is made (default /tmp);
#                              not on a noexec mount
#   TARIT_TEST_KEEP_DIR=1      keep the run directory, taritd log included
set -Eeuo pipefail

ROOT="${ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
export TARITD_BIN="${TARITD_BIN:-$ROOT/orch/target/release/taritd}"
export TARIT_VMM_BIN="${TARIT_VMM_BIN:-$ROOT/vmm/target/release/vmm}"
: "${TARIT_KERNEL:?set TARIT_KERNEL to a KVM guest kernel}"
: "${TARIT_ROOTFS:?set TARIT_ROOTFS to an ext4 rootfs with the guest agent as init}"

fail() { echo "FAIL: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || fail "run as root: VM jails need it"
[ -c /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ] || fail "/dev/kvm is unavailable"
[ -x "$TARITD_BIN" ] || fail "taritd not found at $TARITD_BIN; run 'make build' as your own user"
[ -x "$TARIT_VMM_BIN" ] || fail "vmm not found at $TARIT_VMM_BIN; run 'make build' as your own user"
[ -r "$TARIT_KERNEL" ] || fail "kernel not readable: $TARIT_KERNEL"
[ -r "$TARIT_ROOTFS" ] || fail "rootfs not readable: $TARIT_ROOTFS"

DIR=$(mktemp -d "${TARIT_TEST_SOCKET_ROOT:-/tmp}/tarit-jail-pool.XXXXXX")
chmod 700 "$DIR"
STATUS=0
python3 "$(dirname "$0")/jail_pool_e2e.py" "$DIR" || STATUS=$?
if [ "$STATUS" -ne 0 ] && [ -f "$DIR/taritd.log" ]; then
  echo "--- last lines of $DIR/taritd.log" >&2
  tail -60 "$DIR/taritd.log" >&2
fi
if [ "${TARIT_TEST_KEEP_DIR:-0}" = 1 ]; then
  echo "kept run directory $DIR" >&2
else
  find "$DIR" -depth -delete 2>/dev/null || true
fi
[ "$STATUS" -eq 0 ] || fail "jailed warm pool"
echo "RESULT: JAIL_POOL_PASS"
