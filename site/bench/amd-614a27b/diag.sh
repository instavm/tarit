#!/usr/bin/env bash
# Diagnostic: repeat the vmm perf gates on disk, then with TMPDIR on tmpfs,
# to see whether full-snapshot and suspend tails come from fsync on the disk.
set -uo pipefail
B=/var/tmp/tarit-bench; S=$B/src; R=$B/results/diag
mkdir -p "$R"
run() {
  (cd "$S/vmm" && env VMM="$PWD/target/release/vmm" KERNEL=/tmp/vmlinux.microvm \
    ROOTFS=/tmp/vsock-rootfs.ext4 VMM_PERF_STRICT=1 "$@" bash ci/perf-gates.sh) 2>&1 | grep -v '^iteration'
}
{
  echo "== disk, repeat (TMPDIR unset -> /tmp on $(findmnt -no SOURCE,FSTYPE -T /tmp)) =="
  date -u +%FT%TZ; run; echo
  mkdir -p -m 0700 /dev/shm/tarit-perf
  echo "== tmpfs (TMPDIR=/dev/shm/tarit-perf) =="
  date -u +%FT%TZ; run TMPDIR=/dev/shm/tarit-perf; echo
  rm -rf /dev/shm/tarit-perf
  echo "== diag done =="
} > "$R/diag.log" 2>&1
chown -R "$SUDO_USER:$SUDO_USER" "$R"
