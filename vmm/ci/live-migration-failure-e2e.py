#!/usr/bin/env python3
"""Live migration failures between separate `vmm serve` processes.

Run as root on an x86_64 KVM host, with a `vmm` built with
`--features boot,test-failpoints`:

    live-migration-failure-e2e.py VMM_BINARY KERNEL ROOTFS WORKDIR

Each case boots a fresh VM, breaks one step of a migration in one process
(`TARIT_TEST_MIGRATION_FAIL`, set only on that process), and checks that the
VM runs in exactly one place, that its RAM and disk are intact, and what each
side reports:

- the source fails while the VM state is still buffered: the destination must
  never start it, even seconds later, and the source keeps running;
- the destination fails just before its vCPUs would run: frames waiting in the
  shared TAP must not be consumed (pings sent meanwhile all get answers once
  the source resumes);
- the destination fails just after its vCPUs ran: it reports that the VM ran
  there, and the source stays paused and refuses a plain resume until the
  caller resolves the migration;
- the destination never answers: the source is fenced the same way, the
  destination runs the VM, and resolving with "stop here" leaves it there;
- a disk upper whose cleanup the caller took back must survive the
  destination's stop; one the VMM owned is removed by the last owner only.
"""

import ctypes
import importlib.util
import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("lm", os.path.join(HERE, "live-migration-e2e.py"))
lm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lm)

failures = []


def check(ok, what):
    print(("PASS " if ok else "FAIL ") + what, flush=True)
    if not ok:
        failures.append(what)


class StatxTimestamp(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_int64), ("tv_nsec", ctypes.c_uint32), ("pad", ctypes.c_int32)]


class Statx(ctypes.Structure):
    _fields_ = [
        ("stx_mask", ctypes.c_uint32), ("stx_blksize", ctypes.c_uint32),
        ("stx_attributes", ctypes.c_uint64), ("stx_nlink", ctypes.c_uint32),
        ("stx_uid", ctypes.c_uint32), ("stx_gid", ctypes.c_uint32),
        ("stx_mode", ctypes.c_uint16), ("pad1", ctypes.c_uint16),
        ("stx_ino", ctypes.c_uint64), ("stx_size", ctypes.c_uint64),
        ("stx_blocks", ctypes.c_uint64), ("stx_attributes_mask", ctypes.c_uint64),
        ("stx_atime", StatxTimestamp), ("stx_btime", StatxTimestamp),
        ("stx_ctime", StatxTimestamp), ("stx_mtime", StatxTimestamp),
        ("stx_rdev_major", ctypes.c_uint32), ("stx_rdev_minor", ctypes.c_uint32),
        ("stx_dev_major", ctypes.c_uint32), ("stx_dev_minor", ctypes.c_uint32),
        ("spare", ctypes.c_uint64 * 14),
    ]


def scratch_identity(path):
    """The identity the VMM records for a file it owns: device, inode, birth."""
    libc = ctypes.CDLL(None, use_errno=True)
    buf = Statx()
    AT_FDCWD, STATX_BASIC_STATS, STATX_BTIME = -100, 0x7FF, 0x800
    if libc.statx(AT_FDCWD, path.encode(), 0x100, STATX_BASIC_STATS | STATX_BTIME, ctypes.byref(buf)) != 0:
        raise OSError(ctypes.get_errno(), "statx")
    st = os.stat(path, follow_symlinks=False)
    identity = {"device": st.st_dev, "inode": st.st_ino}
    if buf.stx_mask & STATX_BTIME:
        identity["created_secs"] = buf.stx_btime.tv_sec
        identity["created_nanos"] = buf.stx_btime.tv_nsec
    return identity


class Case:
    """A source and a destination process and a fresh VM on the source."""

    def __init__(self, vmm, kernel, rootfs, workdir, label, src_env=None, dst_env=None):
        self.workdir = workdir
        self.label = label
        self.src_proc, self.src = lm.serve(vmm, workdir, f"{label}-src", src_env)
        self.dst_proc, self.dst = lm.serve(vmm, workdir, f"{label}-dst", dst_env)
        self.upper = os.path.join(workdir, f"{label}.cow")
        if os.path.exists(self.upper):
            os.unlink(self.upper)
        created = lm.api(self.src, {"op": "create", "config": lm.vm_config(kernel, rootfs, self.upper)})
        if created.get("status") != "ok":
            raise RuntimeError(f"{label}: create: {created}")
        lm.guest(self.src, "true", retry_for=90)
        lm.guest(self.src, "bash -c 'mkdir -p /run/m && mount -t tmpfs -o size=64m tmpfs /run/m && "
                           "dd if=/dev/urandom of=/run/m/ram bs=1M count=24 status=none && "
                           "dd if=/dev/urandom of=/root/disk bs=1M count=8 status=none && sync'")
        self.before = lm.digests(self.src)

    def migrate(self):
        path = os.path.join(self.workdir, f"{self.label}.sock")
        result = {}
        receiver = threading.Thread(target=lambda: result.update(
            incoming=lm.safe_api(self.dst, {"op": "migrate_in", "socket": path,
                                            "accept_timeout_ms": 30000})))
        receiver.start()
        out = lm.safe_api(self.src, {"op": "migrate_out", "socket": path})
        receiver.join(timeout=60)
        print(f"  {self.label}: migrate_out -> {out}", flush=True)
        print(f"  {self.label}: migrate_in  -> {result.get('incoming')}", flush=True)
        return out, result.get("incoming") or {}

    def close(self):
        for proc in (self.src_proc, self.dst_proc):
            proc.terminate()
        for proc in (self.src_proc, self.dst_proc):
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


def status(sock):
    return lm.api(sock, {"op": "status"})


def failed_final_send(args):
    case = Case(*args, "final-send", src_env={"TARIT_TEST_MIGRATION_FAIL": "final_send_buffered"})
    try:
        out, incoming = case.migrate()
        check(out.get("status") == "err" and out.get("code") is None,
              "final send: the source reports a failure it recovered from")
        check(incoming.get("status") == "err", "final send: the destination did not take the VM")
        time.sleep(3)
        dst = status(case.dst)
        check(dst.get("status") == "err" and dst.get("code") is None,
              f"final send: seconds later the destination still holds no VM ({dst})")
        check(status(case.src).get("state") == "running", "final send: the source runs the VM")
        check(lm.ping_ok(), "final send: the guest answers on the source")
        check(lm.digests(case.src) == case.before, "final send: RAM and disk intact")
    finally:
        case.close()


def destination_fails_before_start(args):
    case = Case(*args, "before-start", dst_env={"TARIT_TEST_MIGRATION_FAIL": "before_start"})
    try:
        pinger = subprocess.Popen(["ping", "-i", "0.005", "-c", "600", "-W", "2", lm.GUEST_IP],
                                  stdout=subprocess.PIPE, text=True)
        time.sleep(0.5)
        out, incoming = case.migrate()
        output, _ = pinger.communicate(timeout=60)
        summary = [line for line in output.splitlines() if "packet loss" in line]
        print(f"  before-start: {summary}", flush=True)
        check(out.get("status") == "err" and out.get("code") is None,
              "before start: the source takes the VM back")
        check(incoming.get("status") == "err", "before start: the destination reports the failure")
        check(bool(summary) and " 0% packet loss" in summary[0],
              "before start: every ping sent during the attempt was answered (no TAP frame consumed)")
        check(status(case.src).get("state") == "running", "before start: the source runs the VM")
        dst = status(case.dst)
        check(dst.get("code") is None, f"before start: the destination never ran the VM ({dst})")
        check(lm.digests(case.src) == case.before, "before start: RAM and disk intact")
    finally:
        case.close()


def destination_fails_after_start(args):
    case = Case(*args, "after-start", dst_env={"TARIT_TEST_MIGRATION_FAIL": "after_start"})
    try:
        out, incoming = case.migrate()
        check(out.get("code") == "migration_outcome_unknown",
              "after start: no answer, so the source reports an unknown outcome")
        dst = status(case.dst)
        check(dst.get("code") == "migrated_vm_ran_here", f"after start: the destination says it ran ({dst})")
        src = status(case.src)
        check(src.get("state") == "paused" and src.get("migration_outcome_unknown") is True,
              f"after start: the source is paused and fenced ({src})")
        resumed = lm.api(case.src, {"op": "resume"})
        check(resumed.get("code") == "migration_outcome_unknown", "after start: a plain resume is refused")
        check(not lm.ping_ok(1), "after start: the VM runs nowhere")
        resolved = lm.api(case.src, {"op": "resolve_migration", "keep_here": True})
        check(resolved.get("status") == "ok", f"after start: resolved to keep it here ({resolved})")
        check(status(case.src).get("state") == "running", "after start: the source runs it again")
        check(lm.ping_ok(), "after start: the guest answers on the source")
        check(lm.digests(case.src) == case.before, "after start: RAM and disk intact")
    finally:
        case.close()


def lost_answer(args):
    case = Case(*args, "lost-answer", dst_env={"TARIT_TEST_MIGRATION_FAIL": "drop_answer"})
    try:
        out, incoming = case.migrate()
        check(out.get("code") == "migration_outcome_unknown", "lost answer: the source reports an unknown outcome")
        check(incoming.get("status") == "migrated_in", "lost answer: the destination runs the VM")
        check(status(case.dst).get("state") == "running", "lost answer: the destination's status says running")
        src = status(case.src)
        check(src.get("state") == "paused" and src.get("migration_outcome_unknown") is True,
              f"lost answer: the source is paused and fenced ({src})")
        check(lm.api(case.src, {"op": "resume"}).get("code") == "migration_outcome_unknown",
              "lost answer: a plain resume on the source is refused")
        check(lm.ping_ok(), "lost answer: the guest answers from the destination")
        resolved = lm.api(case.src, {"op": "resolve_migration", "keep_here": False})
        check(resolved.get("status") == "ok", f"lost answer: resolved to stop the source ({resolved})")
        check(status(case.src).get("state") == "stopped", "lost answer: the source is stopped")
        check(lm.ping_ok(), "lost answer: the guest still answers from the destination")
        check(lm.digests(case.dst) == case.before, "lost answer: RAM and disk intact on the destination")
        check(os.path.exists(case.upper), "lost answer: the source's stop left the disk upper")
    finally:
        case.close()


def upper_cleanup(args):
    # The caller takes the upper's cleanup back before the move.
    case = Case(*args, "caller-upper")
    try:
        released = lm.api(case.src, {"op": "release_scratch", "path": case.upper,
                                     "identity": scratch_identity(case.upper)})
        check(released.get("status") == "ok", f"caller upper: cleanup taken back ({released})")
        out, incoming = case.migrate()
        check(out.get("status") == "migrated_out", "caller upper: the VM moved")
        check(os.path.exists(case.upper), "caller upper: present after the source stopped")
        stopped = lm.api(case.dst, {"op": "stop"})
        check(stopped.get("status") == "ok", "caller upper: the destination stopped the VM")
        check(os.path.exists(case.upper), "caller upper: the destination's stop left the caller's upper")
    finally:
        case.close()
    # The VMM owns the upper: only the last owner's stop removes it.
    case = Case(*args, "owned-upper")
    try:
        out, incoming = case.migrate()
        check(out.get("status") == "migrated_out", "owned upper: the VM moved")
        check(os.path.exists(case.upper), "owned upper: the source's stop left it")
        lm.api(case.dst, {"op": "stop"})
        check(not os.path.exists(case.upper), "owned upper: the destination's stop removed it")
    finally:
        case.close()


def main():
    vmm, kernel, rootfs, workdir = sys.argv[1:5]
    os.makedirs(workdir, mode=0o700, exist_ok=True)
    os.chmod(workdir, 0o700)
    subprocess.run(["ip", "link", "del", lm.TAP], stderr=subprocess.DEVNULL)
    subprocess.run(["ip", "tuntap", "add", "dev", lm.TAP, "mode", "tap", "vnet_hdr"], check=True)
    subprocess.run(["ip", "addr", "add", f"{lm.HOST_IP}/30", "dev", lm.TAP], check=True)
    subprocess.run(["ip", "link", "set", lm.TAP, "up"], check=True)
    args = (vmm, kernel, rootfs, workdir)
    try:
        for case in (failed_final_send, destination_fails_before_start, destination_fails_after_start,
                     lost_answer, upper_cleanup):
            print(f"== {case.__name__}", flush=True)
            try:
                case(args)
            except Exception as error:  # a crashed case is a failed case
                check(False, f"{case.__name__} raised {error!r}")
    finally:
        subprocess.run(["ip", "link", "del", lm.TAP], stderr=subprocess.DEVNULL)
    print("RESULT", "FAIL" if failures else "PASS", f"({len(failures)} failed)", flush=True)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
