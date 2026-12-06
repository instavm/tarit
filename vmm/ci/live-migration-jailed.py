#!/usr/bin/env python3
"""Real two-process migration under the VMM jail. Disposable Linux/x86_64 KVM host only."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import time

spec = importlib.util.spec_from_file_location(
    "lm", Path(__file__).with_name("live-migration-e2e.py"))
lm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lm)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def validate_status(fields, uid, gid):
    require(fields["Uid"].split() == [str(uid)] * 4, "VMM has unexpected UIDs")
    require(fields["Gid"].split() == [str(gid)] * 4, "VMM has unexpected GIDs")
    require(fields["Seccomp"].strip() == "2", "no seccomp filter")
    require(fields["NoNewPrivs"].strip() == "1", "no_new_privs is off")
    require(all(int(fields[k], 16) == 0 for k in
                ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")), "retained capabilities")


def identity(path, jail, uid, gid):
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(str(path))
        pid, actual_uid, actual_gid = struct.unpack(
            "3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    require((actual_uid, actual_gid) == (uid, gid), "unexpected API peer")
    proc = Path("/proc") / str(pid)
    require(os.path.samefile(proc / "root", jail), "VMM root is not the test jail")
    namespaces = {}
    for kind in ("mnt", "net", "pid"):
        namespaces[kind] = os.readlink(proc / "ns" / kind)
        require(namespaces[kind] != os.readlink("/proc/self/ns/" + kind), f"host {kind} namespace")
    count = 0
    for t in (proc / "task").iterdir():
        try:
            fields = dict(l.split(":", 1) for l in (t / "status").read_text().splitlines() if ":" in l)
        except FileNotFoundError:  # A short-lived helper finished between enumeration and open.
            continue
        validate_status(fields, uid, gid)
        count += 1
    require(count > 0, "no VMM threads verified")
    return pid, namespaces


def link_listener(listener, alias, uid):
    # Test-only rendezvous for two incarnations of ONE test VM, not a shared
    # control directory. Each jail still has a separate private run directory.
    info = listener.lstat()
    require(stat.S_ISSOCK(info.st_mode) and info.st_uid == uid, "unexpected migration socket")
    if stat.S_IMODE(info.st_mode) == 0o700:
        # bind() precedes chmod(0600) under the VMM jail's 0077 umask.
        raise BlockingIOError("socket has not been restricted yet")
    require(stat.S_IMODE(info.st_mode) == 0o600, "migration socket must be 0600")
    os.link(listener, alias, follow_symlinks=False)  # Never replaces an existing name.
    linked = alias.lstat()
    require((linked.st_dev, linked.st_ino) == (info.st_dev, info.st_ino), "listener changed")


def ready(fn, proc, seconds=10):
    deadline = time.monotonic() + seconds
    while proc.poll() is None and time.monotonic() < deadline:
        try:
            return fn()
        except (FileNotFoundError, ConnectionRefusedError, BlockingIOError):
            time.sleep(.02)
    raise RuntimeError(f"jail did not become ready, launcher status={proc.poll()}")


def layout(root, uid, gid):
    root.mkdir(mode=0o755)
    os.chmod(root, 0o755)
    (root / "assets").mkdir(mode=0o755)
    os.chmod(root / "assets", 0o755)
    for name in ("tmp", "run"):
        sub = root / name
        sub.mkdir(mode=0o700)
        os.chown(sub, uid, gid)


@contextmanager
def serve(root, vmm, uid, gid, kvm_fd):
    sock = root / "run" / "vmm.sock"
    proc = subprocess.Popen(
        [str(vmm), "serve", "--socket", "/run/vmm.sock", "--jail", str(root),
         "--uid", str(uid), "--gid", str(gid), "--seccomp", "--pid-namespace", "--isolate-network"],
        env={"RUST_LOG": "warn", "VMM_KVM_FD": str(kvm_fd), "TMPDIR": "/tmp"},
        pass_fds=(kvm_fd,), start_new_session=True)
    try:
        ident = ready(lambda: identity(sock, root, uid, gid), proc)
        yield proc, str(sock), ident
    finally:
        # Same newly created process group, including the PID namespace launcher.
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)
        except ProcessLookupError:
            proc.wait(timeout=5)


def run(args):
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86_64 required")
    require(os.geteuid() == 0 and min(args.uid, args.gid) > 0, "root launcher, non-root jail IDs required")
    parent = args.scratch.resolve(strict=True)
    require(parent.stat().st_uid == 0 and parent.stat().st_mode & 0o077 == 0,
            "scratch parent must be operator-owned (root) and private (0700)")
    for path in (args.vmm, args.kernel, args.rootfs):
        require(path.is_file(), f"missing required fixture: {path}")
    with ExitStack() as stack:
        fd = os.open("/dev/kvm", os.O_RDWR | os.O_CLOEXEC)
        stack.callback(os.close, fd)
        temp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="jmg-", dir=parent)))
        a, b = temp / "a", temp / "b"
        for root in (a, b):
            layout(root, args.uid, args.gid)
        # No TAP, host mount, host disk writes, or unjailed fallback. Stage only
        # private copies; even a bad guest can never write the caller's rootfs.
        for artifact, name in [(args.kernel, "kernel"), (args.rootfs, "disk")]:
            local = a / "assets" / name
            subprocess.run(["cp", "--reflink=auto", "--sparse=always", "--", str(artifact), str(local)],
                           check=True)
            if name == "disk":
                os.chown(local, args.uid, args.gid)
                os.chmod(local, 0o600)
            else:
                os.chmod(local, 0o444)
        source, src, (srcpid, srcns) = stack.enter_context(serve(a, args.vmm.resolve(), args.uid, args.gid, fd))
        dest, dst, (dstpid, dstns) = stack.enter_context(serve(b, args.vmm.resolve(), args.uid, args.gid, fd))
        require(srcpid != dstpid and all(srcns[k] != dstns[k] for k in srcns), "jails must be distinct")
        cfg = lm.vm_config("/assets/kernel", "/assets/disk", None)
        cfg["volumes"][0]["read_only"] = False
        cfg["net"] = []
        result = lm.api(src, {"op": "create", "config": cfg})
        require(result.get("status") == "ok", f"create: {result}")
        lm.guest(src, "true", retry_for=60)
        lm.guest(src, "mkdir -p /run/m && mount -t tmpfs tmpfs /run/m && "
                 "dd if=/dev/urandom of=/run/m/ram bs=1M count=1 status=none && "
                 "dd if=/dev/urandom of=/root/disk bs=1M count=1 status=none && sync")
        before = lm.digests(src)
        require(len(before) == 2 and all(re.fullmatch(r"[0-9a-f]{64}", d) for d in before), "missing source digests")
        listener, alias = b / "run/move", a / "run/move"
        with ThreadPoolExecutor(max_workers=1) as pool:
            rx = pool.submit(lm.api, dst, {"op": "migrate_in", "socket": "/run/move", "accept_timeout_ms": 10000}, 60)
            ready(lambda: link_listener(listener, alias, args.uid), dest)
            out = lm.api(src, {"op": "migrate_out", "socket": "/run/move",
                               "max_downtime_us": 50_000, "timeout_secs": 30}, timeout=60)
            incoming = rx.result(timeout=60)
        require(out.get("status") == "migrated_out" and incoming.get("status") == "migrated_in",
                f"migration failed: source={out}, destination={incoming}")
        require(not listener.exists(), "destination did not retire its listener")
        alias.unlink()
        require(lm.state(src) == "stopped" and lm.state(dst) == "running", "ownership did not move")
        require(identity(dst, b, args.uid, args.gid)[0] == dstpid, "destination identity changed")
        lm.guest(dst, "sync && echo 3 > /proc/sys/vm/drop_caches")
        require(lm.digests(dst) == before, "RAM or disk continuity failed")
        lm.guest(dst, "echo migrated >> /root/disk && sync && tail -c 9 /root/disk | grep -q migrated")
        require(source.poll() is None and dest.poll() is None, "VMM launcher unexpectedly exited")
        require(out["stats"]["downtime_us"] <= 50_000, "observed blackout exceeded the gate")
        print(json.dumps({"result": "pass", "source": "stopped", "destination": "running",
                          "memory_and_disk_verified": True, "network_workload_tested": False,
                          "migration": out["stats"]}, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("vmm", "kernel", "rootfs", "scratch"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--uid", required=True, type=int, help="dedicated UID for this synthetic VM")
    parser.add_argument("--gid", required=True, type=int, help="dedicated GID for this synthetic VM")
    run(parser.parse_args())
