#!/usr/bin/env python3
"""Witness data across externally operated storage faults. Never inject a fault."""

import argparse
import errno
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import threading
import uuid

SIZE = 65536
ACK = "--disposable-test-volume"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def canonical_uuid(value):
    return str(uuid.UUID(value))


def emit(event, **fields):
    print(json.dumps({"event": event, **fields}, sort_keys=True), flush=True)


def mount_check(mount, kind):
    # Match the exact mount, not the filesystem that happens to contain a path.
    where = mount.resolve(strict=True)
    require(where != Path("/") and where == mount, "use a canonical, non-root mountpoint")
    result = subprocess.check_output(
        ["findmnt", "-J", "-M", str(where), "-o", "TARGET,FSTYPE,MAJ:MIN,OPTIONS"], text=True)
    mounts = json.loads(result)["filesystems"]
    require(len(mounts) == 1 and mounts[0]["target"] == str(where), "not an exact mountpoint")
    row = mounts[0]
    options = set(row["options"].split(","))
    if kind == "block":
        require(Path("/sys/dev/block", row["maj:min"]).exists(), "not a block device")
        require(where.stat().st_dev != os.stat("/").st_dev, "refusing the root filesystem")
        require(row["fstype"] in {"ext4", "xfs", "btrfs"}, "expected a mounted data filesystem")
    else:
        validate_nfs(row["fstype"], options)
    require("rw" in options, "expected a writable test mount")


def validate_nfs(fstype, options):
    require(fstype == "nfs4" and {"hard", "vers=4.1", "sec=krb5p"} <= options,
            "real NFS gate needs hard-mounted NFSv4.1 with sec=krb5p")
    addr = next((s[5:] for s in options if s.startswith("addr=")), "")
    ip = ipaddress.ip_address(addr)
    require(not (ip.is_loopback or ip.is_unspecified), "server must be independent")
    route = json.loads(subprocess.check_output(["ip", "-j", "route", "get", str(ip)], text=True))
    require(len(route) > 0 and all(r.get("dev") not in {None, "lo"} and
                                   r.get("type") != "local" for r in route),
            "refusing a local NFS server; use a separately controlled host")


def name(run):
    return "tarit-fault-" + canonical_uuid(run)


def new_file(mount, run):
    fd = os.open(mount / name(run), os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    return os.fdopen(fd, "r+b", buffering=0)


def sync_record(file, data):
    file.seek(0)
    view = memoryview(data)
    while view:
        count = file.write(view)
        if not count:
            raise OSError("short write")
        view = view[count:]
    os.fsync(file.fileno())


def sync_dir(mount):
    fd = os.open(mount, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def digest_at(mount, run, size):
    fd = os.open(mount / name(run), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb", buffering=0) as f:
        meta = os.fstat(f.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_size == size, "missing/truncated/wrong-size marker")
        h = hashlib.sha256()
        total = 0
        while chunk := f.read(min(16384, size + 1 - total)):
            h.update(chunk)
            total += len(chunk)
            require(total <= size, "oversized read")
        require(total == size, "short read")
        return h.hexdigest()


def block_seed(mount, volume, boot):
    run = str(uuid.uuid4())
    data = secrets.token_bytes(SIZE)
    with new_file(mount, run) as f:
        sync_record(f, data)
    sync_dir(mount)
    return dict(schema=1, run=run, volume=canonical_uuid(volume), host_boot=canonical_uuid(boot),
                size=SIZE, sha256=hashlib.sha256(data).hexdigest())


def block_verify(mount, receipt, volume, boot):
    require(receipt.get("event") == "block_write_synced" and receipt.get("schema") == 1,
            "not a block write receipt")
    require(receipt["volume"] == canonical_uuid(volume), "not the same Tarit volume")
    require(canonical_uuid(receipt["host_boot"]) != canonical_uuid(boot), "host boot ID did not change")
    require(receipt["size"] == SIZE and re.fullmatch("[a-f0-9]{64}", receipt["sha256"]),
            "invalid receipt")
    require(digest_at(mount, receipt["run"], SIZE) == receipt["sha256"], "data digest mismatch")


def signal(expected):
    require(sys.stdin.readline().strip() == expected, f"expected operator signal {expected!r}")


def stale_check(mount, run, file, replacement):
    # Exercise the descriptor held before the export changed, not merely a new open.
    try:
        sync_record(file, b"old-descriptor")
    except OSError as error:
        if error.errno != errno.ESTALE:
            raise
    else:
        raise ValueError("old file descriptor did not return ESTALE")
    require(digest_at(mount, run, len(replacement)) == hashlib.sha256(replacement).hexdigest(),
            "fresh lookup did not return the unchanged replacement")


def outage_check(mount, run, file, seconds=5, deadline=60):
    result = []
    done = threading.Event()
    started = threading.Event()
    data = secrets.token_bytes(SIZE)

    def worker():
        started.set()
        try:
            sync_record(file, data)
        except Exception as exc:
            result.append(exc)
        finally:
            done.set()

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    started.wait()
    require(not done.wait(seconds), "write/fsync returned during the confirmed outage")
    emit("write_still_pending", seconds=seconds)
    # The operator restores the same server/export after the pending observation.
    # Keep polling on the controller (not the blocked NFS worker).
    require(done.wait(deadline), "write did not recover before the deadline; restore lab first")
    if result:
        raise result[0]
    require(digest_at(mount, run, SIZE) == hashlib.sha256(data).hexdigest(), "recovered bytes differ")
    return hashlib.sha256(data).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=["block-seed", "block-verify", "nfs-outage", "nfs-stale"])
    p.add_argument("mount", type=Path)
    p.add_argument(ACK, action="store_true", required=True)
    p.add_argument("--volume", help="operator-observed Tarit volume UUID")
    p.add_argument("--host-boot", help="Tarit worker HOST boot UUID, not the guest boot UUID")
    p.add_argument("--receipt", type=Path, help="copy of the JSON receipt from an external witness")
    args = p.parse_args()
    is_block = args.mode.startswith("block")
    mount_check(args.mount, "block" if is_block else "nfs")
    if is_block:
        require(args.volume and args.host_boot, "need the actual volume UUID and host boot UUID")
        volume, boot = canonical_uuid(args.volume), canonical_uuid(args.host_boot)
        if args.mode == "block-seed":
            emit("block_write_synced", **block_seed(args.mount, volume, boot))
        else:
            require(args.receipt and args.receipt.stat().st_size <= 4096, "need a small witness receipt")
            receipt = json.loads(args.receipt.read_text())
            block_verify(args.mount, receipt, volume, boot)
            emit("block_bytes_verified", run=receipt["run"], volume=volume, host_boot=boot)
        return
    run = str(uuid.uuid4())
    with new_file(args.mount, run) as f:
        sync_record(f, secrets.token_bytes(SIZE))
        sync_dir(args.mount)
        if args.mode == "nfs-outage":
            emit("await_independent_outage", run=run, marker=name(run))
            signal("DOWN")
            digest = outage_check(args.mount, run, f)
            outcome = {"event": "nfs_write_recovered", "run": run, "sha256": digest, "size": SIZE}
        else:
            replacement = secrets.token_hex(32).encode()
            emit("await_export_replacement", run=run, marker=name(run),
                 replacement_ascii=replacement.decode())
            signal("REPLACED")
            stale_check(args.mount, run, f, replacement)
            outcome = {"event": "nfs_stale_handle_verified", "run": run}
    emit(**outcome)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"NOT QUALIFIED: {error}")
