#!/usr/bin/env python3
"""Cross-host qualification: stage one captured Tarit CoW upper without activating a VM.

Source, with two *frozen* generations of the same upper and same lower image:
    zstd --patch-from=previous.upper next.upper -o next.zst
Destination, with previous.upper already provisioned:
    python3 stage.py previous.upper next.zst staged.upper \
        --base-sha256 "$PREVIOUS_SHA256" --target-sha256 "$NEXT_SHA256"

Supply both hashes from trusted source metadata, not from the patch sender.
Transfer the zstd file separately. The output is the original VMMCOW1 format,
not a new snapshot format. Linux, zstd, xattrs, and a private staging directory
are required. The caller must separately verify the lower image. The marker
applies to captured snapshot templates, not to a running VM's mutable upper.
This bounded qualification slice does not transfer live dirty pages, fence
ownership, enable guest I/O, or publish a snapshot as usable by the fleet.
"""

import argparse
import hashlib
import os
import re
import stat
import struct
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

MARKER = "user.tarit.disk-template"
MAGIC = b"VMMCOW1\0"
CHUNK = 256 * 1024
MAX_UPPER = 128 * 1024 * 1024  # cap zstd reference size, staged bytes and disk use
MAX_PATCH = MAX_UPPER + 1024 * 1024


def digest_hex(value):
    if not re.fullmatch(r"(?:sha256:)?[a-fA-F0-9]{64}", value):
        raise ValueError("expected a SHA-256 digest")
    return value.removeprefix("sha256:").lower()


@contextmanager
def bounded_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError(f"{path}: expected a nonempty, bounded regular file")
        yield file


def cow_layout(file):
    # Stable on-disk prefix from CowHeader::encode. Require the same layout
    # at both ends; full restore and lower-image validation remain VMM gates.
    file.seek(0)
    header = file.read(56)
    if len(header) != 56:
        raise ValueError("truncated Tarit CoW header")
    magic, version, sector, length, blocks, off, bitmap, data = struct.unpack("<8sIIQQQQQ", header)
    if (magic != MAGIC or version != 1 or sector != 512 or not blocks
            or length != blocks * 512 or off != 4096 or bitmap != (blocks + 7) // 8
            or data != (off + bitmap + 511) // 512 * 512 or os.fstat(file.fileno()).st_size < data):
        raise ValueError("not a Tarit CoW upper with a supported layout")
    return header


def stage(base, patch, destination, base_sha256, target_sha256):
    base_digest, target_digest = map(digest_hex, (base_sha256, target_sha256))
    destination = Path(destination)
    with bounded_file(base, MAX_UPPER) as prior, bounded_file(patch, MAX_PATCH) as delta:
        layout = cow_layout(prior)
        if os.getxattr(prior.fileno(), MARKER) != b"1":
            raise ValueError("base must be a captured Tarit CoW disk template")
        prior.seek(0)
        digest = hashlib.sha256()
        for block in iter(lambda: prior.read(CHUNK), b""):
            digest.update(block)
        if digest.hexdigest() != base_digest:
            raise ValueError("base digest mismatch")
        # Keep using the verified inode even if someone replaces its filename.
        fd = prior.fileno()
        prior.seek(0)
        with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".tarit-stage-") as tmp:
            command = ["zstd", "-qd", "-M128M", f"--patch-from=/proc/self/fd/{fd}", "-c"]
            with subprocess.Popen(command, stdin=delta, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, pass_fds=(fd,)) as proc:
                digest = hashlib.sha256()
                total = 0
                try:
                    with proc.stdout as decoded:
                        for block in iter(lambda: decoded.read(CHUNK), b""):
                            total += len(block)
                            if total > MAX_UPPER:
                                raise ValueError("target exceeds staging limit")
                            digest.update(block)
                            if block.count(0) == len(block):
                                tmp.seek(len(block), os.SEEK_CUR)
                            else:
                                tmp.write(block)
                    if proc.wait() != 0:
                        raise ValueError("zstd patch could not be decoded")
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
            if digest.hexdigest() != target_digest:
                raise ValueError("target digest mismatch")
            tmp.truncate(total)
            tmp.flush()
            if cow_layout(tmp) != layout:
                raise ValueError("target CoW layout differs from the reference")
            os.setxattr(tmp.fileno(), MARKER, b"1")
            os.fchmod(tmp.fileno(), 0o400)
            os.fsync(tmp.fileno())
            # Atomic no-replace, even for duplicate requests. The completed
            # file is visible only after both digests and the marker are proven.
            os.link(tmp.name, destination)
        dirfd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    return total


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("base", "patch", "destination"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--base-sha256", required=True)
    parser.add_argument("--target-sha256", required=True)
    args = parser.parse_args()
    try:
        size = stage(**vars(args))
    except (ValueError, OSError) as exc:
        parser.exit(1, f"staging failed: {exc}\n")
    print(f"staged {size} bytes; no VM or owner was changed")
