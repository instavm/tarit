"""Build a ReleaseScratch request using the VMM's Linux file identity."""

import ctypes
import json
import os
import sys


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
    if libc.statx(AT_FDCWD, os.fsencode(path), 0x100, STATX_BASIC_STATS | STATX_BTIME, ctypes.byref(buf)) != 0:
        raise OSError(ctypes.get_errno(), "statx")
    identity = {"device": os.makedev(buf.stx_dev_major, buf.stx_dev_minor), "inode": buf.stx_ino}
    if buf.stx_mask & STATX_BTIME:
        identity["created_secs"] = buf.stx_btime.tv_sec
        identity["created_nanos"] = buf.stx_btime.tv_nsec
    return identity


if __name__ == "__main__":
    path = sys.argv[1]
    print(json.dumps({"op": "release_scratch", "path": path, "identity": scratch_identity(path)}))
