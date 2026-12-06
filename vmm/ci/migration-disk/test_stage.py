"""Offline qualification on generated VMMCOW1 upper generations; no KVM required."""

import hashlib
import os
from pathlib import Path
import random
import stat
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import stage


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def upper():
    # Header, bitmap, 512-byte aligned data, as in virtio/blk_backend.rs.
    nsectors = 4096
    header = struct.pack("<8sIIQQQQQ", stage.MAGIC, 1, 512, nsectors * 512,
                         nsectors, 4096, nsectors // 8, 4608)
    # Seeded bytes exercise a reference-backed patch rather than compressible zeros.
    return header.ljust(4096, b"\0") + b"\xff" * 512 + random.Random(42).randbytes(nsectors * 512)


class StageTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.base, self.current, self.delta, self.out = [
            self.dir / n for n in ("old.upper", "new.upper", "patch.zst", "out.upper")]
        self.first = upper()
        self.second = self.first[:-512] + b"x" * 512
        self.base.write_bytes(self.first)
        os.setxattr(self.base, stage.MARKER, b"1")
        self.encode(self.second)

    def encode(self, value):
        self.current.write_bytes(value)
        subprocess.run(["zstd", "-qf", f"--patch-from={self.base}", str(self.current),
                        "-o", str(self.delta)], check=True)

    def run_stage(self, base=None, target=None):
        return stage.stage(self.base, self.delta, self.out,
                           base or sha(self.first), target or sha(self.second))

    def assert_unpublished(self):
        self.assertFalse(self.out.exists())
        self.assertEqual(list(self.dir.glob(".tarit-stage-*")), [])

    def test_one_changed_sector(self):
        self.assertLess(self.delta.stat().st_size, len(self.second) // 8)
        self.assertEqual(self.run_stage(), len(self.second))
        self.assertEqual(self.out.read_bytes(), self.second)
        self.assertEqual(self.base.read_bytes(), self.first)
        self.assertEqual(os.getxattr(self.out, stage.MARKER), b"1")
        self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o400)

    def test_wrong_generations(self):
        for which in ("base", "target"):
            with self.subTest(which=which), self.assertRaisesRegex(ValueError, "digest mismatch"):
                self.run_stage(**{which: "a" * 64})
            self.assert_unpublished()

    def test_interrupted_transport(self):
        self.delta.write_bytes(self.delta.read_bytes()[:-8])
        with self.assertRaises(ValueError):
            self.run_stage()
        self.assert_unpublished()

    def test_existing_destination_is_not_modified(self):
        self.out.write_bytes(b"already present")
        with self.assertRaises(FileExistsError):
            self.run_stage()
        self.assertEqual(self.out.read_bytes(), b"already present")
        self.assertEqual(list(self.dir.glob(".tarit-stage-*")), [])

    def test_mutable_base_refused(self):
        os.removexattr(self.base, stage.MARKER)
        with self.assertRaises((OSError, ValueError)):
            self.run_stage()
        self.assert_unpublished()

    def test_oversize_decoded_output(self):
        self.encode(self.second + b"\0" * 512)
        with patch.object(stage, "MAX_UPPER", len(self.first)), self.assertRaisesRegex(ValueError, "target exceeds"):
            self.run_stage(target=sha(self.second + b"\0" * 512))
        self.assert_unpublished()

    def test_changed_disk_geometry_rejected(self):
        # Also a valid layout, but a different base device (4095 vs 4096 sectors).
        other = bytearray(self.second[:-512])
        struct.pack_into("<QQ", other, 16, 4095 * 512, 4095)
        other[4607] &= 0x7f
        self.encode(other)
        with self.assertRaisesRegex(ValueError, "layout differs"):
            self.run_stage(target=sha(other))
        self.assert_unpublished()

    def test_changed_format_not_marked_as_template(self):
        other = b"X" + self.second[1:]
        self.encode(other)
        with self.assertRaisesRegex(ValueError, "not a Tarit CoW"):
            self.run_stage(target=sha(other))
        self.assert_unpublished()


if __name__ == "__main__":
    unittest.main()
