"""Offline verifier tests: these are not storage-backend qualification results."""

import errno
import hashlib
from pathlib import Path
import tempfile
import threading
import unittest
import uuid
from unittest.mock import patch

import storage_fault_witness as w


class WitnessTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.volume = str(uuid.uuid4())
        self.boot = str(uuid.uuid4())
        self.after = str(uuid.uuid4())

    def seed(self):
        return {"event": "block_write_synced", **w.block_seed(self.root, self.volume, self.boot)}

    def test_external_receipt_matches_new_boot(self):
        r = self.seed()
        w.block_verify(self.root, r, self.volume, self.after)
        with self.assertRaisesRegex(ValueError, "boot ID did not change"):
            w.block_verify(self.root, r, self.volume, self.boot)
        with self.assertRaisesRegex(ValueError, "same Tarit volume"):
            w.block_verify(self.root, r, str(uuid.uuid4()), self.after)

    def test_same_size_corruption_truncation_and_missing_rejected(self):
        r = self.seed()
        marker = self.root / w.name(r["run"])
        marker.write_bytes(b"x" * w.SIZE)
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            w.block_verify(self.root, r, self.volume, self.after)
        marker.write_bytes(b"x")
        with self.assertRaisesRegex(ValueError, "wrong-size"):
            w.block_verify(self.root, r, self.volume, self.after)
        marker.unlink()
        with self.assertRaises(FileNotFoundError):
            w.block_verify(self.root, r, self.volume, self.after)

    def test_marker_never_overwrites_and_verifier_refuses_symlink(self):
        r = self.seed()
        with self.assertRaises(FileExistsError):
            w.new_file(self.root, r["run"])
        marker = self.root / w.name(r["run"])
        moved = marker.rename(self.root / "saved")
        marker.symlink_to(moved)
        with self.assertRaises(OSError):
            w.block_verify(self.root, r, self.volume, self.after)
        with self.assertRaises(ValueError):
            w.name("../../foo")

    def test_failed_directory_flush_emits_no_receipt(self):
        with patch.object(w, "sync_dir", side_effect=OSError(errno.EIO, "dir flush")):
            with self.assertRaises(OSError):
                self.seed()

    def test_nfs_rejects_loopback_non_kerberos_and_local_routes(self):
        base = {"vers=4.1", "hard", "sec=krb5p"}
        with self.assertRaisesRegex(ValueError, "independent"):
            w.validate_nfs("nfs4", base | {"addr=127.0.0.1"})
        with self.assertRaisesRegex(ValueError, "krb5p"):
            w.validate_nfs("nfs4", {"vers=4.1", "hard", "sec=sys", "addr=192.0.2.1"})
        with patch.object(w.subprocess, "check_output", return_value='[{"dev":"lo","type":"local"}]'):
            with self.assertRaisesRegex(ValueError, "local NFS"):
                w.validate_nfs("nfs4", base | {"addr=192.0.2.1"})

    def test_stale_requires_estale_and_undamaged_replacement(self):
        run = str(uuid.uuid4())
        (self.root / w.name(run)).write_bytes(b"new")
        for err in (errno.EIO, errno.ESTALE):
            with self.subTest(err=err), patch.object(w, "sync_record", side_effect=OSError(err, "fault")):
                if err == errno.EIO:
                    with self.assertRaises(OSError):
                        w.stale_check(self.root, run, None, b"new")
                else:
                    w.stale_check(self.root, run, None, b"new")
                    with self.assertRaisesRegex(ValueError, "unchanged replacement"):
                        w.stale_check(self.root, run, None, b"bad")
        with patch.object(w, "sync_record"):
            with self.assertRaisesRegex(ValueError, "did not return ESTALE"):
                w.stale_check(self.root, run, None, b"new")

    def test_outage_rejects_immediate_fsync(self):
        run = str(uuid.uuid4())
        with w.new_file(self.root, run) as f:
            with self.assertRaisesRegex(ValueError, "during the confirmed outage"):
                w.outage_check(self.root, run, f, seconds=2, deadline=2)

    def test_outage_requires_pending_then_acknowledged_match(self):
        run = str(uuid.uuid4())
        restored = threading.Event()
        orig = w.sync_record

        def blocked_write(f, data):
            if not restored.wait(2):
                raise OSError("fixture timed out")
            orig(f, data)

        with w.new_file(self.root, run) as f, patch.object(w, "sync_record", blocked_write):
            with patch.object(w, "emit", side_effect=lambda *a, **kw: restored.set()) as output:
                digest = w.outage_check(self.root, run, f, seconds=0.02, deadline=2)
            output.assert_called_once_with("write_still_pending", seconds=0.02)
            self.assertEqual(digest, hashlib.sha256((self.root / w.name(run)).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
