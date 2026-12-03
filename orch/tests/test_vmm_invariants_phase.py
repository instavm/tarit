"""Local regression tests for the VMM soak, with a synthetic procfs and no daemon."""
from contextlib import closing
import os
from pathlib import Path
import random
import shutil
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from soak_phases import vmm_invariants as phase


class ProcCheck(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.procfs = root / "proc"
        self.proc = self.procfs / "20"
        self.daemon = self.procfs / "10"
        self.jail = root / "tarit-a"
        self.jail.mkdir()
        self.configured = root / "release-vmm"
        self.configured.write_bytes(b"candidate")
        self.staged = self.jail / "vmm"
        self.staged.write_bytes(b"candidate")
        self.staged.chmod(0o555)
        self.kvm = root / "test-kvm-device"
        self.kvm.touch()
        self.ctx = phase.Gate("", "", str(root / "db"), str(self.configured), 300000, 4, 4, 8)
        with closing(sqlite3.connect(self.ctx.database)) as db, db:
            db.execute("create table vms (id, status, pid, vcpus, runtime_jail_path, runtime_overlay_path)")
            db.execute("insert into vms values ('a', 'running', 20, 1, ?, null)", (str(self.jail),))
        self._process(self.daemon, "taritd", 1)
        self._process(self.proc, "vmm", 10)
        (self.proc / "exe").symlink_to(self.staged)
        (self.proc / "root").symlink_to(self.jail)
        for fd in ("0", "1", "2"):
            (self.daemon / "fd" / fd).symlink_to("/dev/null")
            (self.proc / "fd" / fd).symlink_to("/dev/null")
        (self.proc / "fd/9").symlink_to(self.kvm)
        (self.proc / "task/20").mkdir(parents=True)
        self._thread("20", "2")
        self._thread("21", "2")
        (self.proc / "environ").write_bytes(b"TMPDIR=/tmp\0VMM_KVM_FD=9\0")
        (self.proc / "limits").write_text("Max open files            4096             4096             files\n")
        (self.proc / "mountinfo").write_text("11 10 0:1 / / rw - ext4 device rw\n")
        proc_patch = patch.object(phase, "PROC", self.procfs)
        proc_patch.start()
        self.addCleanup(proc_patch.stop)
        # Only the device path is synthetic. The fd checker still compares real inode identities.
        samefile = Path.samefile
        device_patch = patch.object(Path, "samefile",
                                    lambda path, other: samefile(path, self.kvm if other == "/dev/kvm" else other))
        device_patch.start()
        self.addCleanup(device_patch.stop)

    def _process(self, proc, name, parent):
        (proc / "fd").mkdir(parents=True)
        (proc / "ns").mkdir()
        (proc / "ns/mnt").touch()
        (proc / "status").write_text(f"PPid:\t{parent}\nUid:\t{os.getuid()}  {os.getuid()}  0  0\nSeccomp_filters: 1\n")
        cmd = [name, "serve", "--jail", str(self.jail)]
        (proc / "cmdline").write_bytes(b"\0".join(os.fsencode(arg) for arg in cmd) + b"\0")

    def _thread(self, tid, mode, depth=3, flags=0):
        task = self.proc / "task" / tid
        task.mkdir(exist_ok=True)
        (task / "stat").write_text(f"{tid} (name with ) space) S 0 0 0 0 0 {flags} 0")
        (task / "status").write_text(f"Name:\tworker\nSeccomp:\t{mode}\nSeccomp_filters:\t{depth}\n")

    def test_live_scan_and_exiting_thread(self):
        (self.proc / "task/22").mkdir()
        self._thread("23", "0", depth=0, flags=0x4000)
        phase.check(self.ctx)
        self._thread("21", "0")
        with self.assertRaisesRegex(AssertionError, "21.*expected 2"):
            phase.check(self.ctx)
        self._thread("21", "2", depth=1)
        with self.assertRaisesRegex(AssertionError, "21.*baseline"):
            phase.check(self.ctx)

    def test_staged_identity_digest_and_root(self):
        self.staged.chmod(0o755)
        self.staged.write_bytes(b"altered")
        with self.assertRaisesRegex(AssertionError, "SHA-256"):
            phase.check(self.ctx)
        self.staged.write_bytes(self.configured.read_bytes())
        (self.proc / "exe").unlink()
        (self.proc / "exe").symlink_to(self.configured)
        with self.assertRaisesRegex(AssertionError, "not executing"):
            phase.check(self.ctx)
        (self.proc / "exe").unlink()
        (self.proc / "exe").symlink_to(self.staged)
        (self.proc / "root").unlink()
        (self.proc / "root").symlink_to(self.jail.parent)
        with self.assertRaisesRegex(AssertionError, "expected root"):
            phase.check(self.ctx)

    def test_fd_kinds_count_and_limit(self):
        (self.proc / "fd/14").symlink_to(self.configured)
        with self.assertRaisesRegex(AssertionError, "unexpected VMM descriptor"):
            phase.check(self.ctx)
        (self.proc / "fd/14").unlink()
        (self.proc / "fd/14").symlink_to("anon_inode:[userfaultfd]")
        (self.proc / "fd/15").symlink_to("anon_inode:[userfaultfd]")
        with self.assertRaisesRegex(AssertionError, "2 descriptors"):
            phase.check(self.ctx)
        (self.proc / "fd/15").unlink()
        (self.proc / "limits").write_text("Max open files   unlimited   unlimited   files\n")
        with self.assertRaisesRegex(AssertionError, "NOFILE"):
            phase.check(self.ctx)

    def test_socket_identity_and_duplicate_asset(self):
        (self.proc / "fd/14").symlink_to("socket:[100]")
        (self.proc / "net").mkdir()
        table = self.proc / "net/unix"
        table.write_text("header\n0: 2 0 00010000 0001 01 100 /run/vmm.sock\n")
        phase.check(self.ctx)
        table.write_text("header\n0: 2 0 00010000 0001 01 100 /other.sock\n")
        with self.assertRaisesRegex(AssertionError, "unexpected Unix socket"):
            phase.check(self.ctx)
        (self.proc / "fd/14").unlink()
        rootfs = self.jail / "assets/rootfs"
        rootfs.parent.mkdir()
        rootfs.touch()
        (self.proc / "fd/14").symlink_to(rootfs)
        phase.check(self.ctx)
        (self.proc / "fd/15").symlink_to(rootfs)
        with self.assertRaisesRegex(AssertionError, "extra descriptors for rootfs"):
            phase.check(self.ctx)

    def test_environment_and_unregistered_staged_copy(self):
        env_file = self.proc / "environ"
        original = env_file.read_bytes()
        env_file.write_bytes(original + b"TARIT_API_KEY=secret\0")
        with self.assertRaisesRegex(AssertionError, "unexpected environment keys"):
            phase.check(self.ctx)
        env_file.write_bytes(original + b"TARIT_TEST_UFFD_MAPPING_EVENT=1\0")
        with self.assertRaisesRegex(AssertionError, "unexpected environment keys"):
            phase.check(self.ctx)
        self.ctx.vmm_test_failpoints = True
        phase.check(self.ctx)
        rogue = self.procfs / "30"
        self._process(rogue, "vmm", 10)
        (rogue / "exe").symlink_to(self.staged)
        with self.assertRaisesRegex(AssertionError, "unaccounted VMM"):
            phase.check(self.ctx)

    def test_namespace_waiter_is_distinct_from_serving_process(self):
        cmdline = self.proc / "cmdline"
        cmdline.write_bytes(cmdline.read_bytes() + b"--pid-namespace\0")
        child = self.procfs / "22"
        shutil.copytree(self.proc, child, symlinks=True)
        (child / "status").write_text("PPid: 20\nNSpid: 22 1\n")
        (child / "ns/pid").touch()
        (self.proc / "ns/pid").touch()
        (self.proc / "ns/mnt").unlink()
        (self.proc / "ns/mnt").symlink_to(self.daemon / "ns/mnt")
        (self.daemon / "root").symlink_to(self.jail.parent)
        (self.proc / "root").unlink()
        (self.proc / "root").symlink_to(self.jail.parent)
        (self.proc / "status").write_text(
            "PPid: 10\nUid: 300000 300000 300000 300000\nNoNewPrivs: 1\nSeccomp_filters: 1\n"
            "CapAmb: 0\nCapBnd: 0\nCapEff: 0\nCapInh: 0\nCapPrm: 0\n"
        )
        shutil.rmtree(self.proc / "task/21")
        (self.proc / "fd/4").symlink_to("pipe:[975]")
        (self.proc / "fdinfo").mkdir()
        (self.proc / "fdinfo/4").write_text("flags: 02004001\n")
        with self.assertRaisesRegex(AssertionError, "expected root.*wait launcher=True"):
            phase.check(self.ctx)
        self.ctx.vmm_check_wait_launcher = True
        phase.check(self.ctx)
        (child / "task/21/status").write_text("Name: worker\nSeccomp: 0\n")
        with self.assertRaisesRegex(AssertionError, "22/task/21.*expected 2"):
            phase.check(self.ctx)


class LifecycleFixture(phase.Gate):
    """Keep the real Gate model and helpers with a local SQLite database."""
    def __init__(self, root):
        super().__init__("", "", str(root / "db"), str(root / "vmm"), 300000, 4, 4, 8)
        self._vmm_invariants = phase.Run()
        self.api = {}
        self.calls = []
        self.unreported_snapshot = False
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("create table vms (id, status, pid, runtime_jail_path)")
            db.execute("create table snapshots (vm_id, snapshot_id, path, overlay_path)")

    def request(self, method, path, body=None, expected=200, timeout=180):
        self.calls.append((method, path))
        parts = path.strip("/").split("/")
        id_ = parts[2] if len(parts) > 2 else None
        action = parts[-1]
        with closing(sqlite3.connect(self.database)) as db, db:
            result = None
            if method == "DELETE" and parts[1] == "snapshots":
                db.execute("delete from snapshots where snapshot_id=?", (id_,))
                status = 204
            elif method == "DELETE":
                self.api.pop(id_, None)
                db.execute("delete from vms where id=?", (id_,))
                status = 204
            elif method == "GET":
                result = self.api.get(id_)
                status = 200 if result else 404
            elif action == "execute":
                result = {"status": "completed", "exit_code": 0, "stdout": self.vms[body["vm_id"]].proof}
                status = 200
            elif action == "snapshot":
                sid = str(phase.uuid.uuid4())
                db.execute("insert into snapshots values (?, ?, ?, null)", (id_, sid, self.database + sid))
                db.commit()
                if self.unreported_snapshot:
                    raise TimeoutError("response lost after commit")
                result, status = {"snapshot_id": sid}, 200
            elif action in ("hibernate", "resume"):
                state = "hibernated" if action == "hibernate" else "running"
                self.api[id_]["status"] = state
                db.execute("update vms set status=? where id=?", (state, id_))
                result, status = self.api[id_], 200
            else:
                child = body["id"]
                result = {"id": child, "status": "running", "startup_path": "cold" if action == "vms"
                          else "snapshot_restore", "memory_mib": 256, "vcpus": 1, "revision": 1}
                self.api[child] = result
                db.execute("insert into vms values (?, 'running', null, null)", (child,))
                if action == "fork":
                    result = {"source_vm_id": id_, "vm": result}
                status = 201
        assert status in (expected if isinstance(expected, set) else {expected}), (method, path, status)
        return status, result


class Churn(unittest.TestCase):
    def test_coverage_bounded_cleanup_and_lost_snapshot_reply(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as tmp:
            root = Path(tmp)
            ctx = LifecycleFixture(root)
            (root / "proc").mkdir()
            rng = random.Random(7)
            with patch.object(phase, "PROC", root / "proc"), patch.object(phase, "check"):
                for _ in range(9):
                    phase.step(ctx, rng)
                    self.assertLessEqual(len(ctx.api), 2)
                for action in ("fork", "restore", "hibernate", "resume", "snapshot"):
                    self.assertEqual(sum(p.endswith("/" + action) for m, p in ctx.calls if m == "POST"), 3)
                ctx._vmm_invariants.actions = ["restore"]
                ctx.unreported_snapshot = True
                with self.assertRaises(TimeoutError):
                    phase.step(ctx, rng)
                phase.teardown(ctx)
                phase.teardown(ctx)
            self.assertFalse(ctx.api or ctx.vms or ctx.snapshots or ctx.snapshot_balloon_targets)
            self.assertEqual(phase._rows(ctx, "select * from snapshots"), [])


if __name__ == "__main__":
    unittest.main()
