"""Unprivileged checks for the qualification harness, not VM migration tests."""
import importlib.util
import os
from pathlib import Path
import socket
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("jailed", Path(__file__).with_name("live-migration-jailed.py"))
jailed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jailed)


class HarnessTests(unittest.TestCase):
    def test_socket_link_is_one_endpoint_on_linux(self):
        with tempfile.TemporaryDirectory() as t, socket.socket(socket.AF_UNIX) as listener:
            path, alias = Path(t) / "d", Path(t) / "s"
            listener.bind(str(path))
            path.chmod(0o600)
            listener.listen()
            jailed.link_listener(path, alias, os.getuid())
            with socket.socket(socket.AF_UNIX) as c:
                c.connect(str(alias))
                with listener.accept()[0] as peer:
                    c.sendall(b"x")
                    self.assertEqual(peer.recv(1), b"x")
            with self.assertRaises(FileExistsError):
                jailed.link_listener(path, alias, os.getuid())

    def test_wrong_type_owner_mode_or_symlink_is_refused(self):
        with tempfile.TemporaryDirectory() as t, socket.socket(socket.AF_UNIX) as listener:
            path, alias = Path(t) / "d", Path(t) / "s"
            path.touch()
            with self.assertRaises(RuntimeError):
                jailed.link_listener(path, alias, os.getuid())
            path.unlink()
            listener.bind(str(path))
            path.chmod(0o666)
            with self.assertRaises(RuntimeError):
                jailed.link_listener(path, alias, os.getuid())
            path.chmod(0o600)
            with self.assertRaises(RuntimeError):
                jailed.link_listener(path, alias, os.getuid() + 1)
            sym = Path(t) / "link"
            sym.symlink_to(path)
            with self.assertRaises(RuntimeError):
                jailed.link_listener(sym, alias, os.getuid())
            self.assertFalse(alias.exists())

    def test_every_confinement_check_is_required(self):
        base = dict(Uid="1000 " * 4, Gid="1001 " * 4, Seccomp="2", NoNewPrivs="1",
                    CapInh="0", CapPrm="0", CapEff="0", CapBnd="0", CapAmb="0")
        jailed.validate_status(base, 1000, 1001)
        for k in base:
            with self.subTest(k=k), self.assertRaises(RuntimeError):
                jailed.validate_status({**base, k: "3"}, 1000, 1001)


if __name__ == "__main__":
    unittest.main()
