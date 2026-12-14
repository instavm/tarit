import unittest

from scripts.ci_scope import deferred


class ScopeTests(unittest.TestCase):
    def test_needs_confirmed_queue_and_nonempty_diff(self):
        for state in ("off", "unknown", ""):
            self.assertEqual(deferred([b"README.md"], state), set())
        self.assertEqual(deferred([], "on"), set())

    def test_independent_workspaces(self):
        self.assertEqual(deferred([b"orch/Cargo.lock", b"docs/index.md"], "on"), {"vmm"})
        self.assertEqual(deferred([b"vmm/crates/a.rs"], "on"), {"orch"})
        self.assertEqual(deferred([b"vmm/old", b"orch/new"], "on"), set())

    def test_only_docs_and_clients(self):
        paths = [b"sdk/python/client.py", b"site/index.html", b"docs/a\nb.md"]
        self.assertEqual(deferred(paths, "on"), {"orch", "vmm"})

    def test_shared_and_unknown_paths_force_full_checks(self):
        for path in (
            b"proto/src/lib.rs",
            b".github/workflows/ci.yml",
            b"rustfmt.toml",
            b"scripts/ci_scope.py",
            b"Makefile",
            b"new/workspace",
        ):
            with self.subTest(path=path):
                self.assertEqual(deferred([b"vmm/file", path], "on"), set())
