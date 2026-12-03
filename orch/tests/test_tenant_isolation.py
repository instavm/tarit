"""Offline regression tests for the tenant soak driver. No daemon or KVM."""
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch
import urllib.error

if __package__:
    from .soak_phases import tenant_isolation as phase
else:
    from soak_phases import tenant_isolation as phase


KEYS = {"TARIT_SOAK_KEY_A": "a-key", "TARIT_SOAK_KEY_B": "b-key",
        "TARIT_SOAK_SERVICE_KEY": "service-key", "TARIT_SOAK_SERVICE_NAMESPACE": "svc"}


class TenantPhaseTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ctx = phase.Gate("http://unopened.invalid", "admin", str(Path(tmp.name) / "db"),
                              "vmm", 100, 6, 6, 8)
        self.db = sqlite3.connect(self.ctx.database, isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE vms(id, owner_key, status, runtime_jail_path, runtime_overlay_path, socket_path, pid);
            CREATE TABLE snapshots(snapshot_id, owner_key, path, overlay_path, ephemeral_owner_vm_id);
            CREATE TABLE shares(id, owner_key, revoked_at);
            CREATE TABLE volumes(id, owner_key);
            CREATE TABLE vm_quota_reservations(id, owner_key);
            CREATE TABLE vm_volume_attachments(vm_id, volume_id, owner_key, mode);
        """)

    def test_header_presence_and_strict_refusal(self):
        def answer(req, timeout):
            self.assertEqual(req.get_header("X-api-key"), "service-key")
            self.assertEqual(req.get_header("X-tarit-on-behalf-of"), assertion)
            raise urllib.error.HTTPError(req.full_url, code, "fixture", {},
                                         io.BytesIO(json.dumps(body).encode()))

        for assertion in (None, "", "svc.a", "svc." + "x" * 253, "soak-a"):
            gate = phase.client(self.ctx, "service-key", assertion)
            with self.subTest(assertion=assertion), patch("urllib.request.urlopen", answer):
                code, body = 403, {"error": "forbidden"}
                phase.denied(gate, "GET", "/v1/vms", None, 403, "forbidden")
                for code, body in [(200, {"error": "forbidden"}), (404, {"error": "forbidden"}),
                                   (403, {"error": "forbidden", "stdout": "tenant marker"}),
                                   (403, {"error": "forbidden: tenant marker"})]:
                    with self.assertRaises(AssertionError):
                        phase.denied(gate, "GET", "/v1/vms", None, 403, "forbidden")

    def test_quota_requires_two_real_owner_rows(self):
        t = phase.Tenant("svc.a", phase.client(self.ctx, "service-key", "svc.a"))
        t.gate.request = Mock(return_value=(403, {"error": "forbidden: tenant svc.a VM quota exceeded: max_vms 2"}))
        t.gate.vms = {"primary": None, "extra": None}
        self.db.executemany("INSERT INTO vms(id,owner_key,status) VALUES(?,?, 'running')",
                            [("primary", "svc.a"), ("extra", "svc.b")])
        with self.assertRaisesRegex(AssertionError, "wrong VMs at quota"):
            phase.quota(t)
        self.db.execute("UPDATE vms SET owner_key='svc.a' WHERE id='extra'")
        phase.quota(t)

    def test_foreign_probes_use_the_callers_key_and_the_victims_handles(self):
        actor = phase.Tenant("svc.a", phase.client(self.ctx, "service-key", "svc.a"))
        victim = phase.Tenant("svc.b", phase.client(self.ctx, "service-key", "svc.b"),
                              primary="source", volume="disk", share="link", snapshot="image")
        victim.gate.vms["source"] = phase.Vm("running", "private-proof")
        victim.gate.exec = Mock(return_value={"id": "result"})
        victim.gate.request = Mock(return_value=(200, {"stdout": "private-proof"}))
        cases = [
            ("read_vm", "GET", "/v1/vms/source", 403),
            ("exec", "POST", "/v1/execute", 403),
            ("fork", "POST", "/v1/vms/source/fork", 403),
            ("snapshot", "POST", "/v1/vms/source/snapshot", 403),
            ("restore", "POST", "/v1/restore", 404),
            ("attach", "POST", "/v1/vms", 404),
            ("delete_vm", "DELETE", "/v1/vms/source", 403),
            ("delete_snapshot", "DELETE", "/v1/snapshots/image", 404),
            ("delete_volume", "DELETE", "/v1/volumes/disk", 404),
            ("read_volume", "GET", "/v1/volumes/disk", 404),
            ("delete_share", "DELETE", "/v1/shares/link", 403),
            ("read_share", "GET", "/v1/shares/link", 403),
            ("result", "GET", "/v1/executions/result", 403),
        ]
        for action, method, path, status in cases:
            with self.subTest(action=action), patch.object(phase, "denied") as denied:
                phase.foreign_action(actor, victim, action)
                gate, verb, route, body, code, _ = denied.call_args.args
                self.assertEqual((gate, verb, route, code), (actor.gate, method, path, status))
                if action == "restore":
                    self.assertEqual(body["snapshot_id"], "image")
                if action == "attach":
                    self.assertEqual(body["volumes"], [{"volume_id": "disk", "mode": "read_write"}])
                if action == "exec":
                    self.assertEqual(body["vm_id"], "source")

    def test_list_leaks_include_revoked_shares(self):
        gate = phase.client(self.ctx, "service-key", "svc.a")
        t = phase.Tenant("svc.a", gate, primary="vm", snapshot="snap", volume="vol", share="share")
        gate.vms = {"vm": phase.Vm("running", "proof")}
        self.ctx._tenant_isolation = phase.Run([t], [])
        for collection in ("vms", "snapshots", "volumes", "shares"):
            rows = {"vms": [{"id": "vm"}], "snapshots": [{"snapshot_id": "snap", "source_vm_id": "vm"}],
                    "volumes": [{"id": "vol"}],
                    "shares": [{"id": "share", "vm_id": "vm", "owner_key": "svc.a", "revoked_at": None}]}
            rows[collection].append({"id": "other", "snapshot_id": "other", "owner_key": "svc.b",
                                     "revoked_at": "yesterday"})
            with self.subTest(collection=collection), patch.object(gate, "check_public_vm"), \
                    patch.object(phase, "listed", side_effect=lambda _, kind: rows[kind]):
                with self.assertRaisesRegex(AssertionError, "wrong|foreign"):
                    phase.check(self.ctx)

    def test_admin_restore_cannot_commit_behind_a_404(self):
        t = phase.Tenant("svc.b", phase.client(self.ctx, "service-key", "svc.b"), snapshot="snap")
        run = phase.Run([t], [])

        def admin_request(method, path, body=None, expected=200):
            if method == "GET":
                return 200, []
            self.assertEqual((method, path, body["snapshot_id"], expected), ("POST", "/v1/restore", "snap", 404))
            self.db.execute("INSERT INTO vms(id,owner_key,status) VALUES(?, 'admin','running')", (body["id"],))
            return 404, {"error": phase.SNAPSHOT_MISSING}

        with patch.object(self.ctx, "request", side_effect=admin_request):
            with self.assertRaisesRegex(AssertionError, "admin restore created a VM"):
                phase.check_admin_snapshot(self.ctx, run)
        self.assertEqual(self.db.execute("SELECT id FROM vms").fetchone(), (run.admin_candidate,))

    def test_shared_service_key_uses_four_distinct_invalid_assertions(self):
        def inspect_fixture(*_):
            attempts = self.ctx._tenant_isolation.invalid_headers
            self.assertEqual([(g.tenant_assertion, status) for g, status, _ in attempts], [
                (None, 403), ("", 400), ("svc." + "x" * 253, 400), ("soak-a", 403)])
            self.assertTrue(all(g.api_key == "service-key" for g, _, _ in attempts))
            raise InterruptedError("end of fixture inspection")

        with patch.dict(os.environ, KEYS), patch.object(phase.Gate, "request", return_value=(200, [])), \
                patch.object(phase.Gate, "create", side_effect=inspect_fixture):
            with self.assertRaisesRegex(InterruptedError, "end of fixture inspection"):
                phase.setup(self.ctx)

    def test_partial_setup_unwinds_unreturned_handles_and_keeps_other_tenant(self):
        self.db.execute("INSERT INTO volumes VALUES('unrelated','another-test')")
        self.db.execute("INSERT INTO shares VALUES('old','soak-a','yesterday')")
        deletes = []

        def request(gate, method, path, body=None, expected=200, timeout=180):
            if method == "GET":
                return 200, []
            if method == "POST" and path == "/v1/vms":
                self.db.execute("INSERT INTO vms(id,owner_key,status) VALUES(?, 'soak-a','running')",
                                (body["id"],))
                raise TimeoutError("dropped response after commit")
            kind, item = path.split("/")[-2:]
            self.assertEqual(method, "DELETE")
            deletes.append(kind)
            if kind == "vms":
                self.db.execute("DELETE FROM vms WHERE id=?", (item,))
                # An in-flight operation finishes while VM deletion serializes with it.
                self.db.execute("INSERT INTO snapshots VALUES('snap','soak-a','/unused',NULL,NULL)")
                self.db.execute("INSERT INTO shares VALUES('share','soak-a',NULL)")
                self.db.execute("INSERT INTO volumes VALUES('volume','soak-a')")
            elif kind == "shares":
                self.db.execute("UPDATE shares SET revoked_at='today' WHERE id=?", (item,))
            elif kind == "snapshots":
                self.db.execute("DELETE FROM snapshots WHERE snapshot_id=?", (item,))
            elif kind == "volumes":
                self.db.execute("DELETE FROM volumes WHERE id=?", (item,))
            else:
                self.fail(path)
            return 204, None

        with patch.dict(os.environ, KEYS), patch.object(phase.Gate, "request", request):
            with self.assertRaisesRegex(TimeoutError, "dropped response"):
                phase.setup(self.ctx)
            phase.teardown(self.ctx)  # Safe after setup has already unwound.
        self.assertEqual(deletes, ["vms", "shares", "snapshots", "volumes"])
        self.assertEqual(self.db.execute("SELECT id FROM volumes").fetchall(), [("unrelated",)])
        self.assertEqual(self.db.execute("SELECT revoked_at FROM shares WHERE id='old'").fetchone(),
                         ("yesterday",))

    def test_busy_fixture_refused_before_any_mutation(self):
        self.db.execute("INSERT INTO snapshots VALUES('existing','svc.b','/unused',NULL,NULL)")
        with patch.dict(os.environ, KEYS), patch.object(phase.Gate, "request", return_value=(200, [])) as request:
            with self.assertRaisesRegex(AssertionError, "fixture already in use"):
                phase.setup(self.ctx)
            phase.teardown(self.ctx)
            self.assertTrue(all(call.args[0] == "GET" for call in request.call_args_list))


if __name__ == "__main__":
    unittest.main()
