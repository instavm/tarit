import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parents[1] / "upgrade-preflight.py"

MANIFEST = dict(vmm_version="0.2.0", snapshot_versions_read=[1, 2], snapshot_version_written=2,
                state_abi=1, device_model_abi=2, architecture="x86_64", cpu_template="bare",
                cpu_template_digest="sha256:" + "1" * 64, agent_transport=2)
OK = dict(verified=True, compatible=True, legacy_without_manifest=False, recorded=False)
FAKE = """#!/usr/bin/env python3
import json, sys, pathlib, time
p = pathlib.Path(__file__)
if sys.argv[1:] == ["compat"]:
    data = json.loads(p.with_suffix(".json").read_text())
elif sys.argv[1:2] == ["snapshot-verify"] and len(sys.argv) == 3:
    data = json.loads(pathlib.Path(sys.argv[2]).read_text())
else:
    sys.exit(2)
if data == "slow":
    time.sleep(4)
if data == "refuse":
    print("SENSITIVE fixture error text", file=sys.stderr)
    sys.exit(1)
print(json.dumps(data))
"""


class TestPreflight(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.old = self.binary("old", MANIFEST)
        self.new = self.binary("candidate", dict(MANIFEST, vmm_version="0.3.0"))

    def binary(self, name, report):
        p = self.base / name
        p.write_text(FAKE)
        os.chmod(p, 0o700)
        p.with_suffix(".json").write_text(json.dumps(report))
        return p

    def invoke(self, *args, status=0):
        p = subprocess.run([sys.executable, str(CLI), "--current", self.old, "--candidate",
                            self.new, *args], capture_output=True, text=True)
        self.assertEqual(status, p.returncode, (p.stdout, p.stderr))
        self.assertNotIn(str(self.base), p.stdout)
        self.assertNotIn("SENSITIVE", p.stdout + p.stderr)
        return json.loads(p.stdout) if p.stdout else None

    def test_compatible_versions_with_explicitly_narrow_scope(self):
        evidence = self.invoke("--manifests-only")
        self.assertEqual(("pass", "manifests_only", 0),
                         (evidence["result"], evidence["scope"], evidence["snapshots_verified"]))

    def test_no_implicit_skip(self):
        self.invoke(status=2)

    def test_forward_only_reader_and_all_independent_mismatches(self):
        self.binary("candidate", dict(MANIFEST, snapshot_versions_read=[3], agent_transport=3,
                                      state_abi=4, architecture="different"))
        r = self.invoke("--manifests-only", status=1)
        self.assertEqual(set(r["mismatches"]), {"snapshot_version_written", "agent_transport",
                                               "state_abi", "architecture"})

    def test_invalid_manifests_hold_even_if_both_return_them(self):
        for field, value in (("snapshot_versions_read", [True]), ("state_abi", None),
                             ("cpu_template_digest", ""), ("agent_transport", "2")):
            with self.subTest(field=field):
                bad = dict(MANIFEST, **{field: value})
                self.binary("old", bad)
                self.binary("candidate", bad)
                self.assertEqual(self.invoke("--manifests-only", status=1)["reason"],
                                 "invalid_manifest:" + field)

    def test_snapshot_cli_uses_no_record_flag_and_no_shell(self):
        file = self.base / "-snapshot ; filename"
        file.write_text(json.dumps(OK))
        r = self.invoke("--snapshot", file)
        self.assertEqual(1, r["snapshots_verified"])
        self.assertEqual(file.read_text(), json.dumps(OK))

    def test_later_legacy_snapshot_is_not_success_even_when_verifier_exits_zero(self):
        first = self.base / "first"
        first.write_text(json.dumps(OK))
        legacy = self.base / "legacy"
        legacy.write_text(json.dumps(dict(OK, compatible=False, legacy_without_manifest=True)))
        r = self.invoke("--snapshot", first, "--snapshot", legacy, status=1)
        self.assertEqual((1, 2, "hold", "legacy_snapshot_without_manifest"),
                         (r["snapshots_verified"], r["snapshot_index"], r["result"], r["reason"]))

    def test_malformed_snapshot_report_refused(self):
        file = self.base / "file"
        file.write_text(json.dumps(dict(OK, verified=1)))
        self.assertEqual("snapshot_compatibility_not_verified",
                         self.invoke("--snapshot", file, status=1)["reason"])

    def test_keep_running_uses_active_daemon_not_a_candidate_default(self):
        metrics = self.base / "metrics"
        for data, ok, reason in [
            ("# HELP taritd_reap_on_shutdown old binary\ntaritd_up 1\n", False, "running_daemon_reap_setting_unknown"),
            ("taritd_reap_on_shutdown 1\n", False, "running_daemon_reaps_vms"),
            ("taritd_reap_on_shutdown 0\ntaritd_reap_on_shutdown 1\n", False, "running_daemon_reap_setting_unknown"),
            ("taritd_reap_on_shutdown NaN\n", False, "running_daemon_reap_setting_unknown"),
            ("taritd_up 1\ntaritd_reap_on_shutdown 0\n", True, None),
        ]:
            with self.subTest(data=data):
                metrics.write_text(data)
                r = self.invoke("--manifests-only", "--check-keep-running", metrics, status=0 if ok else 1)
                if ok:
                    self.assertIs(False, r["reap_on_shutdown"])
                else:
                    self.assertEqual(("hold", "running_daemon", reason), (r["result"], r["stage"], r["reason"]))

    def test_missing_scrape_is_not_treated_as_reap_disabled(self):
        r = self.invoke("--manifests-only", "--check-keep-running", self.base / "absent", status=1)
        self.assertEqual("running_metrics_unreadable", r["reason"])

    def test_nonzero_and_timeout_without_raw_stderr(self):
        for data, reason in (("refuse", "probe_nonzero"), ("slow", "probe_timeout")):
            with self.subTest(reason=reason):
                self.binary("candidate", data)
                self.assertEqual(reason, self.invoke("--manifests-only", "--timeout", "1",
                                                     status=1)["reason"])


if __name__ == "__main__":
    unittest.main()
