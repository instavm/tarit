#!/usr/bin/env python3
"""Read-only upgrade gate for same-host VMM binaries and explicitly selected full snapshots."""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

MATCH = ("state_abi", "device_model_abi", "architecture", "cpu_template",
         "cpu_template_digest", "agent_transport")


class Refusal(Exception):
    """Safe diagnostic: never contains subprocess output, snapshot paths or credentials."""


def probe(binary, args, timeout):
    # Both binaries are operator-supplied, trusted local files. No shell, no --record.
    try:
        result = subprocess.run([str(Path(binary).absolute()), *args], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        raise Refusal("probe_timeout") from e
    except OSError as e:
        raise Refusal("probe_not_executable") from e
    if result.returncode:
        raise Refusal("probe_nonzero")
    try:
        obj = json.loads(result.stdout)
    except (ValueError, UnicodeError) as e:
        raise Refusal("invalid_probe_json") from e
    if not isinstance(obj, dict):
        raise Refusal("invalid_probe_json")
    return obj


def manifest(m):
    def unsigned(value, bits):
        return type(value) is int and 0 < value < (1 << bits)
    for field in ("state_abi", "device_model_abi", "snapshot_version_written"):
        if not unsigned(m.get(field), 16):
            raise Refusal("invalid_manifest:" + field)
    if not unsigned(m.get("agent_transport"), 32):
        raise Refusal("invalid_manifest:agent_transport")
    reads = m.get("snapshot_versions_read")
    if not isinstance(reads, list) or not reads or not all(unsigned(v, 16) for v in reads):
        raise Refusal("invalid_manifest:snapshot_versions_read")
    for field in ("vmm_version", "cpu_template", "architecture"):
        if not isinstance(m.get(field), str) or not m[field].strip():
            raise Refusal("invalid_manifest:" + field)
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", str(m.get("cpu_template_digest", ""))):
        raise Refusal("invalid_manifest:cpu_template_digest")
    return m


def check_reap(scrape):
    # Consume one fresh, single-target scrape, NOT the environment for a future process.
    values = []
    try:
        with open(scrape, encoding="utf8") as stream:
            for line in stream:
                parts = line.split()
                if parts and parts[0] == "taritd_reap_on_shutdown":
                    values.append(parts[1:])
                    if len(values) > 1:
                        break
    except (OSError, UnicodeError) as e:
        raise Refusal("running_metrics_unreadable") from e
    if values == [["1"]]:
        raise Refusal("running_daemon_reaps_vms")
    if values != [["0"]]:
        raise Refusal("running_daemon_reap_setting_unknown")


def gate(args, evidence):
    if args.check_keep_running:
        evidence["stage"] = "running_daemon"
        check_reap(args.check_keep_running)
        evidence["reap_on_shutdown"] = False
    evidence["stage"] = "current_manifest"
    old = manifest(probe(args.current, ["compat"], args.timeout))
    evidence["current_version"] = old["vmm_version"]
    evidence["stage"] = "candidate_manifest"
    new = manifest(probe(args.candidate, ["compat"], args.timeout))
    evidence["candidate_version"] = new["vmm_version"]
    evidence["stage"] = "compare"
    mismatch = [f for f in MATCH if old[f] != new[f]]
    if old["snapshot_version_written"] not in new["snapshot_versions_read"]:
        mismatch.append("snapshot_version_written")
    if mismatch:
        evidence["mismatches"] = mismatch
        raise Refusal("incompatible_manifests")
    for i, snapshot in enumerate(args.snapshot or [], start=1):
        evidence.update(stage="snapshot", snapshot_index=i)
        # Absolute path avoids option interpretation even for names beginning with '-'.
        report = probe(args.candidate, ["snapshot-verify", str(Path(snapshot).absolute())], args.timeout)
        if report.get("legacy_without_manifest") is True:
            raise Refusal("legacy_snapshot_without_manifest")
        if (report.get("verified") is not True or report.get("compatible") is not True
                or report.get("recorded") is not False or report.get("legacy_without_manifest") is not False):
            raise Refusal("snapshot_compatibility_not_verified")
        evidence["snapshots_verified"] += 1
    evidence.pop("snapshot_index", None)
    evidence.update(stage="complete", result="pass")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--current", required=True, help="installed trusted vmm binary")
    p.add_argument("--candidate", required=True, help="new trusted vmm binary")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--snapshot", action="append", help="full snapshot; repeat for each file")
    group.add_argument("--manifests-only", action="store_true", help="explicitly omit snapshot coverage")
    p.add_argument("--check-keep-running", metavar="METRICS",
                   help="hold unless this fresh single-node /metrics scrape reports reap=0")
    p.add_argument("--timeout", type=int, default=300, help="maximum seconds per local probe")
    args = p.parse_args()
    if args.timeout < 1:
        p.error("--timeout must be positive")
    evidence = dict(event="tarit.vmm.upgrade_preflight", schema=1, result="hold",
                    scope="manifests_only" if args.manifests_only else "specified_snapshots",
                    snapshots_requested=len(args.snapshot or []), snapshots_verified=0)
    try:
        gate(args, evidence)
    except Refusal as e:
        evidence["reason"] = str(e)
    print(json.dumps(evidence, sort_keys=True))
    return 0 if evidence["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
