#!/usr/bin/env python3
"""Unit tests for the soak phase loader, driver loop, host leak accounting and
the pure parts of the sandbox_ops phase. No taritd or KVM needed:

    python3 orch/tests/test_soak_phases.py
"""

from __future__ import annotations

import contextlib
import io
import os
import random
import sys
import tempfile
import types
import urllib.error
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import soak_phases  # noqa: E402
from soak_phases import PhaseError  # noqa: E402
from soak_phases import __main__ as driver  # noqa: E402
from soak_phases import _host as host  # noqa: E402
from soak_phases import sandbox_ops as ops  # noqa: E402


def fake_phase(name: str, requires=(), events=None, fail_step=None):
    module = types.ModuleType(name)
    module.PHASE = name
    module.REQUIRES = set(requires)
    events = events if events is not None else []

    def setup(ctx):
        events.append(("setup", name))

    def step(ctx, rng):
        events.append(("step", name, rng.random()))
        if fail_step is not None and sum(1 for item in events if item[:2] == ("step", name)) == fail_step:
            raise AssertionError(f"{name} step failed on purpose")

    def check(ctx):
        events.append(("check", name))

    def teardown(ctx):
        events.append(("teardown", name))

    module.setup, module.step, module.check, module.teardown = setup, step, check, teardown
    return module


class LoaderTests(unittest.TestCase):
    def test_discovers_phase_modules_and_ignores_helpers(self) -> None:
        names = soak_phases.phase_names()
        self.assertIn("sandbox_ops", names)
        self.assertNotIn("_host", names)
        self.assertNotIn("__main__", names)
        self.assertNotIn("__init__", names)

    def test_discovery_in_a_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for name in ("alpha.py", "beta_2.py", "_helper.py", "Bad.py", "notes.txt", "x.sh",
                         "test_alpha.py"):
                open(os.path.join(directory, name), "w").close()
            self.assertEqual(soak_phases.phase_names(directory), ["alpha", "beta_2"])

    def test_loads_and_validates_sandbox_ops(self) -> None:
        module = soak_phases.load_phase("sandbox_ops")
        self.assertEqual(module.PHASE, "sandbox_ops")
        self.assertEqual(module.REQUIRES, {"guest_agent"})

    def test_unknown_and_invalid_names_fail(self) -> None:
        with self.assertRaisesRegex(PhaseError, "unknown phase 'nope'"):
            soak_phases.load_phase("nope")
        with self.assertRaisesRegex(PhaseError, "invalid phase name"):
            soak_phases.load_phase("../x")

    def test_contract_violations(self) -> None:
        module = fake_phase("good")
        soak_phases.validate(module, "good")
        with self.assertRaisesRegex(PhaseError, "PHASE"):
            soak_phases.validate(module, "other")
        del module.check
        with self.assertRaisesRegex(PhaseError, "check"):
            soak_phases.validate(module, "good")
        module = fake_phase("good")
        module.REQUIRES = ["net"]
        with self.assertRaisesRegex(PhaseError, "REQUIRES"):
            soak_phases.validate(module, "good")

    def test_select_skips_unmet_requirements_with_reasons(self) -> None:
        modules = {
            "a": fake_phase("a"),
            "b": fake_phase("b", {"net"}),
            "c": fake_phase("c", {"service_key", "guest_agent"}),
        }
        runnable, skipped = soak_phases.select(["a", "b", "c"], {"guest_agent"}, modules.__getitem__)
        self.assertEqual([module.PHASE for module in runnable], ["a"])
        reasons = dict(skipped)
        self.assertIn("net (not provided by this run)", reasons["b"])
        self.assertIn("service_key (not declared", reasons["c"])
        self.assertNotIn("guest_agent", reasons["c"])

    def test_upper_case_requirements_are_environment_variables(self) -> None:
        module = fake_phase("t", {"TARIT_SOAK_KEY_A", "admin_key"})
        self.assertEqual(soak_phases.unmet(module, set(), {"TARIT_SOAK_KEY_A": "k"}), ["admin_key"])
        self.assertEqual(soak_phases.unmet(module, {"admin_key"}, {"TARIT_SOAK_KEY_A": " "}),
                         ["TARIT_SOAK_KEY_A"])
        self.assertIn("environment variable not set",
                      soak_phases.skip_reason(module, {"admin_key"}, {}))

    def test_parse_names(self) -> None:
        self.assertEqual(soak_phases.parse_names("a, b,,a c"), ["a", "b", "c"])
        self.assertEqual(soak_phases.parse_names(""), [])


GATE_ARGS = [
    "--base-url", "http://127.0.0.1:9", "--api-key", "k", "--database", "/nonexistent/fleet.db",
    "--vmm", "/bin/true", "--jail-uid-base", "300000", "--jail-uid-count", "4",
    "--max-vms", "4", "--max-snapshots", "8",
]


class DriverTests(unittest.TestCase):
    def run_driver(self, modules, extra):
        def fake_select(names, capabilities):
            return soak_phases.select(names, capabilities, modules.__getitem__)

        output = io.StringIO()
        with mock.patch.object(driver, "select", fake_select), \
                mock.patch.object(driver, "install_signal_handlers", lambda: None), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            status = driver.main(GATE_ARGS + ["--no-host-checks"] + extra)
        return status, output.getvalue()

    def test_parse_args_matches_the_lifecycle_gate_cli(self) -> None:
        args = driver.parse_args(GATE_ARGS + ["--seeds", "7,8", "--steps", "3",
                                              "--duration-seconds", "60", "--phases", "a,b"])
        self.assertEqual(args.seed_values, [7, 8])
        self.assertEqual(args.phase_names, ["a", "b"])
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            driver.parse_args(GATE_ARGS + ["--seeds", "x", "--phases", "a"])
        with mock.patch.dict(os.environ, {"TARIT_SOAK_PHASES": ""}), \
                self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            driver.parse_args(GATE_ARGS)

    def test_round_robin_seeds_and_reproducible_rngs(self) -> None:
        self.assertEqual([driver.round_seed([7, 8, 9], index) for index in range(5)], [7, 8, 9, 7, 8])
        self.assertEqual(driver.phase_rng(7, "a", 3).random(), driver.phase_rng(7, "a", 3).random())
        self.assertNotEqual(driver.phase_rng(7, "a", 3).random(), driver.phase_rng(7, "b", 3).random())

    def test_together_checks_every_phase_after_every_step_then_tears_down(self) -> None:
        events: list = []
        modules = {"a": fake_phase("a", events=events), "b": fake_phase("b", events=events),
                   "n": fake_phase("n", {"net"}, events=events)}
        clock = iter(range(0, 1000))
        with mock.patch.object(driver.time, "monotonic", lambda: next(clock)):
            status, output = self.run_driver(
                modules, ["--phases", "a,b,n", "--steps", "2", "--duration-seconds", "9",
                          "--mode", "together"])
        self.assertEqual(status, 0, output)
        self.assertIn("SOAK_PHASE_SKIP phase=n reason=requires net", output)
        self.assertIn("SOAK_PHASES_PASS phases=a,b mode=together skipped=n", output)
        self.assertEqual(events[:2], [("setup", "a"), ("setup", "b")])
        steps = [item for item in events if item[0] == "step"]
        self.assertGreaterEqual(len(steps), 2)
        first = events.index(steps[0])
        self.assertEqual(events[first + 1:first + 3], [("check", "a"), ("check", "b")])
        self.assertEqual(events[-2:], [("teardown", "b"), ("teardown", "a")])
        self.assertNotIn(("setup", "n"), events)

    def test_sequential_runs_each_phase_alone_in_its_share(self) -> None:
        events: list = []
        modules = {"a": fake_phase("a", events=events), "b": fake_phase("b", events=events)}
        clock = iter(range(0, 1000))
        with mock.patch.object(driver.time, "monotonic", lambda: next(clock)):
            status, output = self.run_driver(modules, ["--phases", "a,b", "--duration-seconds", "20"])
        self.assertEqual(status, 0, output)
        kinds = [(item[0], item[1]) for item in events]
        self.assertEqual(kinds[0], ("setup", "a"))
        a_down, b_up = kinds.index(("teardown", "a")), kinds.index(("setup", "b"))
        self.assertLess(a_down, b_up)
        self.assertTrue(all(name == "a" for _, name in kinds[:a_down + 1]))
        self.assertTrue(all(name == "b" for _, name in kinds[b_up:]))
        self.assertIn(("step", "b"), kinds)
        self.assertIn("mode=sequential", output)

    def test_failure_still_tears_down_every_phase(self) -> None:
        events: list = []
        modules = {"a": fake_phase("a", events=events, fail_step=2), "b": fake_phase("b", events=events)}
        status, output = self.run_driver(modules, ["--phases", "a,b", "--duration-seconds", "30",
                                                   "--mode", "together"])
        self.assertEqual(status, 1)
        self.assertIn("FAIL at round=0 seed=7 phase=a step=1", output)
        self.assertIn("SOAK_PHASES_FAIL", output)
        self.assertEqual(events[-2:], [("teardown", "b"), ("teardown", "a")])

    def test_sequential_failure_stops_after_that_phase_teardown(self) -> None:
        events: list = []
        modules = {"a": fake_phase("a", events=events, fail_step=1), "b": fake_phase("b", events=events)}
        status, output = self.run_driver(modules, ["--phases", "a,b", "--duration-seconds", "30"])
        self.assertEqual(status, 1)
        self.assertEqual(events[-1], ("teardown", "a"))
        self.assertNotIn(("setup", "b"), events)

    def test_all_skipped_is_a_failure(self) -> None:
        status, output = self.run_driver({"n": fake_phase("n", {"net"})}, ["--phases", "n"])
        self.assertEqual(status, 1)
        self.assertIn("SOAK_PHASES_FAIL reason=all-skipped", output)

    def test_unknown_phase_is_a_failure(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = driver.main(GATE_ARGS + ["--no-host-checks", "--phases", "no_such_phase"])
        self.assertEqual(status, 2)
        self.assertIn("unknown phase 'no_such_phase'", output.getvalue())


class FakeView(host.HostView):
    def __init__(self, processes, taps=frozenset(), chains=frozenset(), jails=frozenset(),
                 files=None, fds=10, rss=100 << 20, free=10 << 30, environ=None) -> None:
        super().__init__(proc_root="/nonexistent", sys_net="/nonexistent")
        self.state = dict(processes=processes, taps=set(taps), chains=set(chains),
                          jails=set(jails), files=dict(files or {}), fds=fds, rss=rss,
                          free=free, environ=environ or {})

    def processes(self):
        return list(self.state["processes"])

    def fd_count(self, pid):
        return self.state["fds"]

    def rss_bytes(self, pid):
        return self.state["rss"]

    def environ(self, pid):
        return self.state["environ"].get(pid, {})

    def taps(self):
        return set(self.state["taps"])

    def ingress_chains(self):
        return set(self.state["chains"])

    def listdir(self, path):
        return set(self.state["jails"])

    def files_under(self, path):
        return {name: size for name, size in self.state["files"].items() if name.startswith(path)}

    def free_bytes(self, path):
        return self.state["free"]


class HostTests(unittest.TestCase):
    RUN = "/t/tarit-sm.abc"
    VM_A = "11111111-1111-4111-8111-111111111111"

    def monitor(self, view, facts, net=False):
        return host.HostMonitor(
            database=f"{self.RUN}/fleet.db", vmm="/opt/vmm", taritd="/opt/taritd",
            run_dir=self.RUN, socket_dir=f"{self.RUN}/sockets", jail_base=f"{self.RUN}/jails",
            storage_path=self.RUN, net=net, limits=host.Limits(), view=view,
            facts=lambda database: facts[0], self_pid=50, log=lambda line: None,
        )

    def processes(self, vmm_pids=(200,), extra=()):
        procs = [host.Process(1, 0, "/sbin/init", "init"),
                 host.Process(40, 1, "/bin/bash", "bash gate"),
                 host.Process(50, 40, "/usr/bin/python3", f"python3 driver --database {self.RUN}/fleet.db"),
                 host.Process(100, 40, "/opt/taritd", "taritd serve")]
        procs += [host.Process(pid, 100, "/opt/vmm", f"vmm serve {self.RUN}/jails/x") for pid in vmm_pids]
        procs += list(extra)
        return procs

    def test_parsers(self) -> None:
        status = host.parse_status("Name:\ttaritd\nPPid:\t1\nVmRSS:\t  2048 kB\n")
        self.assertEqual(status["PPid"], "1")
        self.assertEqual(host.parse_rss_bytes(status), 2048 * 1024)
        listing = ("table netdev taritd_ingress {\n\tchain insta3 {\n\t\ttype filter hook ingress\n\t}\n}\n"
                   "table netdev other {\n\tchain insta4 {\n\t}\n}\ntable netdev taritd_ingress_5 {\n\tchain ingress {\n\t}\n}\n")
        self.assertEqual(host.parse_ingress_chains(listing),
                         {"taritd_ingress insta3", "taritd_ingress_5 ingress"})
        procs = self.processes(extra=[host.Process(201, 200, "/opt/vmm", "vmm child")])
        self.assertEqual(host.descendants(procs, {200}), {200, 201})
        self.assertEqual(host.ancestors(procs, 50), {50, 40})

    def test_clean_run_has_no_leaks(self) -> None:
        facts = [({}, set(), "")]
        view = FakeView(self.processes(vmm_pids=()), environ={100: {"TARIT_DB": f"{self.RUN}/fleet.db"}})
        monitor = self.monitor(view, facts)
        base = monitor.baseline()
        self.assertEqual(base.taritd_pid, 100)
        facts[0] = ({self.VM_A: 200}, {self.VM_A}, f"{self.RUN}/sockets/overlays/{self.VM_A}.cow")
        view.state.update(processes=self.processes(), jails={f"tarit-{self.VM_A}"},
                          files={f"{self.RUN}/sockets/overlays/{self.VM_A}.cow": 4096})
        self.assertEqual(monitor.check("live"), [])
        facts[0] = ({}, set(), "")
        view.state.update(processes=self.processes(vmm_pids=()), jails=set(), files={})
        self.assertEqual(monitor.check("final", final=True), [])

    def test_leaked_vmm_is_confirmed_on_the_second_sighting(self) -> None:
        facts = [({}, set(), "")]
        view = FakeView(self.processes(vmm_pids=()), environ={100: {"TARIT_DB": f"{self.RUN}/fleet.db"}})
        monitor = self.monitor(view, facts)
        monitor.baseline()
        view.state["processes"] = self.processes(vmm_pids=(300,))
        self.assertEqual(monitor.check("first"), [])
        leaks = monitor.check("second")
        self.assertEqual(len(leaks), 1)
        self.assertIn("process 300", leaks[0])

    def test_orphan_vmm_reparented_to_init_is_found(self) -> None:
        facts = [({}, set(), "")]
        view = FakeView(self.processes(vmm_pids=()), environ={100: {"TARIT_DB": f"{self.RUN}/fleet.db"}})
        monitor = self.monitor(view, facts)
        monitor.baseline()
        view.state["processes"] = self.processes(
            vmm_pids=(), extra=[host.Process(400, 1, "/opt/vmm-copy", f"vmm serve {self.RUN}/jails/y")])
        self.assertTrue(any("process 400" in item for item in monitor.check("x", final=True)))

    def test_jailer_between_taritd_and_vmm_is_allowed(self) -> None:
        facts = [({self.VM_A: 201}, {self.VM_A}, "")]
        view = FakeView(self.processes(vmm_pids=()), environ={100: {"TARIT_DB": f"{self.RUN}/fleet.db"}})
        monitor = self.monitor(view, facts)
        monitor.baseline()
        view.state.update(jails={f"tarit-{self.VM_A}"}, processes=self.processes(vmm_pids=(), extra=[
            host.Process(200, 100, "/opt/vmm-jailer", "vmm-jailer"),
            host.Process(201, 200, "/opt/vmm", "vmm serve")]))
        monitor.check("a")
        self.assertEqual(monitor.check("b"), [])

    def test_files_jails_taps_chains_and_trends(self) -> None:
        facts = [({}, set(), "")]
        view = FakeView(self.processes(vmm_pids=()), taps={"insta0"}, chains={"taritd_ingress insta0"},
                        environ={100: {"TARIT_DB": f"{self.RUN}/fleet.db"}})
        monitor = self.monitor(view, facts, net=True)
        monitor.baseline()
        snap = f"{self.RUN}/sockets/snapshots/abc.cow"
        stage = f"{self.RUN}/sockets/snapshots/.stage-1.cow"
        view.state.update(
            files={snap: 10, stage: 5}, jails={"tarit-22222222-2222-4222-8222-222222222222"},
            taps={"insta0", "insta1"}, chains={"taritd_ingress insta0", "taritd_ingress insta1"},
            fds=10 + 64 + 1, rss=(100 << 20) + (300 << 20), free=1,
        )
        leaks = monitor.check("final", final=True)
        text = "\n".join(leaks)
        for expected in ("abc.cow", ".stage-1.cow", "jail", "TAPs", "ingress chains",
                         "open descriptors", "resident memory", "bytes free"):
            self.assertIn(expected, text)
        self.assertNotIn("insta0", text)

    def test_runtime_files_and_baseline_objects(self) -> None:
        facts = [({}, set(), "")]
        old = f"{self.RUN}/sockets/snapshots/image.ext4"
        view = FakeView(self.processes(vmm_pids=()), files={old: 1}, jails={"lockfile"},
                        environ={100: {"TARIT_DB": f"{self.RUN}/fleet.db"}})
        monitor = self.monitor(view, facts)
        monitor.baseline()
        new = f"{self.RUN}/sockets/snapshots/x.cow"
        hibernated = "33333333-3333-4333-8333-333333333333"
        facts[0] = ({}, {hibernated}, "")
        view.state.update(files={old: 1, new: 2}, jails={"lockfile", f"tarit-{hibernated}"})
        monitor.check("a")
        self.assertEqual(monitor.check("b"), [], "files are judged at the end; a live row owns a jail")
        facts[0] = ({}, set(), "")
        leaks = "\n".join(monitor.check("end", final=True))
        self.assertIn("x.cow", leaks)
        self.assertIn(f"tarit-{hibernated}", leaks)
        self.assertNotIn("image.ext4", leaks)
        self.assertNotIn("lockfile", leaks)

    def test_referenced_paths(self) -> None:
        refs = "/r/sockets/snapshots/bundle-1.ram\n/r/sockets/snapshots/dir1"
        root = "/r/sockets"
        self.assertTrue(host.referenced("/r/sockets/snapshots/bundle-1.ram", refs, root))
        self.assertTrue(host.referenced("/r/sockets/snapshots/dir1/mem", refs, root))
        self.assertTrue(host.referenced("/r/sockets/snapshots/bundle-1.state", refs, root))
        self.assertFalse(host.referenced("/r/sockets/snapshots/other.cow", refs, root))


class SandboxModelTests(unittest.TestCase):
    def test_sse_parser(self) -> None:
        parser = ops.SseParser()
        lines = ["event: start\n", 'data: {"pid": 7}\n', "\n", ": keep-alive\n", "\n",
                 "event: stdout\r\n", 'data: {"data": "a"}\r\n', "\r\n",
                 "event: exit\n", 'data: {"exit_code": 3, "timed_out": false}\n', "\n"]
        events = [event for line in lines if (event := parser.feed(line)) is not None]
        self.assertEqual(events, [("start", {"pid": 7}), ("stdout", {"data": "a"}),
                                  ("exit", {"exit_code": 3, "timed_out": False})])

    def test_tree_links_and_copy(self) -> None:
        tree = ops.Tree()
        tree.add_dir("/soak/a/b")
        self.assertEqual(tree.dirs, {"/soak/a", "/soak/a/b"})
        tree.files["/soak/a/f"] = ops.FileModel(1, 3, "d")
        tree.links["/soak/a/b/l"] = "../f"
        self.assertEqual(tree.resolve("/soak/a/b/l"), "/soak/a/f")
        for index in range(1, 42):
            tree.links[f"/soak/c/link{index}"] = "../a/f" if index == 1 else f"link{index - 1}"
        self.assertEqual(tree.resolve("/soak/c/link40"), "/soak/a/f")
        self.assertIsNone(tree.resolve("/soak/c/link41"))
        copy = tree.copy()
        copy.files["/soak/a/f"].size = 9
        copy.bg["t"] = ops.Background(1, "/log")
        self.assertEqual(tree.files["/soak/a/f"].size, 3)
        self.assertEqual(tree.bg, {})
        self.assertEqual(tree.children("/soak/a"), {"b": "dir", "f": "file"})
        tree.remove_tree("/soak/a")
        self.assertEqual((tree.files, tree.dirs), ({}, set()))

    def scan_text(self, extra=""):
        return ("D\t/soak/a\nF\t/soak/a/f\tabc\nL\t/soak/a/l\tf\n"
                "P\t12\tsh -c : soakp_bg_00000000abcd; i=0\n" + extra + "END\n")

    def test_scan_matches_model(self) -> None:
        tree = ops.Tree({"/soak/a/f": ops.FileModel(1, 3, "abc")}, {"/soak/a/l": "f"}, {"/soak/a"},
                        {"soakp_bg_00000000abcd": ops.Background(12, "/x")})
        self.assertEqual(ops.compare(tree, ops.parse_scan(self.scan_text())), [])

    def test_scan_reports_every_kind_of_drift(self) -> None:
        tree = ops.Tree({"/soak/a/f": ops.FileModel(1, 3, "zzz"), "/soak/a/g": ops.FileModel(1, 0, "e")},
                        {}, {"/soak/a"}, {"soakp_bg_00000000abcd": ops.Background(13, "/x")})
        extra = ("F\t/soak/a/.tarit-upload-9\tq\nP\t40\tsh -c : soakp_to_0000000000ff; sleep\n"
                 "O\t/soak/a/fifo\nZ\t77\n")
        scan = ops.parse_scan(self.scan_text(extra))
        self.assertEqual(scan.zombies, {77})
        problems = "\n".join(ops.compare(tree, scan))
        for expected in ("/soak/a/g is missing", "temporary file", "sha256", "links differ",
                         "runs as [12], expected pid 13", "leaked soak process soakp_to_0000000000ff",
                         "neither file"):
            self.assertIn(expected, problems)
        self.assertIn("did not finish", "\n".join(ops.compare(tree, ops.parse_scan("D\t/soak/a\n"))))

    def test_busy_conflict_is_retried_and_other_409s_are_not(self) -> None:
        self.assertTrue(ops.is_busy(409, b'{"error":"conflict","code":"busy"}'))
        self.assertTrue(ops.is_busy(409, b'{"error":"conflict: VM x is busy with another operation"}'))
        self.assertFalse(ops.is_busy(409, b'{"error":"is busy with another operation","code":"other"}'))
        self.assertFalse(ops.is_busy(503, b'{"error":"x","code":"busy"}'))
        self.assertFalse(ops.is_busy(409, b"conflict: VM x is busy with another operation"))
        answers = iter([(409, b'{"error":"conflict: VM x is busy with another operation","code":"busy"}'),
                        (200, b"{}")])
        with mock.patch.object(ops.time, "sleep", lambda seconds: None), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ops._request_through_busy(lambda: next(answers), "op"), (200, b"{}"))
            real = iter([(409, b'{"error":"VM is not running"}'), (200, b"")])
            self.assertEqual(ops._request_through_busy(lambda: next(real), "op")[0], 409)

    def test_only_the_lifecycle_503_of_get_vm_is_retried(self) -> None:
        vm = "/v1/vms/1d227ca4-a901-4fbb-aa1e-53df64f3a27b"
        pending = b'{"error":"service unavailable"}'
        self.assertTrue(ops.is_lifecycle_pending("GET", vm, 503, pending))
        # Any other route, method, status or body is not this answer.
        self.assertFalse(ops.is_lifecycle_pending("POST", vm, 503, pending))
        self.assertFalse(ops.is_lifecycle_pending("GET", vm + "/files/stat", 503, pending))
        self.assertFalse(ops.is_lifecycle_pending("GET", "/v1/vms/not-a-uuid", 503, pending))
        self.assertFalse(ops.is_lifecycle_pending("GET", vm, 500, pending))
        self.assertFalse(ops.is_lifecycle_pending("GET", vm, 503, b'{"error":"owner unavailable"}'))
        self.assertFalse(ops.is_lifecycle_pending("GET", vm, 503, b"service unavailable"))

        def check(method, path):
            return lambda code, body: ops.is_lifecycle_pending(method, path, code, body)

        retries: dict = {}
        with mock.patch.object(ops.time, "sleep", lambda seconds: None), \
                contextlib.redirect_stdout(io.StringIO()):
            answers = iter([(503, pending), (503, pending), (200, b"{}")])
            self.assertEqual(ops._request_through_busy(lambda: next(answers), "get",
                                                       pending=check("GET", vm), retries=retries),
                             (200, b"{}"))
            self.assertEqual(retries, {"lifecycle_pending": 2})
            # Not retried on another route: the first 503 is the answer.
            other = iter([(503, pending), (200, b"{}")])
            self.assertEqual(ops._request_through_busy(lambda: next(other), "stat",
                                                       pending=check("GET", vm + "/files/stat")),
                             (503, pending))
            different = iter([(503, b'{"error":"x"}'), (200, b"{}")])
            self.assertEqual(ops._request_through_busy(lambda: next(different), "get",
                                                       pending=check("GET", vm))[0], 503)
            # Past its bound the 503 is returned for the caller to fail on.
            clock = iter(range(0, 1000, 20))
            with mock.patch.object(ops.time, "monotonic", lambda: next(clock)):
                forever = ops._request_through_busy(lambda: (503, pending), "get",
                                                    pending=check("GET", vm))
            self.assertEqual(forever, (503, pending))

    def test_http_fails_a_lifecycle_503_that_outlasts_its_bound(self) -> None:
        vm = "1d227ca4-a901-4fbb-aa1e-53df64f3a27b"
        ctx = types.SimpleNamespace(base_url="http://taritd", api_key="k", operations=0)
        error = urllib.error.HTTPError("http://taritd", 503, "x", {}, io.BytesIO(b""))
        error.read = lambda: b'{"error":"service unavailable"}'
        clock = iter(range(0, 1000, 20))
        with mock.patch.object(ops.urllib.request, "urlopen", side_effect=error), \
                mock.patch.object(ops.time, "sleep", lambda seconds: None), \
                mock.patch.object(ops.time, "monotonic", lambda: next(clock)), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(AssertionError, "got 503"):
                ops._http(ctx, "GET", f"/v1/vms/{vm}")

    def test_action_choice_is_deterministic_and_feasible(self) -> None:
        state = ops.State(max_vms=3, max_snapshots=2, max_bytes=1 << 20, probe_every=5)
        self.assertEqual(ops.choose(state, random.Random(1)), "create")
        vm = ops.SbxVm("a" * 8, 1, ops.Tree(), status="hibernated")
        state.vms[vm.id] = vm
        names = ops.feasible(state)
        self.assertIn("wake", names)
        self.assertNotIn("hibernate", names)
        self.assertNotIn("rollback", names)
        self.assertNotIn("bg_kill", names)
        picks = [ops.choose(state, random.Random(seed)) for seed in range(50)]
        self.assertEqual(picks, [ops.choose(state, random.Random(seed)) for seed in range(50)])
        self.assertTrue(set(picks) <= set(names))

    def test_refused_guest_call_reads_back_whether_it_woke_the_vm(self) -> None:
        vm = ops.SbxVm("v" * 8, 1, ops.Tree(), status="hibernated", head="snap")
        ctx = types.SimpleNamespace(vms={}, operations=0)
        with mock.patch.object(ops, "_json", lambda *a, **k: (200, {"id": vm.id, "status": "running"})), \
                mock.patch.object(ops, "_check_record", lambda *a, **k: None):
            ops._settle(ctx, vm, 404)
        self.assertEqual((vm.status, vm.head), ("running", ops.HEAD_UNKNOWN))
        vm2 = ops.SbxVm("w" * 8, 1, ops.Tree(), status="hibernated", head="snap")
        with mock.patch.object(ops, "_json", lambda *a, **k: (200, {"id": vm2.id, "status": "hibernated"})), \
                mock.patch.object(ops, "_check_record", lambda *a, **k: None):
            ops._settle(ctx, vm2, 409)
        self.assertEqual((vm2.status, vm2.head), ("hibernated", "snap"))

    def test_content_is_reproducible(self) -> None:
        self.assertEqual(ops.content(5, 1000), ops.content(5, 1000))
        self.assertEqual(len(ops.content(5, 0)), 0)
        self.assertEqual(ops.digest(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")


if __name__ == "__main__":
    unittest.main()
