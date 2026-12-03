#!/usr/bin/env python3
"""Time-bounded soak driver: runs the listed phases against one taritd.

It takes the same arguments as lifecycle_state_machine.py, so it runs under
orch/tests/e2e_lifecycle_state_machine.sh as TARIT_LIFECYCLE_DRIVER (which is
how e2e_mixed_oci_soak.sh runs it when TARIT_SOAK_PHASES is set), plus:

    --phases a,b              phases to run (default: $TARIT_SOAK_PHASES)
    --duration-seconds N      stop starting steps after N seconds in all (3600)
    --mode sequential         each phase alone for its share of the duration
                              (default; $TARIT_SOAK_PHASE_MODE); `together`
                              interleaves them on the node
    --steps N                 steps of each phase per round
    --seeds a,b,c             round r uses seed number r mod len(seeds)
    --leak-check-seconds N    host leak check every N seconds, and after teardown
    --taritd PATH             taritd binary, for its process, fd and memory checks

Round r runs --steps steps of a phase p drawing from
random.Random(f"{seed}:{p}:{r}"), so a failing step is named by its round, seed,
phase and step, and the phase's check runs after every step. In `together`
mode a round steps every phase in turn and, with --check-scope all, every
phase's check runs after every step, so one phase's churn cannot quietly break
another's state. In `sequential` mode each phase is set up, run and torn down
on its own, and the host must be back to its baseline before the next phase
starts, which also names the phase that leaked.

Teardown runs on success, on failure and on SIGTERM/SIGHUP/SIGINT; the final
host check must then find nothing left. The last line is SOAK_PHASES_PASS or
SOAK_PHASES_FAIL.

    cd orch/tests && python3 -m soak_phases --help
"""

from __future__ import annotations

import argparse
import os
import random
import signal
import sys
import time
import traceback

if __package__ in (None, ""):
    # Run as a file, as the lifecycle gate does: import the package beside it.
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from soak_phases import (  # noqa: E402
    PhaseError,
    add_context_arguments,
    add_gate_arguments,
    detect_capabilities,
    make_context,
    parse_names,
    select,
)
from soak_phases._host import HostMonitor, Limits  # noqa: E402


class Stopped(BaseException):
    """A termination signal arrived; teardown still runs. A BaseException so a
    phase's `except Exception` cannot swallow it."""


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    add_gate_arguments(parser)
    add_context_arguments(parser)
    parser.add_argument("--phases", default=os.environ.get("TARIT_SOAK_PHASES", ""))
    parser.add_argument("--seeds", default="7,202609,424242")
    parser.add_argument("--steps", type=int, default=5)
    parser.add_argument("--duration-seconds", type=int, default=3600)
    parser.add_argument("--leak-check-seconds", type=int, default=600)
    parser.add_argument("--mode", choices=("sequential", "together"),
                        default=os.environ.get("TARIT_SOAK_PHASE_MODE", "sequential"))
    parser.add_argument("--check-scope", choices=("all", "own"), default="all")
    parser.add_argument("--taritd", help="taritd binary of the run (process, fd, memory checks)")
    parser.add_argument("--storage-path", help="filesystem whose free space is tracked; default the db dir")
    parser.add_argument("--no-host-checks", action="store_true",
                        help="skip host leak checks (not root, or taritd on another host)")
    parser.add_argument("--final-settle-seconds", type=int, default=60,
                        help="how long the final host check may wait for teardown to converge")
    limits = Limits()
    parser.add_argument("--min-free-bytes", type=int, default=limits.min_free_bytes)
    parser.add_argument("--disk-tolerance-bytes", type=int, default=limits.disk_tolerance_bytes)
    parser.add_argument("--fd-slack", type=int, default=limits.fd_slack)
    parser.add_argument("--fd-per-vm", type=int, default=limits.fd_per_vm)
    parser.add_argument("--fd-slack-end", type=int, default=limits.fd_slack_end)
    parser.add_argument("--rss-growth-bytes", type=int, default=limits.rss_growth_bytes)
    # Accepted for compatibility with lifecycle gate callers; unused here.
    parser.add_argument("--interval-seconds", type=float, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.steps < 1:
        parser.error("--steps must be at least 1")
    if args.duration_seconds < 1:
        parser.error("--duration-seconds must be at least 1")
    if args.leak_check_seconds < 1:
        parser.error("--leak-check-seconds must be at least 1")
    try:
        args.seed_values = [int(value) for value in args.seeds.split(",") if value.strip()]
    except ValueError:
        parser.error(f"--seeds must be comma-separated integers, not {args.seeds!r}")
    if not args.seed_values:
        parser.error("--seeds is empty")
    args.phase_names = parse_names(args.phases)
    if not args.phase_names:
        parser.error("no phases: pass --phases or set TARIT_SOAK_PHASES")
    return args


def round_seed(seeds: list[int], round_index: int) -> int:
    return seeds[round_index % len(seeds)]


def phase_rng(seed: int, phase: str, round_index: int) -> random.Random:
    return random.Random(f"{seed}:{phase}:{round_index}")


def install_signal_handlers() -> None:
    def stop(signum, _frame):
        raise Stopped(f"received signal {signum}")

    for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(signum, stop)




class Run:
    """Counters and the host monitor shared by every group of phases."""

    def __init__(self, args: argparse.Namespace, contexts: dict,
                 monitor: HostMonitor | None) -> None:
        self.args = args
        self.contexts = contexts
        self.monitor = monitor
        self.rounds = 0
        self.steps = 0
        self.next_leak_check = time.monotonic() + args.leak_check_seconds

    def host_check(self, label: str) -> None:
        if self.monitor is None or time.monotonic() < self.next_leak_check:
            return
        leaks = self.monitor.check(label)
        if leaks:
            raise AssertionError("host leak check failed:\n  " + "\n  ".join(leaks))
        self.next_leak_check = time.monotonic() + self.args.leak_check_seconds

    def settled_leaks(self, label: str) -> list[str]:
        """Host check at quiescence, waiting a bounded time for teardown to converge."""
        if self.monitor is None:
            return []
        settle_until = time.monotonic() + self.args.final_settle_seconds
        while True:
            leaks = self.monitor.check(label, final=True)
            if not leaks or time.monotonic() >= settle_until:
                return leaks
            time.sleep(2)

    def run_group(self, modules: list, deadline: float) -> list[str]:
        """setup, rounds of steps and checks until the deadline, teardown, host check.

        Returns failure messages; empty when the group passed.
        """
        args, contexts = self.args, self.contexts
        failures: list[str] = []
        label = "setup"
        try:
            for module in modules:
                label = f"setup phase={module.PHASE}"
                setup = getattr(module, "setup", None)
                if setup is not None:
                    setup(contexts[module.PHASE])
            round_index = 0
            while time.monotonic() < deadline:
                seed = round_seed(args.seed_values, round_index)
                self.rounds += 1
                for module in modules:
                    rng = phase_rng(seed, module.PHASE, round_index)
                    for step_index in range(args.steps):
                        if time.monotonic() >= deadline:
                            break
                        where = (f"round={round_index} seed={seed} phase={module.PHASE} "
                                 f"step={step_index}")
                        label = where
                        print(f"== {where}", flush=True)
                        module.step(contexts[module.PHASE], rng)
                        for checked in (modules if args.check_scope == "all" else [module]):
                            label = f"{where} check={checked.PHASE}"
                            checked.check(contexts[checked.PHASE])
                        self.steps += 1
                        label = f"{where} host-check"
                        self.host_check(label)
                round_index += 1
        except BaseException as error:  # noqa: BLE001 - teardown first, then report
            failures.append(f"at {label}: {type(error).__name__}: {error}")
            traceback.print_exception(type(error), error, error.__traceback__)
        finally:
            # A second signal during teardown must not abandon VMs.
            for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
                signal.signal(signum, signal.SIG_IGN)
            for module in reversed(modules):
                try:
                    print(f"== teardown phase={module.PHASE}", flush=True)
                    module.teardown(contexts[module.PHASE])
                except BaseException as error:  # noqa: BLE001 - every phase gets its teardown
                    failures.append(f"teardown of {module.PHASE}: {type(error).__name__}: {error}")
                    traceback.print_exc()
            names = ",".join(module.PHASE for module in modules)
            failures += [f"leak after teardown of {names}: {leak}"
                         for leak in self.settled_leaks(f"after phases={names}")]
            if not failures:
                install_signal_handlers()
        return failures


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    capabilities = detect_capabilities(parse_names(args.capabilities))
    print(f"SOAK_PHASES_START phases={','.join(args.phase_names)} mode={args.mode} "
          f"capabilities={','.join(sorted(capabilities)) or '-'} "
          f"duration_s={args.duration_seconds} steps_per_round={args.steps} "
          f"seeds={','.join(map(str, args.seed_values))}", flush=True)
    try:
        runnable, skipped = select(args.phase_names, capabilities)
    except PhaseError as error:
        print(f"FAIL: {error}", flush=True)
        print("SOAK_PHASES_FAIL reason=phase-load", flush=True)
        return 2
    for name, reason in skipped:
        print(f"SOAK_PHASE_SKIP phase={name} reason={reason}", flush=True)
    if not runnable:
        print("FAIL: none of the requested phases can run here", flush=True)
        print("SOAK_PHASES_FAIL reason=all-skipped", flush=True)
        return 1

    contexts = {module.PHASE: make_context(args, module.PHASE, capabilities)
                for module in runnable}
    any_ctx = next(iter(contexts.values()))
    monitor = None
    if not args.no_host_checks:
        monitor = HostMonitor(
            database=args.database,
            vmm=args.vmm,
            taritd=args.taritd,
            run_dir=any_ctx.run_dir,
            socket_dir=any_ctx.socket_dir,
            jail_base=any_ctx.jail_base,
            storage_path=args.storage_path or any_ctx.run_dir,
            net="net" in capabilities,
            limits=Limits(
                fd_slack=args.fd_slack,
                fd_per_vm=args.fd_per_vm,
                fd_slack_end=args.fd_slack_end,
                rss_growth_bytes=args.rss_growth_bytes,
                min_free_bytes=args.min_free_bytes,
                disk_tolerance_bytes=args.disk_tolerance_bytes,
            ),
            log=lambda line: print(line, flush=True),
        )
        monitor.baseline()

    run = Run(args, contexts, monitor)
    started = time.monotonic()
    install_signal_handlers()
    failures: list[str] = []
    if args.mode == "together":
        failures = run.run_group(runnable, started + args.duration_seconds)
    else:
        share = args.duration_seconds / len(runnable)
        for index, module in enumerate(runnable):
            print(f"== phase {module.PHASE} alone for {share:.0f}s", flush=True)
            failures = run.run_group([module], started + share * (index + 1))
            if failures:
                break

    operations = sum(ctx.operations for ctx in contexts.values())
    summary = (f"phases={','.join(module.PHASE for module in runnable)} mode={args.mode} "
               f"skipped={','.join(name for name, _ in skipped) or '-'} rounds={run.rounds} "
               f"steps={run.steps} operations={operations} "
               f"elapsed_s={int(time.monotonic() - started)} "
               f"host_checks={monitor.checks if monitor else 0}")
    if failures:
        for message in failures:
            print(f"FAIL {message}", flush=True)
        print(f"SOAK_PHASES_FAIL {summary}", flush=True)
        return 1
    print(f"SOAK_PHASES_PASS {summary}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
