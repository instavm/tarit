"""Soak phases: randomized units of work the long soak interleaves under churn.

Each phase is one module in this directory, named after the phase, exposing:

    PHASE = "<name>"              # the module's own name
    REQUIRES = {...}              # capabilities it needs; empty if none
    def setup(ctx) -> None        # optional, once per run
    def step(ctx, rng) -> None    # one randomized unit of work
    def check(ctx) -> None        # invariants that must hold after any step
    def teardown(ctx) -> None     # delete everything the phase created

`ctx` is a `lifecycle_state_machine.Gate`, one per phase. Besides the Gate's
own fields (base_url, api_key, database, vmm, jail_uid_base, jail_uid_count,
max_vms, max_snapshots) the driver sets these attributes, which a phase reads
with getattr() and a default so that it also runs standalone:

    capabilities           frozenset of the capability names below
    phase_name             the phase's name
    run_dir                the directory taritd's database lives in
    socket_dir, jail_base  taritd's TARIT_SOCKET_DIR and TARIT_VM_JAIL_BASE
    agent_sessions_per_vm  TARIT_AGENT_SESSIONS_PER_VM of the taritd under test

Capabilities (REQUIRES) the driver knows about:

    root          the driver runs as root (it can read /proc and the database)
    kvm           /dev/kvm is usable on this host
    jail          taritd runs every VMM in a per-VM jail
    guest_agent   the guest rootfs has the agent built with this VMM, so the
                  exec and file endpoints work
    net           taritd runs with TARIT_ENABLE_NET=1

A requirement written in upper case (TARIT_SOAK_KEY_A) names an environment
variable and is met when that variable is set and not empty. Anything else
(for example "service_key") is only met when the operator lists it in
--capabilities / TARIT_SOAK_CAPABILITIES. A phase with an unmet requirement is
skipped with the reason printed; asking for a phase that does not exist, or
that fails to import, is an error.

Phases run one after another by default, each alone on the node for its share
of the duration, set up and torn down in turn (`--mode sequential`): a phase
may count every VM on the node as its own (Gate.assert_invariants, capacity
probes). `--mode together` interleaves them on one node for cross-phase churn;
only list phases there that tolerate other tenants' VMs.

Modules whose names start with an underscore or with test_ are helpers and
tests, not phases.
`python3 -m soak_phases` (run from orch/tests) is the time-bounded driver.
"""

from __future__ import annotations

import argparse
import importlib
import os
import random
import re
import sys
import traceback
from types import ModuleType
from typing import Callable, Iterable

TESTS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if TESTS_DIR not in sys.path:
    # lifecycle_state_machine.py lives next to this package.
    sys.path.insert(0, TESTS_DIR)

PHASES_DIR = os.path.dirname(os.path.abspath(__file__))
NAME = re.compile(r"^[a-z][a-z0-9_]*$")
ENV_REQUIREMENT = re.compile(r"^[A-Z][A-Z0-9_]*$")
KNOWN_CAPABILITIES = frozenset({"root", "kvm", "jail", "guest_agent", "net"})
DEFAULT_AGENT_SESSIONS_PER_VM = 32


class PhaseError(Exception):
    """A requested phase does not exist, does not import, or breaks the contract."""


def phase_names(directory: str = PHASES_DIR) -> list[str]:
    """Every phase module in the directory, sorted."""
    names = []
    for entry in os.listdir(directory):
        stem, extension = os.path.splitext(entry)
        if extension == ".py" and NAME.fullmatch(stem) and not stem.startswith("test_"):
            names.append(stem)
    return sorted(names)


def parse_names(text: str) -> list[str]:
    """`a,b, c` -> ["a", "b", "c"]; duplicates keep their first position."""
    names: list[str] = []
    for raw in text.replace(" ", ",").split(","):
        name = raw.strip()
        if name and name not in names:
            names.append(name)
    return names


def validate(module: ModuleType, name: str) -> None:
    """Raise PhaseError unless the module implements the phase contract."""
    if getattr(module, "PHASE", None) != name:
        raise PhaseError(
            f"phase module {name}.py must set PHASE = {name!r}, "
            f"not {getattr(module, 'PHASE', None)!r}"
        )
    requires = getattr(module, "REQUIRES", None)
    if not isinstance(requires, (set, frozenset)) or not all(
        isinstance(item, str) and item for item in requires
    ):
        raise PhaseError(f"phase {name}: REQUIRES must be a set of capability names")
    for function in ("step", "check", "teardown"):
        if not callable(getattr(module, function, None)):
            raise PhaseError(f"phase {name}: missing function {function}()")
    setup = getattr(module, "setup", None)
    if setup is not None and not callable(setup):
        raise PhaseError(f"phase {name}: setup is not callable")


def load_phase(name: str, package: str = __name__, directory: str = PHASES_DIR) -> ModuleType:
    """Import soak_phases.<name> and check it implements the contract."""
    if not NAME.fullmatch(name):
        raise PhaseError(f"invalid phase name {name!r}: use lower case, digits and _")
    if name not in phase_names(directory):
        available = ", ".join(phase_names(directory)) or "none"
        raise PhaseError(f"unknown phase {name!r}; available: {available}")
    try:
        module = importlib.import_module(f"{package}.{name}")
    except Exception as error:  # noqa: BLE001 - report the import failure as the phase's
        raise PhaseError(
            f"phase {name} failed to import: {type(error).__name__}: {error}\n"
            + traceback.format_exc()
        ) from error
    validate(module, name)
    return module


def unmet(module: ModuleType, capabilities: Iterable[str],
          environ: dict[str, str] | None = None) -> list[str]:
    """Requirements of the phase that the run does not provide, sorted."""
    environ = os.environ if environ is None else environ
    provided = set(capabilities)
    return sorted(
        item for item in module.REQUIRES
        if item not in provided
        and not (ENV_REQUIREMENT.fullmatch(item) and environ.get(item, "").strip())
    )


def skip_reason(module: ModuleType, capabilities: Iterable[str],
                environ: dict[str, str] | None = None) -> str | None:
    missing = unmet(module, capabilities, environ)
    if not missing:
        return None
    parts = []
    for item in missing:
        if item in KNOWN_CAPABILITIES:
            parts.append(f"{item} (not provided by this run)")
        elif ENV_REQUIREMENT.fullmatch(item):
            parts.append(f"{item} (environment variable not set)")
        else:
            parts.append(f"{item} (not declared in --capabilities / TARIT_SOAK_CAPABILITIES)")
    return "requires " + ", ".join(parts)


def select(
    names: Iterable[str],
    capabilities: Iterable[str],
    loader: Callable[[str], ModuleType] = load_phase,
) -> tuple[list[ModuleType], list[tuple[str, str]]]:
    """Load the named phases; split them into runnable and (name, reason) skipped.

    Raises PhaseError for an unknown or broken phase: a typo must not turn a
    soak into a silent no-op.
    """
    capabilities = frozenset(capabilities)
    runnable: list[ModuleType] = []
    skipped: list[tuple[str, str]] = []
    for name in names:
        module = loader(name)
        reason = skip_reason(module, capabilities)
        if reason is None:
            runnable.append(module)
        else:
            skipped.append((name, reason))
    return runnable, skipped


def detect_capabilities(declared: Iterable[str] = ()) -> frozenset[str]:
    """Capabilities of this process plus the ones the operator declared."""
    found = {item for item in declared if item}
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        found.add("root")
    if os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK):
        found.add("kvm")
    return frozenset(found)


# --- standalone runner shared by every phase module ---


def add_gate_arguments(parser: argparse.ArgumentParser) -> None:
    """The arguments lifecycle_state_machine.Gate needs, as its own CLI names them."""
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--api-key", required=True)
    parser.add_argument("--database", required=True, help="taritd's TARIT_DB (SQLite)")
    parser.add_argument("--vmm", required=True, help="taritd's TARIT_VMM_BIN")
    parser.add_argument("--jail-uid-base", type=int, required=True)
    parser.add_argument("--jail-uid-count", type=int, required=True)
    parser.add_argument("--max-vms", type=int, default=4)
    parser.add_argument("--max-snapshots", type=int, default=8)


def add_context_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--capabilities", default=os.environ.get("TARIT_SOAK_CAPABILITIES", ""),
        help="comma-separated capabilities this run provides (see soak_phases)",
    )
    parser.add_argument("--socket-dir", help="taritd's TARIT_SOCKET_DIR; default <db dir>/sockets")
    parser.add_argument("--jail-base", help="taritd's TARIT_VM_JAIL_BASE; default <db dir>/jails")
    parser.add_argument(
        "--agent-sessions-per-vm", type=int, default=DEFAULT_AGENT_SESSIONS_PER_VM,
        help="taritd's TARIT_AGENT_SESSIONS_PER_VM",
    )


def make_context(args: argparse.Namespace, phase_name: str, capabilities: frozenset[str]):
    """A fresh Gate for one phase, with the driver attributes set."""
    from lifecycle_state_machine import Gate

    ctx = Gate(
        args.base_url, args.api_key, args.database, args.vmm,
        args.jail_uid_base, args.jail_uid_count, args.max_vms, args.max_snapshots,
    )
    run_dir = os.path.dirname(os.path.abspath(args.database))
    ctx.capabilities = capabilities
    ctx.phase_name = phase_name
    ctx.run_dir = run_dir
    ctx.socket_dir = args.socket_dir or os.path.join(run_dir, "sockets")
    ctx.jail_base = args.jail_base or os.path.join(run_dir, "jails")
    ctx.agent_sessions_per_vm = args.agent_sessions_per_vm
    return ctx


def run_standalone(module: ModuleType, argv: list[str] | None = None) -> int:
    """setup, N x (step, check), teardown of one phase against a running taritd.

    Starts nothing itself. Teardown runs whatever happened before it.
    """
    parser = argparse.ArgumentParser(
        description=f"Run the {module.PHASE} soak phase alone against a running taritd."
    )
    add_gate_arguments(parser)
    add_context_arguments(parser)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--steps", type=int, default=20)
    parser.add_argument(
        "--force", action="store_true", help="run even when REQUIRES is not met"
    )
    args = parser.parse_args(argv)
    validate(module, module.PHASE)
    capabilities = detect_capabilities(parse_names(args.capabilities))
    reason = skip_reason(module, capabilities)
    if reason is not None and not args.force:
        print(f"SOAK_PHASE_SKIP phase={module.PHASE} reason={reason}", flush=True)
        return 0
    ctx = make_context(args, module.PHASE, capabilities)
    rng = random.Random(f"{args.seed}:{module.PHASE}:0")
    failure: BaseException | None = None
    try:
        setup = getattr(module, "setup", None)
        if setup is not None:
            setup(ctx)
        for index in range(args.steps):
            print(f"== {module.PHASE} seed={args.seed} step={index}", flush=True)
            module.step(ctx, rng)
            module.check(ctx)
    except BaseException as error:  # noqa: BLE001 - teardown first, then report
        failure = error
    finally:
        try:
            module.teardown(ctx)
        except BaseException as error:  # noqa: BLE001
            print(f"FAIL: {module.PHASE} teardown: {error}", flush=True)
            failure = failure or error
    if failure is not None:
        traceback.print_exception(type(failure), failure, failure.__traceback__)
        print(f"SOAK_PHASE_FAIL phase={module.PHASE} seed={args.seed}", flush=True)
        return 1
    print(
        f"SOAK_PHASE_PASS phase={module.PHASE} seed={args.seed} steps={args.steps} "
        f"operations={ctx.operations}",
        flush=True,
    )
    return 0
