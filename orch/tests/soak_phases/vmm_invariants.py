#!/usr/bin/env python3
"""Sample every resident VMM on the existing single-host, jailed lifecycle fixture.

Run as root in the daemon's host PID/mount namespaces with permission to read
jailed /proc entries. Use the daemon's SQLite database and configured VMM.
The workload uses the no-network, no-data-volume fixture with two VM slots,
warm pool disabled, and guest exec, snapshot and lazy-restore support.

#201: orch/crates/taritd/src/supervisor.rs:148-196,6244-6277,6319-6343,
9446-9508 (environment, inherited fds, private staged exec). The jail is the
persisted runtime_jail_path itself. vmm/crates/vmm-jailer/src/executor.rs:406-477
pivots to that directory and detaches the host root. vmm/src/main.rs:1366-1380
and executor.rs:260-291 cap NOFILE before the PID namespace fork.

#204: vmm/src/main.rs:1416-1417,1450-1472 installs the baseline before RPC;
vmm/crates/vmm-jailer/src/seccomp.rs:580-593 applies it to all threads.
vmm/src/tests/thread_seccomp.rs:16-28,46-77 identifies kernel user workers
by task flags. They cannot execute VMM userspace.

By default the PID-namespace wait parent also has to pass the full check.
On this revision it waits outside the jail (vmm/src/main.rs:1402-1417,
executor.rs:175-207). For churn on that fixture, --check-wait-launcher
checks the wait parent's actual confinement contract and still requires
the full VMM checks on its namespace PID 1 child. Under the soak_phases
driver, set TARIT_SOAK_VMM_CHECK_WAIT_LAUNCHER=1 (and
TARIT_SOAK_VMM_TEST_FAILPOINTS=1 for --test-failpoints) instead.
"""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import closing
from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import random
import re
import signal
import sqlite3
import stat
import sys
import uuid

# Support both running the file directly and discovery as soak_phases.<phase>.
if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lifecycle_state_machine import Gate, RESIDENT, Vm

PHASE = "vmm_invariants"
REQUIRES = {"root"}
PROC = Path("/proc")
GONE = (FileNotFoundError, ProcessLookupError)
ENV_KEYS = {b"RUST_LOG", b"VMM_VSOCK_EXEC", b"VMM_KERNEL_HUGEPAGES", b"TMPDIR",
            b"VMM_KVM_FD", b"VMM_TAP_FDS"}
TEST_ENV = {b"TARIT_TEST_UFFD_HANDLER_FAILURE", b"TARIT_TEST_UFFD_MAPPING_EVENT",
            b"TARIT_TEST_LIVE_SNAPSHOT_FAIL_PHASE"}


@dataclass
class Run:
    actions: list[str] = field(default_factory=list)
    ids: list[str] = field(default_factory=list)
    snapshots: set[str] = field(default_factory=set)
    paths: set[Path] = field(default_factory=set)


def setup(ctx: Gate) -> None:
    assert sys.platform == "linux" and os.geteuid() == 0, "requires root on the Linux KVM host"
    assert Path(ctx.database).is_file(), f"missing taritd database: {ctx.database}"
    assert Path(ctx.vmm).is_file(), f"missing configured VMM: {ctx.vmm}"
    # Under the soak_phases driver there is no per-phase command line; the
    # flags of main() come from the environment instead.
    if not hasattr(ctx, "vmm_check_wait_launcher"):
        ctx.vmm_check_wait_launcher = os.environ.get("TARIT_SOAK_VMM_CHECK_WAIT_LAUNCHER") == "1"
    if not hasattr(ctx, "vmm_test_failpoints"):
        ctx.vmm_test_failpoints = os.environ.get("TARIT_SOAK_VMM_TEST_FAILPOINTS") == "1"
    ctx._vmm_invariants = Run()


def _rows(ctx, sql, parameters=()):
    # A typo must never create a DB, and repeated scans must release their fds
    # immediately. sqlite3.Connection.__exit__ commits but leaves it open.
    uri = Path(ctx.database).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=10)) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute(sql, parameters)]


def _digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.digest()


def _fields(path):
    return dict(line.split(":", 1) for line in path.read_bytes().decode(errors="replace").splitlines()
                if ":" in line)


def _threads(proc, inherited):
    checked = 0
    for task in (proc / "task").iterdir():
        try:
            # proc_pid_stat(5), field 9. A comm may itself contain ')'.
            tail = (task / "stat").read_bytes().rsplit(b")", 1)[1].split()
            if int(tail[6]) & 0x4000:  # PF_USER_WORKER, e.g. KVM NX recovery
                continue
            status = _fields(task / "status")
        except GONE:
            continue
        assert status.get("Seccomp", "").strip() == "2", (
            f"{task} ({status.get('Name', '').strip()}) Seccomp={status.get('Seccomp')!r}, expected 2"
        )
        # seccomp.rs:640-657 stacks the clone3 errno filter and the allowlist.
        # A service manager's filter alone also reports mode 2.
        depth = status.get("Seccomp_filters", "").strip()
        assert depth.isdigit() and int(depth) >= inherited + 2, (
            f"{task}: filter count {depth!r}, expected the VMM baseline above {inherited} inherited"
        )
        checked += 1
    assert checked, f"{proc}: no live userspace thread inspected"


def _environment(proc, failpoints):
    env = {}
    for entry in (proc / "environ").read_bytes().split(b"\0"):
        if entry:
            key, sep, value = entry.partition(b"=")
            assert sep and key not in env, f"{proc}: malformed or duplicate environment key {key!r}"
            env[key] = value
    unexpected = env.keys() - ENV_KEYS - (TEST_ENV if failpoints else set())
    assert not unexpected, f"{proc}: unexpected environment keys {unexpected!r}"
    assert env.get(b"TMPDIR") == b"/tmp", f"{proc}: jailed TMPDIR must be /tmp"
    kvm = env.get(b"VMM_KVM_FD", b"")
    assert kvm.isdigit() and int(kvm) >= 3, f"{proc}: invalid or missing VMM_KVM_FD"
    devices = {int(kvm): "/dev/kvm"}
    if b"VMM_TAP_FDS" in env:
        tap = re.fullmatch(rb"(insta[0-9]+)=([0-9]+)", env[b"VMM_TAP_FDS"])
        assert tap, f"{proc}: invalid VMM_TAP_FDS"
        fd = int(tap[2])
        assert fd >= 3 and fd not in devices, f"{proc}: overlapping TAP descriptor {fd}"
        assert _fields(proc / "fdinfo" / str(fd)).get("iff", "").strip() == tap[1].decode(), (
            f"{proc}: TAP descriptor {fd} does not own the advertised interface"
        )
        devices[fd] = "/dev/net/tun"
    return devices


def _serve_processes(ctx):
    # e2e_mixed_oci_soak.sh:71-99. Keep candidates even on a digest mismatch:
    # hashing is an assertion, and a deleted/replaced executable must fail it.
    processes = {}
    for proc in PROC.iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            argv = (proc / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
            if argv[1:2] != [b"serve"]:
                continue
            exe = os.readlink(proc / "exe").removesuffix(" (deleted)")
            if exe == ctx.vmm or (Path(exe).name == "vmm" and "/tarit-" in exe):
                processes[int(proc.name)] = argv
        except GONE:
            continue
    return processes


def _runtime_fds(proc, row, devices, daemon, launcher):
    """Count inherited capabilities separately from descriptors created after exec."""
    jail = Path(row["runtime_jail_path"])
    assets = [jail / "assets" / name for name in ("rootfs", "kernel", "restore.ram", "restore.integrity")]
    runtime_overlay = Path(row["runtime_overlay_path"]) if row["runtime_overlay_path"] else None
    if runtime_overlay is not None:
        assets.append(runtime_overlay)
    asset_limits = {}
    for path in assets:
        if path.parent == jail / "assets" and path.is_file():
            meta = path.lstat()
            # blk_backend.rs:173-180 owns one base and one overlay. Lazy restore
            # can also hold a clone of its source (uffd_restore.rs:898). A
            # scratch overlay the VMM created is also pinned by its ownership
            # handle (gc.rs:43-51 OwnedScratchFile, kept in controller.rs
            # VmTransientFiles::owned_overlays until stop), so it has two.
            limit = 2 if path.name == "restore.ram" or path == runtime_overlay else 1
            asset_limits[meta.st_dev, meta.st_ino] = (path.name, limit)
    # supervisor.rs:6319-6343 passes stdio, KVM, optional TAP, and one fd per
    # attached data volume (zero on the mixed OCI fixture). Do not allow an
    # arbitrary host regular file or block device as a potential volume.
    expected = {0: "/dev/null", **devices}
    seen = set()
    kinds = Counter()
    unix_sockets = {}
    for fd in (proc / "fd").iterdir():
        number = int(fd.name)
        try:
            target = os.readlink(fd)
            if number in (1, 2):
                assert fd.samefile(daemon / "fd" / fd.name), f"{fd}: not taritd's output"
                seen.add(number)
            elif number in expected:
                assert fd.samefile(expected[number]), f"{fd}: expected {expected[number]}, got {target}"
                seen.add(number)
            elif launcher and re.fullmatch(r"pipe:\[\d+\]", target):
                # executor.rs:123-132,175-193 keeps only the liveness writer.
                flags = int(_fields(proc / "fdinfo" / fd.name)["flags"], 8)
                assert flags & os.O_ACCMODE == os.O_WRONLY, f"{fd}: expected liveness pipe writer"
                kinds["pipe"] += 1
            elif launcher:
                raise AssertionError(f"{fd}: unexpected launcher descriptor {target}")
            elif target in ("/dev/kvm", "/dev/userfaultfd", "/dev/net/tun"):
                # kvm.rs:43-67; main.rs:1416; uffd_restore.rs:633-675.
                assert target != "/dev/net/tun" or target in devices.values(), f"{fd}: unexpected TAP"
                assert fd.samefile(target), f"{fd}: device identity differs from {target}"
                kinds[target] += 1
            elif re.fullmatch(r"anon_inode:kvm-(vm|vcpu:\d+)", target):
                # vmm-core/src/kvm.rs:225,278,498; VM irqfd fallback duplicates the VM fd.
                if "vcpu:" in target:
                    index = int(target.rsplit(":", 1)[1])
                    assert index < row["vcpus"], f"{fd}: unexpected vCPU index {index}"
                kinds[target] += 1
            elif target in {"anon_inode:[eventfd]", "anon_inode:[userfaultfd]"}:
                # controller.rs:9127-9291 (virtio IRQ/kick/resample),
                # uffd_restore.rs:878-898 (lazy-fault handler and wake event).
                kinds[target] += 1
            elif target == "anon_inode:[eventpoll]" and "/dev/net/tun" in devices.values():
                kinds[target] += 1  # net_io_loop.rs:250
            elif socket := re.fullmatch(r"socket:\[(\d+)\]", target):
                if socket[1] not in unix_sockets:
                    table = (proc / "net/unix").read_text(errors="replace").splitlines()[1:]
                    unix_sockets = {cols[6]: cols for line in table if len(cols := line.split(None, 7)) >= 7}
                    if not fd.is_symlink() or os.readlink(fd) != target:
                        continue
                assert socket[1] in unix_sockets, f"{fd}: socket outside VMM Unix socket table"
                cols = unix_sockets[socket[1]]
                assert cols[4] == "0001", f"{fd}: expected a Unix stream, got type {cols[4]}"
                name = cols[7] if len(cols) == 8 else ""
                if name == "/run/vmm.sock":
                    kinds["rpc"] += 1
                elif not name or re.fullmatch(r"/tmp/\.vmm-runtime-\d+/vmm-\d+/vs-[a-f0-9]+\.sock", name):
                    kinds["vsock"] += 1
                else:
                    raise AssertionError(f"{fd}: unexpected Unix socket {name}")
            else:
                meta = fd.stat()
                asset = asset_limits.get((meta.st_dev, meta.st_ino))
                assert asset, f"{fd}: unexpected VMM descriptor {target}"
                name, limit = asset
                kinds[name] += 1
                assert kinds[name] <= limit, f"{proc}: extra descriptors for {name}"
        except GONE:
            # Distinguish a closed transient fd from a missing expected backing file.
            if fd.is_symlink():
                raise
    assert seen == expected.keys() | {1, 2}, f"{proc}: missing inherited fds, saw {seen}"
    if launcher:
        assert kinds == {"pipe": 1}, f"{proc}: expected one liveness pipe, got {kinds}"
    else:
        # One cached KVM duplicate, one UFFD factory and at most one lazy handler.
        for key in ("/dev/kvm", "/dev/userfaultfd", "/dev/net/tun", "anon_inode:[userfaultfd]",
                    "anon_inode:[eventpoll]", *(k for k in kinds if k.startswith("anon_inode:kvm-vcpu:"))):
            assert kinds[key] <= 1, f"{proc}: {kinds[key]} descriptors for {key}"
        # One VM, plus at most one pending irqfd registration each for the balloon and virtio-mem.
        assert kinds["anon_inode:kvm-vm"] <= 3, f"{proc}: extra KVM VM descriptors: {kinds}"
        # Upper bound for the root-disk fixture. controller.rs:1325-1463,9021-9037,9127-9291:
        # legacy (4), root block (4), RNG (2), vsock including pump and accept wake (6),
        # two level IRQ devices (8 each, including the two transient registration duplicates),
        # lazy restore wake (1), and optionally one network queue (4).
        event_limit = 33 + 4 * ("/dev/net/tun" in devices.values())
        assert kinds["anon_inode:[eventfd]"] <= event_limit, f"{proc}: extra eventfds: {kinds}"
        # rpc.rs:453-477: listener, current accept, one queued and one executing.
        # controller.rs:4335-4345 and vsock_exec.rs:329-386: one listener plus
        # both endpoints of an established and a replacing guest connection.
        assert kinds["rpc"] <= 4 and kinds["vsock"] <= 5, f"{proc}: extra Unix sockets: {kinds}"
        assert len(seen) + sum(kinds.values()) <= 4096, f"{proc}: too many descriptors: {kinds}"


def check(ctx: Gate) -> None:
    try:
        _check(ctx)
    except OSError as exc:
        raise AssertionError(f"{PHASE}: cannot inspect a live VMM on this host: {exc}") from exc


def _wait_launcher(proc, child, daemon, daemon_status, ctx):
    # executor.rs:175-194 and e2e_runtime_crash_recovery.sh:229-244. Only
    # the registered single-threaded parent of the already-checked guest VMM
    # qualifies. argv alone is shared between parent and child.
    child_ns = _fields(child / "status").get("NSpid", "").split()
    assert child_ns and child_ns[-1] == "1" and not (child / "ns/pid").samefile(proc / "ns/pid"), (
        f"{proc}: child {child} is not init of a separate PID namespace"
    )
    assert (proc / "root").samefile(daemon / "root") and (proc / "ns/mnt").samefile(daemon / "ns/mnt"), (
        f"{proc}: unexpected launcher root or mount namespace"
    )
    assert [t.name for t in (proc / "task").iterdir()] == [proc.name], f"{proc}: launcher has extra threads"
    status = _fields(proc / "status")
    uids = [int(uid) for uid in status["Uid"].split()]
    assert len(set(uids)) == 1 and ctx.jail_uid_base <= uids[0] < ctx.jail_uid_base + ctx.jail_uid_count, (
        f"{proc}: waiting launcher has unexpected UIDs {uids}"
    )
    for cap in ("CapAmb", "CapBnd", "CapEff", "CapInh", "CapPrm"):
        assert int(status[cap], 16) == 0, f"{proc}: launcher retains {cap}"
    assert status["NoNewPrivs"].strip() == "1", f"{proc}: launcher missing NoNewPrivs"
    assert int(status["Seccomp_filters"]) >= int(daemon_status["Seccomp_filters"]), (
        f"{proc}: launcher lost inherited seccomp filters"
    )


def _check(ctx):
    states = tuple(sorted(RESIDENT))
    placeholders = ",".join("?" for _ in states)
    rows = _rows(ctx, "select id, pid, vcpus, runtime_jail_path, runtime_overlay_path from vms "
                      f"where status in ({placeholders})", states)
    residents = {}
    for row in rows:
        assert row["pid"] and row["runtime_jail_path"], f"resident VM missing PID or jail: {row}"
        pid = int(row["pid"])
        assert pid not in residents, f"two VMs claim PID {pid}"
        residents[pid] = row
    processes = _serve_processes(ctx)
    run = getattr(ctx, "_vmm_invariants", None)
    if run:
        owned = {vm_id for vm_id in run.ids if vm_id in ctx.vms and ctx.vms[vm_id].status in RESIDENT}
        recorded = {row["id"] for row in residents.values()}
        assert owned <= recorded, f"phase VMs missing from resident DB rows: {owned - recorded}"
    assert residents.keys() <= processes.keys(), f"resident VMM PIDs missing: {residents.keys() - processes.keys()}"
    parents = {pid: int(_fields(PROC / str(pid) / "status")["PPid"]) for pid in processes}
    configured = Path(ctx.vmm)
    wanted = _digest(configured)
    # Inspect serving children first so a launcher failure cannot hide their state.
    for pid in sorted(processes, key=lambda p: p in residents):
        argv = processes[pid]
        proc = PROC / str(pid)
        leader = pid if pid in residents else parents[pid]
        assert leader in residents, f"{proc}: unaccounted VMM (parent {parents[pid]})"
        row = residents[leader]
        jail = Path(row["runtime_jail_path"])
        assert jail.is_absolute() and jail.name == "tarit-" + row["id"], f"{proc}: invalid DB jail {jail}"
        if run and row["id"] in run.ids:
            run.paths.add(jail)
        daemon = PROC / str(parents[leader])
        daemon_status = _fields(daemon / "status")
        jail_args = [value for key, value in zip(argv, argv[1:]) if key == b"--jail"]
        assert jail_args == [os.fsencode(jail)], f"{proc}: jail argument differs from DB jail {jail}"
        launcher = pid == leader and b"--pid-namespace" in argv
        if launcher:
            children = [p for p, parent in parents.items() if parent == pid]
            assert len(children) == 1 and children[0] not in residents, f"{proc}: expected one namespace child"
        staged = jail / "vmm"
        jail_meta = jail.lstat()
        owner = int(daemon_status["Uid"].split()[1])
        assert (stat.S_ISDIR(jail_meta.st_mode) and jail_meta.st_uid == owner
                and not jail_meta.st_mode & 0o022), f"{proc}: insecure jail directory {jail}"
        meta = staged.lstat()
        assert (stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and not meta.st_mode & 0o022
                and meta.st_uid == owner), (
            f"{proc}: staged VMM is not a private regular file: {staged}"
        )
        exe = proc / "exe"
        assert exe.samefile(staged) and not exe.samefile(configured), f"{proc}: not executing {staged}"
        assert _digest(exe) == wanted, f"{proc}: running staged VMM SHA-256 differs from {configured}"
        devices = _environment(proc, getattr(ctx, "vmm_test_failpoints", False))
        match = re.search(rb"^Max open files\s+(\S+)", (proc / "limits").read_bytes(), re.M)
        assert match and match[1].isdigit() and int(match[1]) <= 4096, f"{proc}: bad NOFILE soft limit"
        _runtime_fds(proc, row, devices, daemon, launcher)
        if launcher and getattr(ctx, "vmm_check_wait_launcher", False):
            _wait_launcher(proc, PROC / str(children[0]), daemon, daemon_status, ctx)
            continue
        assert (proc / "root").samefile(jail), f"{proc}: expected root {jail} (wait launcher={launcher})"
        mounts = [line.split()[4] for line in (proc / "mountinfo").read_bytes().splitlines()]
        assert mounts == [b"/"] and not (proc / "ns/mnt").samefile(daemon / "ns/mnt"), (
            f"{proc}: expected a private mount namespace with only the jail mounted; mounts={mounts}"
        )
        _threads(proc, int(daemon_status["Seccomp_filters"]))


def _remember_snapshots(ctx, run, placeholders):
    snapshots = _rows(ctx, f"select snapshot_id, path, overlay_path from snapshots "
                           f"where vm_id in ({placeholders})", run.ids)
    for row in snapshots:
        if row["snapshot_id"]:
            run.snapshots.add(row["snapshot_id"])
        run.paths.update(Path(row[k]) for k in ("path", "overlay_path") if row[k])
        run.paths.add(Path(row["path"] + ".integrity"))  # taritd/src/disk.rs:719-729


def _cleanup(ctx, run):
    """Reconcile by owned VM ID, including snapshots whose POST reply was lost."""
    if not run.ids:
        return
    ids = tuple(run.ids)
    placeholders = ",".join("?" for _ in ids)
    errors = []
    try:
        for row in _rows(
            ctx,
            f"select runtime_jail_path from vms where id in ({placeholders})", ids
        ):
            if row["runtime_jail_path"]:
                run.paths.add(Path(row["runtime_jail_path"]))
        _remember_snapshots(ctx, run, placeholders)
    except Exception as exc:
        errors.append(f"enumerate owned resources: {exc}")
    for vm_id in reversed(ids):
        try:
            ctx.request("DELETE", f"/v1/vms/{vm_id}", expected={204, 404})
            ctx.request("GET", f"/v1/vms/{vm_id}", expected=404)
            ctx.vms.pop(vm_id, None)
        except Exception as exc:
            errors.append(f"VM {vm_id}: {exc}")
    for sid in sorted(run.snapshots):
        try:
            ctx.request("DELETE", f"/v1/snapshots/{sid}", expected={204, 404})
            ctx.snapshots.pop(sid, None)
            ctx.snapshot_balloon_targets.pop(sid, None)
        except Exception as exc:
            errors.append(f"snapshot {sid}: {exc}")
    for row in _rows(ctx, f"select snapshot_id from snapshots where vm_id in ({placeholders})", ids):
        errors.append(f"remaining snapshot {row['snapshot_id']}")
    owned_names = {f"tarit-{i}" for i in ids}
    for pid, argv in _serve_processes(ctx).items():
        if any(Path(os.fsdecode(arg)).name in owned_names for arg in argv):
            errors.append(f"remaining VMM PID {pid}")
    errors.extend(f"remaining path {p}" for p in run.paths if os.path.lexists(p))
    assert not errors, f"{PHASE} cleanup: " + ", ".join(errors)
    run.ids.clear()
    run.paths.clear()
    run.snapshots.clear()


def step(ctx: Gate, rng: random.Random) -> None:
    run = ctx._vmm_invariants
    _cleanup(ctx, run)
    if not run.actions:
        run.actions = ["fork", "wake", "restore"]
        rng.shuffle(run.actions)
    action = run.actions.pop()
    source = str(uuid.uuid4())
    run.ids.append(source)
    proof = f"vmm-invariants-{rng.getrandbits(64):016x}"
    ctx.create(proof, vm_id=source)
    _, row = ctx.request("GET", f"/v1/vms/{source}")
    assert row.get("startup_path") == "cold", f"{source}: expected cold create, got {row}"
    check(ctx)  # Includes the original VMM even when wake replaces it in this step.
    if action == "wake":
        ctx.transition(source, "hibernate")
        rows = _rows(ctx, "select status,pid,runtime_jail_path from vms where id=?", (source,))
        assert rows == [{"status": "hibernated", "pid": None, "runtime_jail_path": None}], rows
        check(ctx)  # A leaked pre-hibernation launcher/child now has no resident DB owner.
        _remember_snapshots(ctx, run, "?")
        ctx.transition(source, "resume")
        ctx.assert_proof(source, proof)
    else:
        child = str(uuid.uuid4())
        run.ids.append(child)  # Both APIs accept caller IDs; retain ownership before POST.
        if action == "fork":
            _, response = ctx.request("POST", f"/v1/vms/{source}/fork", {"id": child}, 201)
            assert response["source_vm_id"] == source, f"fork returned wrong source: {response}"
            row = response["vm"]
        else:
            sid = ctx.snapshot(source)
            assert sid, f"{source}: no snapshot returned"
            run.snapshots.add(sid)
            _, row = ctx.request("POST", "/v1/restore", {"id": child, "snapshot_id": sid}, 201)
        ctx.check_public_vm(row, "running")
        assert row["id"] == child, f"{action}: expected {child}, got {row}"
        ctx.vms[child] = Vm("running", proof)
        ctx.assert_proof(child, proof)


def teardown(ctx: Gate) -> None:
    if hasattr(ctx, "_vmm_invariants"):
        # If an HTTP response was lost, DELETE's 404 and a fresh DB/proc scan
        # allow a second pass to finish without guessing which mutation won.
        try:
            _cleanup(ctx, ctx._vmm_invariants)
        except Exception:
            _cleanup(ctx, ctx._vmm_invariants)
        del ctx._vmm_invariants


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("base-url", "api-key", "database", "vmm"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--jail-uid-base", type=int, default=300000)
    parser.add_argument("--jail-uid-count", type=int, default=4)
    parser.add_argument("--max-vms", type=int, default=4)
    parser.add_argument("--max-snapshots", type=int, default=8)
    parser.add_argument("--test-failpoints", action="store_true",
                        help="allow the three additional keys compiled into a test-failpoints taritd")
    parser.add_argument("--check-wait-launcher", action="store_true",
                        help="apply executor.rs's wait-parent contract to a verified PID namespace launcher")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--steps", type=int, default=3)
    args = parser.parse_args()
    if args.steps < 1:
        parser.error("--steps must be positive")
    ctx = Gate(args.base_url, args.api_key, args.database, args.vmm, args.jail_uid_base,
               args.jail_uid_count, args.max_vms, args.max_snapshots)
    ctx.vmm_test_failpoints = args.test_failpoints
    ctx.vmm_check_wait_launcher = args.check_wait_launcher
    rng = random.Random(args.seed)

    def stop(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    try:
        setup(ctx)
        for _ in range(args.steps):
            step(ctx, rng)
            check(ctx)
    finally:
        teardown(ctx)
    print(f"VMM_INVARIANTS_PASS seed={args.seed} steps={args.steps}")


if __name__ == "__main__":
    main()
