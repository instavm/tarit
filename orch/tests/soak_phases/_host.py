"""Host-level leak checks for the long soak.

Two kinds of fact are checked against what taritd's database says is live:

* exact facts: VMM and taritd processes, per-VM jail directories
  (<jail base>/tarit-<vm id>, supervisor.rs Jails::root_for), TAP devices and
  their nft ingress chains. Something that existed at the baseline is ignored;
  anything else not accounted for by a live database row is a suspect, and a
  suspect seen by two checks in a row (or by the final check) is a leak. The
  two-sightings rule keeps an operation taritd runs on its own (an idle
  hibernation, a staged snapshot being renamed) from failing the soak, without
  any sleep standing in for proof.
* overlay and snapshot files under TARIT_SOCKET_DIR are only judged by the
  final check, when no VM of the phases is left: a file that is new since the
  baseline and named by no remaining database row is a leak. While VMs run
  their count and bytes are only logged, because which database column names
  which file of a snapshot bundle is an implementation detail.
* trends: taritd's open file descriptors and resident memory, and free disk,
  against the baseline taken before the first phase ran, with bounds the
  operator can set.

TAPs and nft chains are host-global, so they are compared with the baseline,
not with zero. Reading /proc of jailed processes and the database needs root.

Everything that touches the host goes through `HostView`, so the parsing and
the accounting are testable without a host.
"""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import subprocess
from dataclasses import dataclass, field
from typing import Callable

RESIDENT = {"running", "paused", "suspended", "creating"}
TAP = re.compile(r"^insta[0-9]+$")
JAIL = re.compile(r"^tarit-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")
INGRESS_TABLE = re.compile(r"^taritd_ingress(_[0-9]+)?$")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@dataclass(frozen=True)
class Process:
    pid: int
    ppid: int
    exe: str
    cmdline: str


@dataclass
class Limits:
    fd_slack: int = 64            # taritd fds above baseline with no VM live
    fd_per_vm: int = 16           # more allowed per resident VM
    fd_slack_end: int = 16        # allowed above baseline once everything is gone
    rss_growth_bytes: int = 256 * 1024 * 1024
    min_free_bytes: int = 1024 * 1024 * 1024
    disk_tolerance_bytes: int = 128 * 1024 * 1024


@dataclass
class Sample:
    resident: dict[str, int | None]          # vm id -> pid (None when unknown)
    live: set[str]                           # every vm id whose row is not stopped
    processes: list[Process]
    taritd_pid: int | None
    taritd_fds: int | None
    taritd_rss: int | None
    taps: set[str] | None
    ingress_chains: set[str] | None
    jails: set[str] | None
    runtime_files: dict[str, int]            # path -> bytes, under overlays/ and snapshots/
    referenced: str                          # every path-like database value, joined
    free_bytes: int | None


def parse_status(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields[key.strip()] = value.strip()
    return fields


def parse_rss_bytes(status: dict[str, str]) -> int | None:
    value = status.get("VmRSS")
    if not value:
        return None
    number, _, unit = value.partition(" ")
    scale = {"kB": 1024, "mB": 1024 * 1024, "": 1}.get(unit.strip(), 1024)
    return int(number) * scale


def parse_ingress_chains(listing: str) -> set[str]:
    """`nft list chains netdev` -> the taritd ingress chains, as "table chain"."""
    names = set()
    table = None
    for line in listing.splitlines():
        words = line.split()
        if words[:2] == ["table", "netdev"]:
            table = words[2] if INGRESS_TABLE.fullmatch(words[2]) else None
        elif words[:1] == ["chain"] and table:
            names.add(f"{table} {words[1]}")
    return names


def descendants(processes: list[Process], roots: set[int]) -> set[int]:
    """Every pid below the roots, the roots included."""
    children: dict[int, list[int]] = {}
    for process in processes:
        children.setdefault(process.ppid, []).append(process.pid)
    found: set[int] = set()
    stack = [pid for pid in roots]
    while stack:
        pid = stack.pop()
        if pid in found:
            continue
        found.add(pid)
        stack.extend(children.get(pid, ()))
    return found


def ancestors(processes: list[Process], pid: int) -> set[int]:
    parent = {process.pid: process.ppid for process in processes}
    found: set[int] = set()
    while pid in parent and pid not in found and pid > 1:
        found.add(pid)
        pid = parent[pid]
    return found


class HostView:
    """Reads the host. Every path and command is injectable for tests."""

    def __init__(self, proc_root: str = "/proc", sys_net: str = "/sys/class/net",
                 run: Callable[[list[str]], str | None] | None = None) -> None:
        self.proc_root = proc_root
        self.sys_net = sys_net
        self.run = run or self._run

    @staticmethod
    def _run(argv: list[str]) -> str | None:
        if shutil.which(argv[0]) is None:
            return None
        result = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
        return result.stdout if result.returncode == 0 else None

    def processes(self) -> list[Process]:
        found = []
        try:
            entries = os.listdir(self.proc_root)
        except OSError:
            return found
        for entry in entries:
            if not entry.isdigit():
                continue
            base = os.path.join(self.proc_root, entry)
            try:
                with open(os.path.join(base, "status"), encoding="utf-8") as handle:
                    status = parse_status(handle.read())
                with open(os.path.join(base, "cmdline"), "rb") as handle:
                    cmdline = handle.read().replace(b"\0", b" ").decode(errors="replace").strip()
            except OSError:
                continue
            try:
                exe = os.path.realpath(os.path.join(base, "exe"))
            except OSError:
                exe = ""
            found.append(Process(int(entry), int(status.get("PPid", "0") or 0), exe, cmdline))
        return found

    def fd_count(self, pid: int) -> int | None:
        try:
            return len(os.listdir(os.path.join(self.proc_root, str(pid), "fd")))
        except OSError:
            return None

    def rss_bytes(self, pid: int) -> int | None:
        try:
            with open(os.path.join(self.proc_root, str(pid), "status"), encoding="utf-8") as handle:
                return parse_rss_bytes(parse_status(handle.read()))
        except OSError:
            return None

    def environ(self, pid: int) -> dict[str, str]:
        try:
            with open(os.path.join(self.proc_root, str(pid), "environ"), "rb") as handle:
                raw = handle.read()
        except OSError:
            return {}
        values = {}
        for item in raw.split(b"\0"):
            key, sep, value = item.decode(errors="replace").partition("=")
            if sep:
                values[key] = value
        return values

    def taps(self) -> set[str] | None:
        try:
            return {name for name in os.listdir(self.sys_net) if TAP.fullmatch(name)}
        except OSError:
            return None

    def ingress_chains(self) -> set[str] | None:
        listing = self.run(["nft", "list", "chains", "netdev"])
        return None if listing is None else parse_ingress_chains(listing)

    @staticmethod
    def listdir(path: str) -> set[str] | None:
        try:
            return set(os.listdir(path))
        except FileNotFoundError:
            return set()
        except OSError:
            return None

    @staticmethod
    def files_under(path: str) -> dict[str, int]:
        found: dict[str, int] = {}
        for directory, _, names in os.walk(path):
            for name in names:
                full = os.path.join(directory, name)
                try:
                    found[full] = os.lstat(full).st_size
                except OSError:
                    pass
        return found

    @staticmethod
    def free_bytes(path: str) -> int | None:
        try:
            stats = os.statvfs(path)
        except OSError:
            return None
        return stats.f_bavail * stats.f_frsize


def database_facts(database: str) -> tuple[dict[str, int | None], set[str], str]:
    """(resident vm id -> pid, ids of every VM not stopped, every path-like
    value of a live row, joined).

    Rows of stopped VMs are left out of the references: a deleted VM's stale
    row must not account for a file it leaked.
    """
    resident: dict[str, int | None] = {}
    live: set[str] = set()
    values: list[str] = []
    with sqlite3.connect(f"file:{database}?mode=ro", uri=True, timeout=10) as connection:
        tables = [row[0] for row in connection.execute(
            "select name from sqlite_master where type = 'table'"
        )]
        for table in tables:
            cursor = connection.execute(f'select * from "{table}"')
            columns = [item[0] for item in cursor.description]
            for row in cursor:
                record = dict(zip(columns, row))
                if table == "vms":
                    if record.get("status") == "stopped":
                        continue
                    live.add(str(record["id"]))
                    if record.get("status") in RESIDENT:
                        pid = record.get("pid")
                        resident[str(record["id"])] = int(pid) if pid else None
                for value in record.values():
                    if isinstance(value, str) and "/" in value:
                        values.append(value)
    return resident, live, "\n".join(values)


def _names(references: str, path: str, suffix: str = "") -> bool:
    """Whether `path` (then `suffix`) occurs in the values as a whole path, not
    as a prefix of a longer one: /a/b does not name /a/bc or /a/b/c."""
    pattern = r"(?<![\w./-])" + re.escape(path) + suffix + r"(?![\w./-])"
    return re.search(pattern, references) is not None


def referenced(path: str, references: str, root: str) -> bool:
    """Whether a live database value names the file, its bundle, or a directory
    below `root` holding it (a value may be a JSON list of paths)."""
    if _names(references, path):
        return True
    parent = os.path.dirname(path)
    root = root.rstrip("/")
    while parent and parent.startswith(root + "/") and parent.count("/") > root.count("/") + 1:
        # Only directories below the per-kind ones (snapshots/, overlays/).
        if _names(references, parent):
            return True
        parent = os.path.dirname(parent)
    stem, extension = os.path.splitext(path)
    return bool(extension) and _names(references, stem, r"\.[A-Za-z0-9_-]+")


class HostMonitor:
    def __init__(self, *, database: str, vmm: str, taritd: str | None, run_dir: str,
                 socket_dir: str, jail_base: str, storage_path: str, net: bool,
                 limits: Limits, view: HostView | None = None,
                 facts: Callable[[str], tuple[dict[str, int | None], set[str], str]] = database_facts,
                 self_pid: int | None = None, log: Callable[[str], None] = print) -> None:
        self.database = database
        self.vmm = os.path.realpath(vmm)
        self.taritd = os.path.realpath(taritd) if taritd else None
        self.run_dir = run_dir.rstrip("/")
        self.socket_dir = socket_dir.rstrip("/")
        self.jail_base = jail_base.rstrip("/")
        self.storage_path = storage_path
        self.net = net
        self.limits = limits
        self.view = view or HostView()
        self.facts = facts
        self.self_pid = os.getpid() if self_pid is None else self_pid
        self.log = log
        self.base: Sample | None = None
        self.suspects: set[str] = set()
        self.checks = 0

    # --- sampling ---

    def find_taritd(self, processes: list[Process]) -> int | None:
        """The taritd serving this run: its binary, and TARIT_DB is our database."""
        if self.taritd is None:
            return None
        database = os.path.realpath(self.database)
        for process in processes:
            if process.exe != self.taritd:
                continue
            env_db = self.view.environ(process.pid).get("TARIT_DB")
            if env_db and os.path.realpath(env_db) == database:
                return process.pid
        return None

    def sample(self) -> Sample:
        resident, live, references = self.facts(self.database)
        processes = self.view.processes()
        taritd_pid = self.find_taritd(processes)
        runtime_files: dict[str, int] = {}
        for sub in ("overlays", "snapshots"):
            runtime_files.update(self.view.files_under(os.path.join(self.socket_dir, sub)))
        return Sample(
            resident=resident,
            live=set(live) | set(resident),
            processes=processes,
            taritd_pid=taritd_pid,
            taritd_fds=None if taritd_pid is None else self.view.fd_count(taritd_pid),
            taritd_rss=None if taritd_pid is None else self.view.rss_bytes(taritd_pid),
            taps=self.view.taps(),
            ingress_chains=self.view.ingress_chains() if self.net else None,
            jails=self.view.listdir(self.jail_base),
            runtime_files=runtime_files,
            referenced=references,
            free_bytes=self.view.free_bytes(self.storage_path),
        )

    def baseline(self) -> Sample:
        self.base = self.sample()
        base = self.base
        self.log(
            f"HOST_BASELINE taritd_pid={base.taritd_pid} fds={base.taritd_fds} "
            f"rss={base.taritd_rss} taps={len(base.taps or ())} "
            f"ingress_chains={len(base.ingress_chains or ())} free={base.free_bytes} "
            f"resident={len(base.resident)}"
        )
        return base

    # --- accounting ---

    def problems(self, now: Sample, final: bool) -> tuple[dict[str, str], list[str]]:
        """(exact suspects keyed for the two-sightings rule, trend failures)."""
        assert self.base is not None, "baseline() first"
        base = self.base
        limits = self.limits
        suspects: dict[str, str] = {}
        failures: list[str] = []
        if final and now.resident:
            failures.append(f"VMs still live after every phase's teardown: {sorted(now.resident)}")

        # Processes: every VMM-like process must be a live VM's (or below one).
        by_pid = {process.pid: process for process in now.processes}
        resident_pids = {pid for pid in now.resident.values() if pid}
        for vm_id, pid in now.resident.items():
            if pid and pid not in by_pid:
                suspects[f"dead-vmm:{vm_id}"] = f"live VM {vm_id} has no process {pid}"
        allowed = descendants(now.processes, resident_pids)
        for pid in resident_pids:
            # A jailer or supervisor between taritd and the VMM is the VM's too.
            allowed |= ancestors(now.processes, pid)
        allowed |= ancestors(now.processes, self.self_pid) | {self.self_pid}
        if now.taritd_pid is not None:
            allowed.add(now.taritd_pid)
        candidates: set[int] = set()
        for process in now.processes:
            if process.exe == self.vmm or (self.run_dir and self.run_dir in process.cmdline):
                candidates.add(process.pid)
        if now.taritd_pid is not None:
            candidates |= descendants(now.processes, {now.taritd_pid}) - {now.taritd_pid}
        baseline_pids = {(p.pid, p.exe) for p in base.processes}
        for pid in sorted(candidates - allowed):
            if (pid, by_pid[pid].exe) in baseline_pids:
                continue
            process = by_pid[pid]
            suspects[f"process:{pid}:{process.exe}"] = (
                f"process {pid} ({process.exe} {process.cmdline[:160]}) belongs to no live VM"
            )
        if self.taritd is not None:
            if now.taritd_pid is None:
                failures.append("the taritd under test is gone")
            others = [p.pid for p in now.processes
                      if p.exe == self.taritd and p.pid != now.taritd_pid
                      and p.ppid != now.taritd_pid]
            for pid in others:
                suspects[f"taritd:{pid}"] = f"a second taritd process {pid} is running"

        # Jails: tarit-<id> directories of VMs that are not stopped. Whether a
        # hibernated VM keeps its directory is not pinned down, so any live
        # row accounts for one; at the end there must be none.
        if now.jails is None:
            failures.append(f"cannot list the jail base {self.jail_base}")
        else:
            for name in sorted(now.jails - (base.jails or set())):
                match = JAIL.fullmatch(name)
                if match and match.group(1) not in now.live:
                    suspects[f"jail:{name}"] = f"jail {self.jail_base}/{name} belongs to no live VM"

        # Runtime files, at quiescence only: new since the baseline and named
        # by no remaining database row.
        if final:
            for path in sorted(set(now.runtime_files) - set(base.runtime_files)):
                name = os.path.basename(path)
                if name.startswith(".stage-"):
                    suspects[f"file:{path}"] = f"staging file {path} left behind"
                elif not referenced(path, now.referenced, self.socket_dir):
                    suspects[f"file:{path}"] = (
                        f"{path} ({now.runtime_files[path]} bytes) is named by no remaining "
                        "database row"
                    )

        # TAPs and ingress chains: the baseline plus one per resident networked VM.
        expected_net = len(now.resident) if self.net else 0
        if now.taps is not None and base.taps is not None:
            extra = now.taps - base.taps
            if len(extra) > expected_net:
                suspects["taps"] = (
                    f"{len(extra)} TAPs beyond the baseline for {expected_net} live networked "
                    f"VMs: {sorted(extra)}"
                )
            if final and extra:
                suspects["taps"] = f"TAPs left after teardown: {sorted(extra)}"
        if now.ingress_chains is not None and base.ingress_chains is not None:
            extra = now.ingress_chains - base.ingress_chains
            if len(extra) > expected_net or (final and extra):
                suspects["ingress-chains"] = (
                    f"nft ingress chains beyond the baseline: {sorted(extra)} "
                    f"for {expected_net} live networked VMs"
                )

        # Trends.
        if now.taritd_fds is not None and base.taritd_fds is not None:
            if final:
                bound = base.taritd_fds + limits.fd_slack_end
            else:
                bound = base.taritd_fds + limits.fd_slack + limits.fd_per_vm * len(now.resident)
            if now.taritd_fds > bound:
                suspects["fds"] = (
                    f"taritd has {now.taritd_fds} open descriptors, bound {bound} "
                    f"(baseline {base.taritd_fds}, {len(now.resident)} live VMs)"
                )
        if now.taritd_rss is not None and base.taritd_rss is not None:
            bound = base.taritd_rss + limits.rss_growth_bytes
            if now.taritd_rss > bound:
                suspects["rss"] = (
                    f"taritd resident memory {now.taritd_rss} bytes exceeds baseline "
                    f"{base.taritd_rss} + {limits.rss_growth_bytes}"
                )
        if now.free_bytes is not None:
            if now.free_bytes < limits.min_free_bytes:
                failures.append(
                    f"only {now.free_bytes} bytes free on {self.storage_path} "
                    f"(floor {limits.min_free_bytes})"
                )
            if final and base.free_bytes is not None:
                consumed = base.free_bytes - now.free_bytes
                if consumed > limits.disk_tolerance_bytes:
                    suspects["disk"] = (
                        f"{consumed} bytes of {self.storage_path} not returned after teardown "
                        f"(tolerance {limits.disk_tolerance_bytes})"
                    )
        return suspects, failures

    def check(self, label: str, final: bool = False) -> list[str]:
        """Sample, account, and return the confirmed leaks (empty when clean)."""
        now = self.sample()
        self.checks += 1
        suspects, failures = self.problems(now, final)
        confirmed = [message for key, message in sorted(suspects.items())
                     if final or key in self.suspects]
        pending = [key for key in suspects if key not in self.suspects and not final]
        self.suspects = set(suspects)
        self.log(
            f"HOST_CHECK label={label} final={int(final)} resident={len(now.resident)} "
            f"processes_taritd_tree={len(descendants(now.processes, {now.taritd_pid})) if now.taritd_pid else 0} "
            f"fds={now.taritd_fds} rss={now.taritd_rss} taps={len(now.taps or ())} "
            f"ingress_chains={len(now.ingress_chains or ())} jails={len(now.jails or ())} "
            f"runtime_files={len(now.runtime_files)} "
            f"runtime_bytes={sum(now.runtime_files.values())} free={now.free_bytes} "
            f"suspects={len(pending)} leaks={len(confirmed) + len(failures)}"
        )
        for key in pending:
            self.log(f"HOST_SUSPECT {suspects[key]} (a leak if the next check sees it too)")
        return failures + confirmed
