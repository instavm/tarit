#!/usr/bin/env python3
"""Soak phase "sandbox_ops": the sandbox API of PR #214 under random churn.

Each step is one randomly chosen operation on a small fleet of the phase's own
VMs (at most TARIT_SOAK_SANDBOX_MAX_VMS, default 5):

* exec (POST /v1/vms/{id}/exec): buffered with exit status, stderr, argv,
  env, cwd, text and binary stdin, large output, concurrent commands and a
  missing cwd; past its timeout; streamed (server-sent events) to the end, past
  a timeout, or cut off by the client; in the background with a log_path
  (and a timeout_ms it must ignore), and killed again.
* files: writes of 0 bytes to 24 MiB, with and without parents and mode;
  full and ranged reads; stat; list; mkdir; move (also over a file or a
  link); delete of files, links and trees, and of a non-empty directory
  without recursive; symbolic links written through, and a chain of 40
  links that must be followed and a 41st that must be refused.
* checkpoints: snapshot with and without a name, rollback to one of the
  VM's own checkpoints (or to a foreign or unknown one, which must be refused),
  restore into a new VM, delete.
* fork: a single fork, and count 1..4 with and without keep_snapshot.
* hibernation: explicit hibernate, wake by resume, exec, file read, list or
  stat, and idle hibernation (idle_timeout_secs at create or by
  /idle-policy, a command longer than the timeout, hibernated by itself,
  woken by a request, timer off again). No idle timer is left armed across a
  step, so nothing changes behind the model's back.

The phase keeps a model of every VM: the digest of every file, every link and
directory under /soak, and the background processes it runs (identified by a
token in their command line). Checkpoints copy the model, rollback and
restore bring it back, forks copy it to every child. check() compares the
model with the guest exactly (sha256 of every file, readlink of every link,
every directory, no stray upload temp files, background processes by token
and pid, no other soak process, no zombie that outlives two checks) for every
running VM, and with the API for every VM (status, idle policy, in_use false
so no host session leaked, checkpoint list and head). Hibernated VMs are not
woken by check(); their content is compared when a step wakes them. With
root and the database readable it also checks the host: running VMs have a
live VMM, hibernated and deleted ones have no process, jail or pid. Every
--probe-every checks it opens TARIT_AGENT_SESSIONS_PER_VM sessions at once on
one VM: one leaked session makes one of them fail with 429.

Protects PR #214 (instavm/tarit, sandbox API): 4608578 (guest agent sessions),
79b1c68 (exec and file endpoints), d3a7c79 (idle hibernation), d603405
(multi-fork, rollback), c9781d6 / 723fbc9 / 6360a79 (writes through symbolic
links, stat of a link, the 40th link), 388fc14 (background exec not held to
the buffered deadline).

Requires "guest_agent": the rootfs must carry the vmm-agent built with this
VMM, otherwise exec and file calls return 422.

Run alone against a taritd (needs root for the host checks):

    cd orch/tests && python3 soak_phases/sandbox_ops.py --base-url ... \\
        --api-key ... --database .../fleet.db --vmm .../vmm \\
        --jail-uid-base 300000 --jail-uid-count 12 --max-vms 12 \\
        --capabilities guest_agent --seed 7 --steps 50
"""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import json
import os
import posixpath
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lifecycle_state_machine import (  # noqa: E402
    PRIVATE_VM_FIELDS, PUBLIC_VM_FIELDS, Vm as GateVm, is_busy_conflict)

PHASE = "sandbox_ops"
REQUIRES = {"guest_agent"}

ROOT = "/soak"
BASE_DIRS = ("/soak/a", "/soak/b")
LOG_DIR = "/var/tmp/soak-logs"
TOKEN_PREFIX = "soakp_"
TOKEN = re.compile(r"soakp_[a-z]+_[0-9a-f]+")
MAX_LINK_HOPS = 40
HEAD_UNKNOWN = "unknown"
STATE_ATTR = "_sandbox_ops_state"
FILE_SIZES = (0, 1, 100, 4096, 65537, (1 << 20) + 3, (8 << 20) + 5, (24 << 20) + 1)
FILE_SIZE_WEIGHTS = (2, 2, 3, 3, 3, 3, 2, 1)
RESIDENT = {"running", "paused", "suspended", "creating"}


def _env_int(name: str, default: int) -> int:
    value = os.environ.get(name, "")
    return int(value) if value.strip() else default


# --- the model ---


@dataclass
class FileModel:
    seed: int
    size: int
    digest: str
    mode: str | None = None


@dataclass
class Background:
    pid: int
    log: str


@dataclass
class Tree:
    """What a checkpoint captures: disk under /soak and the soak processes."""

    files: dict[str, FileModel] = field(default_factory=dict)
    links: dict[str, str] = field(default_factory=dict)
    dirs: set[str] = field(default_factory=set)
    bg: dict[str, Background] = field(default_factory=dict)

    def copy(self) -> "Tree":
        return Tree(
            {path: FileModel(**vars(item)) for path, item in self.files.items()},
            dict(self.links),
            set(self.dirs),
            {token: Background(item.pid, item.log) for token, item in self.bg.items()},
        )

    def bytes(self) -> int:
        return sum(item.size for item in self.files.values())

    def resolve(self, path: str) -> str | None:
        """The file a path names after following links; None for a loop or >40 hops."""
        hops = 0
        while path in self.links:
            if hops == MAX_LINK_HOPS:
                return None
            path = posixpath.normpath(posixpath.join(posixpath.dirname(path), self.links[path]))
            hops += 1
        return path

    def exists(self, path: str) -> bool:
        return path in self.files or path in self.links or path in self.dirs or path == ROOT

    def add_dir(self, path: str) -> None:
        while path != ROOT and path.startswith(ROOT + "/"):
            self.dirs.add(path)
            path = posixpath.dirname(path)

    def remove_tree(self, path: str) -> None:
        prefix = path + "/"
        for table in (self.files, self.links):
            for item in [key for key in table if key == path or key.startswith(prefix)]:
                del table[item]
        self.dirs = {item for item in self.dirs if item != path and not item.startswith(prefix)}

    def children(self, path: str) -> dict[str, str]:
        """name -> type of the direct entries of a directory."""
        entries = {}
        for table, kind in ((self.files, "file"), (self.links, "symlink"), (self.dirs, "dir")):
            for item in table:
                if posixpath.dirname(item) == path:
                    entries[posixpath.basename(item)] = kind
        return entries


@dataclass
class SbxVm:
    id: str
    family: int
    tree: Tree
    status: str = "running"
    head: str | None = None
    rollback_ok: set[str] = field(default_factory=set)
    zombies: set[int] = field(default_factory=set)
    max_bytes: int | None = None  # from the guest's free disk at create


@dataclass
class Checkpoint:
    id: str
    vm_id: str
    family: int
    tree: Tree
    parent: str | None


@dataclass
class State:
    max_vms: int
    max_snapshots: int
    max_bytes: int
    probe_every: int
    vms: dict[str, SbxVm] = field(default_factory=dict)
    snapshots: dict[str, Checkpoint] = field(default_factory=dict)
    orphan_snapshots: set[str] = field(default_factory=set)
    deleted_vms: set[str] = field(default_factory=set)
    deleted_snapshots: list[str] = field(default_factory=list)
    families: int = 0
    checks: int = 0
    probe_cursor: int = 0
    actions: dict[str, int] = field(default_factory=dict)
    retries: dict[str, int] = field(default_factory=dict)


def content(seed: int, size: int) -> bytes:
    return random.Random(seed).randbytes(size)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def token(rng: random.Random, kind: str) -> str:
    return f"{TOKEN_PREFIX}{kind}_{rng.getrandbits(48):012x}"


# --- HTTP ---


def _url(ctx, path: str, query: dict | None = None) -> str:
    url = ctx.base_url + path
    if query:
        url += "?" + urllib.parse.urlencode(query)
    return url


BUSY_RETRY_SECONDS = 30.0

# GET /v1/vms/{id} answers 503 while the VM is hibernating or its lifecycle is
# being reconciled, because the stored record is not trustworthy mid-transition
# (taritd ops::get_local; orch/docs/API.md, "Lifecycle transition"). Idle
# hibernation runs in the background, so a status poll can land in it. The
# public body is the generic one below; on a single host nothing else makes
# this route answer it. Retry it briefly. A 503 on any other route, with any
# other body, or one that outlasts this bound still fails.
VM_RECORD_PATH = re.compile(r"/v1/vms/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                            r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
LIFECYCLE_PENDING_BODY = {"error": "service unavailable"}
LIFECYCLE_PENDING_RETRY_SECONDS = 30.0


def is_busy(status: int, payload: bytes) -> bool:
    """taritd's documented transient conflict: another operation holds the VM's
    gate for more than 100 ms (orch/docs/API.md, "Busy VM"). Retry it; any other
    409 is real. Decided by the lifecycle gate's predicate: `"code": "busy"`,
    or the error text for servers older than the code."""
    if status != 409:
        return False
    try:
        return is_busy_conflict(status, json.loads(payload))
    except ValueError:
        return False


def is_lifecycle_pending(method: str, path: str, status: int, payload: bytes) -> bool:
    """The documented 503 of GET /v1/vms/{id} during a lifecycle transition."""
    if method != "GET" or status != 503 or not VM_RECORD_PATH.fullmatch(path):
        return False
    try:
        return json.loads(payload) == LIFECYCLE_PENDING_BODY
    except ValueError:
        return False


def _request_through_busy(send, what: str, seconds: float = BUSY_RETRY_SECONDS,
                          pending=None, retries: dict | None = None):
    """Call send() -> (status, payload) again while it answers the busy 409,
    or, when pending(status, payload) is given and true, the lifecycle 503.

    Each kind has its own bound (BUSY_RETRY_SECONDS, LIFECYCLE_PENDING_RETRY_SECONDS);
    once it is spent the last answer is returned for the caller to judge.
    Retries are counted by kind in ``retries`` when given.

    lifecycle_state_machine.Gate.request_through_busy is not a drop-in
    replacement: it raises on any status the caller did not expect and decodes
    JSON, while this one returns every answer (raw bytes, also for a streamed
    exec) to the caller.
    """
    started = time.monotonic()
    attempt = 0
    while True:
        status, payload = send()
        if is_busy(status, payload):
            kind, bound = "busy", seconds
        elif pending is not None and pending(status, payload):
            kind, bound = "lifecycle_pending", LIFECYCLE_PENDING_RETRY_SECONDS
        else:
            return status, payload
        if time.monotonic() - started >= bound:
            return status, payload
        attempt += 1
        if retries is not None:
            retries[kind] = retries.get(kind, 0) + 1
        if kind == "busy":
            _note(f"{what}: VM busy with another operation, retry {attempt}")
        else:
            _note(f"{what}: 503 during a lifecycle transition, retry {attempt}")
        time.sleep(min(0.1 * 2 ** min(attempt, 4), 1.0))


def _http(ctx, method: str, path: str, *, query: dict | None = None,
          json_body: object | None = None, data: bytes | None = None,
          expected: int | set[int] = 200, timeout: float = 180) -> tuple[int, bytes]:
    headers = {"X-API-Key": ctx.api_key}
    if json_body is not None:
        data = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    elif data is not None:
        headers["Content-Type"] = "application/octet-stream"

    def send() -> tuple[int, bytes]:
        request = urllib.request.Request(_url(ctx, path, query), data=data, method=method,
                                         headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    state = getattr(ctx, STATE_ATTR, None)
    status, payload = _request_through_busy(
        send, f"{method} {path}",
        pending=lambda code, body: is_lifecycle_pending(method, path, code, body),
        retries=state.retries if state is not None else None)
    allowed = {expected} if isinstance(expected, int) else set(expected)
    if status not in allowed:
        shown = path + ("?" + urllib.parse.urlencode(query) if query else "")
        raise AssertionError(
            f"{method} {shown}: expected HTTP {sorted(allowed)}, got {status}: "
            f"{payload[:2000].decode(errors='replace')}"
        )
    ctx.operations += 1
    return status, payload


def _json(ctx, method: str, path: str, body: object | None = None, *,
          expected: int | set[int] = 200, timeout: float = 180,
          query: dict | None = None) -> tuple[int, object]:
    if body is None and method in {"POST", "PUT", "PATCH"}:
        body = {}
    status, payload = _http(ctx, method, path, query=query, json_body=body,
                            expected=expected, timeout=timeout)
    if not payload:
        return status, None
    try:
        return status, json.loads(payload)
    except json.JSONDecodeError as error:
        raise AssertionError(f"{method} {path}: non-JSON response {payload[:400]!r}") from error


class SseParser:
    """Server-sent events, one line at a time: feed() returns (event, data) when one ends."""

    def __init__(self) -> None:
        self.event: str | None = None
        self.data: list[str] = []

    def feed(self, line: str) -> tuple[str, object] | None:
        line = line.rstrip("\r\n")
        if line == "":
            if self.event is None and not self.data:
                return None
            text = "\n".join(self.data)
            try:
                value: object = json.loads(text) if text else None
            except json.JSONDecodeError:
                value = text
            event = (self.event or "message", value)
            self.event, self.data = None, []
            return event
        if line.startswith(":"):
            return None
        name, _, value = line.partition(":")
        if value.startswith(" "):
            value = value[1:]
        if name == "event":
            self.event = value
        elif name == "data":
            self.data.append(value)
        return None


def _stream(ctx, vm_id: str, body: dict, stop=None, timeout: float = 120) -> list[tuple[str, object]]:
    """POST a streamed exec; read events until exit/error, or until stop(event) is true."""
    opened: list = []

    def send() -> tuple[int, bytes]:
        request = urllib.request.Request(
            _url(ctx, f"/v1/vms/{vm_id}/exec"),
            data=json.dumps(dict(body, stream=True)).encode(),
            method="POST",
            headers={"X-API-Key": ctx.api_key, "Content-Type": "application/json",
                     "Accept": "text/event-stream"},
        )
        try:
            opened.append(urllib.request.urlopen(request, timeout=timeout))
            return opened[-1].status, b""
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    status, payload = _request_through_busy(send, f"streamed exec on {vm_id}")
    if not opened or status != 200:
        raise AssertionError(f"streamed exec on {vm_id}: HTTP {status}: {payload[:2000]!r}")
    response = opened[-1]
    ctx.operations += 1
    events: list[tuple[str, object]] = []
    parser = SseParser()
    try:
        assert response.status == 200, response.status
        kind = response.headers.get("Content-Type", "")
        assert kind.startswith("text/event-stream"), f"streamed exec content type {kind!r}"
        for raw in response:
            event = parser.feed(raw.decode(errors="replace"))
            if event is None:
                continue
            events.append(event)
            if stop is not None and stop(event):
                break
            if event[0] in {"exit", "error"}:
                break
    finally:
        response.close()
    return events


def _until(probe, seconds: float, what: str, interval: float = 0.25) -> None:
    """Poll probe() (None when satisfied, else a reason) until the deadline."""
    deadline = time.monotonic() + seconds
    reason = probe()
    while reason is not None:
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} within {seconds:.0f}s: {reason}")
        time.sleep(interval)
        reason = probe()


def _check_record(row: object, vm_id: str | None = None, status: str | None = None) -> dict:
    assert isinstance(row, dict), row
    private = set(row) & PRIVATE_VM_FIELDS
    assert not private, f"VM record exposes private fields {sorted(private)}: {row}"
    assert set(row) <= PUBLIC_VM_FIELDS, f"VM record has unexpected fields: {row}"
    uuid.UUID(row["id"])
    if vm_id is not None:
        assert row["id"] == vm_id, (vm_id, row)
    if status is not None:
        assert row["status"] == status, f"expected status {status}: {row}"
    return row


# --- state and bookkeeping ---


def _state(ctx) -> State:
    state = getattr(ctx, STATE_ATTR, None)
    if state is None:
        state = State(
            max_vms=max(1, min(_env_int("TARIT_SOAK_SANDBOX_MAX_VMS", 5), ctx.max_vms)),
            max_snapshots=max(1, min(_env_int("TARIT_SOAK_SANDBOX_MAX_SNAPSHOTS", 6),
                                     ctx.max_snapshots)),
            max_bytes=_env_int("TARIT_SOAK_SANDBOX_MAX_BYTES", 64 << 20),
            probe_every=max(1, _env_int("TARIT_SOAK_SANDBOX_PROBE_EVERY", 10)),
        )
        setattr(ctx, STATE_ATTR, state)
    return state


def _note(message: str) -> None:
    print(f"   {PHASE}: {message}", flush=True)


def _adopt(ctx, state: State, vm_id: str, vm: SbxVm) -> None:
    state.vms[vm_id] = vm
    ctx.vms[vm_id] = GateVm(vm.status, "")


def _forget(ctx, state: State, vm_id: str) -> None:
    state.vms.pop(vm_id, None)
    ctx.vms.pop(vm_id, None)
    ctx.deleted.add(vm_id)
    state.deleted_vms.add(vm_id)
    for snapshot in state.snapshots.values():
        if snapshot.vm_id == vm_id:
            snapshot.vm_id = ""


def _set_status(ctx, vm: SbxVm, status: str) -> None:
    vm.status = status
    if vm.id in ctx.vms:
        ctx.vms[vm.id].status = status


def _listed_vm_ids(ctx) -> set[str]:
    _, rows = _json(ctx, "GET", "/v1/vms")
    return {row["id"] for row in rows}


def _listed_snapshot_ids(ctx) -> set[str]:
    _, rows = _json(ctx, "GET", "/v1/snapshots")
    return {row["snapshot_id"] for row in rows}


def _database_readable(ctx) -> bool:
    return bool(getattr(ctx, "database", None)) and os.access(ctx.database, os.R_OK)


def _capacity_full(ctx, need: int) -> bool:
    """Whether the node cannot place `need` more 256 MiB, 1 vCPU VMs."""
    if not _database_readable(ctx):
        return False
    rows = ctx.database_rows("select status,memory_mib,vcpus from vms")
    live = [row for row in rows if row["status"] in RESIDENT]
    return (
        len(live) + need > ctx.max_vms
        or sum(row["memory_mib"] for row in live) + 256 * need > 256 * ctx.max_vms
        or sum(row["vcpus"] for row in live) + need > ctx.max_vms
    )


def _room(state: State) -> int:
    return state.max_vms - len(state.vms)


def _new_family(state: State) -> int:
    state.families += 1
    return state.families


def _running(state: State) -> list[SbxVm]:
    return [vm for vm in state.vms.values() if vm.status == "running"]


def _pick(rng: random.Random, items):
    items = sorted(items, key=lambda item: getattr(item, "id", item))
    return rng.choice(items) if items else None


def _guest_ready(ctx, vm: SbxVm) -> bool:
    """A guest call on a hibernated VM wakes it; skip it when the node is full."""
    if vm.status == "hibernated" and _capacity_full(ctx, 1):
        _note(f"{vm.id[:8]} stays hibernated: the node is full")
        return False
    return True


def _woken(ctx, vm: SbxVm) -> None:
    if vm.status == "hibernated":
        # Whether a wake moves the checkpoint head is not pinned down; the
        # next checkpoint's parent_snapshot_id tells the model again.
        vm.head = HEAD_UNKNOWN
    _set_status(ctx, vm, "running")


def _settle(ctx, vm: SbxVm, status: int) -> None:
    """After a guest call: a 2xx means the VM ran it. A refusal (404 for a
    missing path, 409 for a non-empty directory) may still have woken a
    hibernated VM, so read its status back rather than guess."""
    if 200 <= status < 300:
        _woken(ctx, vm)
    elif vm.status == "hibernated":
        _, row = _json(ctx, "GET", f"/v1/vms/{vm.id}")
        if row["status"] == "running":
            _woken(ctx, vm)
        else:
            _check_record(row, vm.id, "hibernated")


# --- guest helpers ---


def _exec(ctx, vm: SbxVm, body: dict, expected: int | set[int] = 200) -> dict | None:
    body = dict(body)
    body.setdefault("timeout_ms", 60_000)
    status, row = _json(ctx, "POST", f"/v1/vms/{vm.id}/exec", body, expected=expected,
                        timeout=body["timeout_ms"] / 1000 + 90)
    _settle(ctx, vm, status)
    return row


def _run(ctx, vm: SbxVm, command: str, **extra) -> dict:
    row = _exec(ctx, vm, dict(extra, command=command))
    assert row["exit_code"] == 0 and not row["timed_out"], f"{command!r} on {vm.id}: {row}"
    return row


def _mkdir(ctx, vm: SbxVm, path: str, parents: bool = True, expected: int | set[int] = 204) -> int:
    status, _ = _json(ctx, "POST", f"/v1/vms/{vm.id}/files/mkdir",
                      {"path": path, "parents": parents}, expected=expected)
    _settle(ctx, vm, status)
    return status


def _put(ctx, vm: SbxVm, path: str, data: bytes, *, parents: bool = False,
         mode: str | None = None, expected: int | set[int] = 200) -> tuple[int, object]:
    query = {"path": path}
    if parents:
        query["parents"] = "true"
    if mode is not None:
        query["mode"] = mode
    status, payload = _http(ctx, "PUT", f"/v1/vms/{vm.id}/files", query=query, data=data,
                            expected=expected, timeout=300)
    row = json.loads(payload) if payload else None
    _settle(ctx, vm, status)
    if status == 200:
        assert row == {"path": path, "bytes_written": len(data)}, (path, len(data), row)
    return status, row


def _get(ctx, vm: SbxVm, path: str, *, offset: int | None = None, length: int | None = None,
         expected: int | set[int] = 200) -> tuple[int, bytes]:
    query: dict[str, object] = {"path": path}
    if offset is not None:
        query["offset"] = offset
    if length is not None:
        query["length"] = length
    status, payload = _http(ctx, "GET", f"/v1/vms/{vm.id}/files", query=query,
                            expected=expected, timeout=300)
    _settle(ctx, vm, status)
    return status, payload


def _stat(ctx, vm: SbxVm, path: str, expected: int | set[int] = 200) -> dict | None:
    status, row = _json(ctx, "GET", f"/v1/vms/{vm.id}/files/stat", query={"path": path},
                        expected=expected)
    _settle(ctx, vm, status)
    return row if status == 200 else None


def _delete_path(ctx, vm: SbxVm, path: str, recursive: bool = False,
                 expected: int | set[int] = 204) -> int:
    query = {"path": path}
    if recursive:
        query["recursive"] = "true"
    status, _ = _http(ctx, "DELETE", f"/v1/vms/{vm.id}/files", query=query, expected=expected)
    _settle(ctx, vm, status)
    return status


SCAN = r"""
walk() {
  for e in "$1"/* "$1"/.[!.]* "$1"/..?*; do
    if [ -L "$e" ]; then
      printf 'L\t%s\t%s\n' "$e" "$(readlink "$e")"
    elif [ -d "$e" ]; then
      printf 'D\t%s\n' "$e"
      walk "$e"
    elif [ -f "$e" ]; then
      h=$(sha256sum < "$e") || exit 3
      printf 'F\t%s\t%s\n' "$e" "${h%% *}"
    elif [ -e "$e" ]; then
      printf 'O\t%s\n' "$e"
    fi
  done
}
if [ -d "$R" ]; then walk "$R"; fi
for d in /proc/[0-9]*; do
  c=$( (tr '\0' ' ' < "$d/cmdline") 2>/dev/null) || continue
  case "$c" in *"$P"*) printf 'P\t%s\t%s\n' "${d#/proc/}" "$c" ;; esac
  if { read -r s < "$d/stat"; } 2>/dev/null; then
    s=${s##*) }
    case "$s" in Z*) printf 'Z\t%s\n' "${d#/proc/}" ;; esac
  fi
done
echo END
"""


@dataclass
class Scan:
    files: dict[str, str]
    links: dict[str, str]
    dirs: set[str]
    others: set[str]
    processes: dict[str, set[int]]
    zombies: set[int]
    complete: bool


def parse_scan(text: str) -> Scan:
    scan = Scan({}, {}, set(), set(), {}, set(), False)
    for line in text.splitlines():
        parts = line.split("\t")
        kind = parts[0]
        if kind == "F" and len(parts) == 3:
            scan.files[parts[1]] = parts[2]
        elif kind == "L" and len(parts) == 3:
            scan.links[parts[1]] = parts[2]
        elif kind == "D" and len(parts) == 2:
            scan.dirs.add(parts[1])
        elif kind == "O" and len(parts) == 2:
            scan.others.add(parts[1])
        elif kind == "P" and len(parts) == 3:
            for found in TOKEN.findall(parts[2]):
                scan.processes.setdefault(found, set()).add(int(parts[1]))
        elif kind == "Z" and len(parts) == 2:
            scan.zombies.add(int(parts[1]))
        elif line == "END":
            scan.complete = True
    return scan


def compare(tree: Tree, scan: Scan) -> list[str]:
    """Differences between the model of a VM and what its guest shows."""
    problems: list[str] = []
    if not scan.complete:
        problems.append("the guest scan did not finish")
    expected_files = {path: item.digest for path, item in tree.files.items()}
    for path in sorted(set(expected_files) - set(scan.files)):
        problems.append(f"file {path} is missing")
    for path in sorted(set(scan.files) - set(expected_files)):
        name = posixpath.basename(path)
        hint = " (an upload's temporary file was left behind)" if name.startswith(".tarit-upload") else ""
        problems.append(f"unexpected file {path}{hint}")
    for path in sorted(set(expected_files) & set(scan.files)):
        if expected_files[path] != scan.files[path]:
            problems.append(
                f"file {path} has sha256 {scan.files[path]}, expected {expected_files[path]} "
                f"({tree.files[path].size} bytes)"
            )
    if tree.links != scan.links:
        problems.append(f"links differ: expected {tree.links}, found {scan.links}")
    if tree.dirs != scan.dirs:
        problems.append(
            f"directories differ: missing {sorted(tree.dirs - scan.dirs)}, "
            f"unexpected {sorted(scan.dirs - tree.dirs)}"
        )
    if scan.others:
        problems.append(f"entries that are neither file, link nor directory: {sorted(scan.others)}")
    for name, item in sorted(tree.bg.items()):
        pids = scan.processes.get(name, set())
        if not pids:
            problems.append(f"background command {name} (pid {item.pid}) is not running")
        elif item.pid not in pids:
            problems.append(f"background command {name} runs as {sorted(pids)}, expected pid {item.pid}")
    for name in sorted(set(scan.processes) - set(tree.bg)):
        problems.append(
            f"leaked soak process {name} (pids {sorted(scan.processes[name])}): a timed-out, "
            "cut-off or killed command is still running"
        )
    return problems


def _scan(ctx, vm: SbxVm) -> Scan:
    row = _exec(ctx, vm, {"command": SCAN, "env": {"R": ROOT, "P": TOKEN_PREFIX},
                          "timeout_ms": 120_000})
    assert row["exit_code"] == 0 and not row["stdout_truncated"], (
        f"guest scan of {vm.id} failed: {row}"
    )
    return parse_scan(row["stdout"])


def _verify_guest(ctx, vm: SbxVm, what: str) -> Scan:
    scan = _scan(ctx, vm)
    problems = compare(vm.tree, scan)
    assert not problems, f"{what}: VM {vm.id}:\n  " + "\n  ".join(problems)
    return scan


def _token_gone(ctx, vm: SbxVm, name: str, what: str) -> None:
    def probe():
        pids = _scan(ctx, vm).processes.get(name)
        return None if not pids else f"{name} still runs as {sorted(pids)}"

    _until(probe, 20, what)


def _not_in_use(ctx, vm: SbxVm, what: str) -> None:
    def probe():
        _, row = _json(ctx, "GET", f"/v1/vms/{vm.id}/idle-policy")
        return None if row["in_use"] is False else f"idle-policy reports {row}"

    _until(probe, 15, what)


def _log_ticks(ctx, vm: SbxVm, item: Background) -> int:
    status, payload = _get(ctx, vm, item.log, expected={200, 404})
    if status == 404:
        return -1
    return payload.decode(errors="replace").count("tick-")


def _background_progresses(ctx, vm: SbxVm, rng: random.Random, what: str) -> None:
    """One background command of the VM keeps appending to its log."""
    name = _pick(rng, vm.tree.bg)
    if name is None:
        return
    item = vm.tree.bg[name]
    before = _log_ticks(ctx, vm, item)

    def probe():
        now = _log_ticks(ctx, vm, item)
        return None if now > max(before, 0) else f"log {item.log} has {now} ticks, had {before}"

    _until(probe, 30, f"{what}: background command {name} writes to its log")


# --- actions ---


def _create(ctx, state: State, rng: random.Random, idle_timeout: int | None = None) -> SbxVm | None:
    if _capacity_full(ctx, 1):
        _note("create skipped: the node is full")
        return None
    body: dict[str, object] = {"memory_mib": 256, "vcpus": 1}
    if idle_timeout is not None:
        body["idle_timeout_secs"] = idle_timeout
    before = _listed_vm_ids(ctx)
    try:
        status, row = _json(ctx, "POST", "/v1/vms", body, expected={201, 429})
    except Exception:
        _adopt_unknown(ctx, state, before)
        raise
    if status == 429:
        assert _capacity_full(ctx, 1), "create answered 429 although the node has room"
        assert _listed_vm_ids(ctx) == before, "a refused create left a VM behind"
        return None
    vm = SbxVm(row["id"], _new_family(state), Tree())
    _adopt(ctx, state, vm.id, vm)
    _check_record(row, status="running")
    for directory in BASE_DIRS + (LOG_DIR,):
        _mkdir(ctx, vm, directory)
    for directory in BASE_DIRS:
        vm.tree.add_dir(directory)
    vm.max_bytes = _guest_budget(ctx, state, vm)
    _note(f"created {vm.id[:8]} family={vm.family} file budget={vm.max_bytes}")
    return vm


def _guest_budget(ctx, state: State, vm: SbxVm) -> int:
    """Bytes of files the phase may keep in this guest: the configured budget,
    capped at a third of the free disk (a write needs the old file and its
    replacement side by side)."""
    row = _run(ctx, vm, f"df -Pk {ROOT} | tail -n 1")
    fields = row["stdout"].split()
    try:
        free = int(fields[3]) * 1024
    except (IndexError, ValueError):
        return state.max_bytes
    return max(0, min(state.max_bytes, free // 3))


def _budget(state: State, vm: SbxVm) -> int:
    return state.max_bytes if vm.max_bytes is None else vm.max_bytes


def _adopt_unknown(ctx, state: State, before: set[str]) -> None:
    """After a request failed without an answer, take over the VMs it made anyway."""
    try:
        appeared = _listed_vm_ids(ctx) - before - set(state.vms)
    except Exception:  # noqa: BLE001 - best effort; the original error matters more
        return
    for vm_id in appeared:
        _note(f"adopting {vm_id[:8]}, created by a request that failed")
        _adopt(ctx, state, vm_id, SbxVm(vm_id, _new_family(state), Tree()))


def action_create(ctx, state: State, rng: random.Random) -> None:
    _create(ctx, state, rng)


def action_delete_vm(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, state.vms.values())
    _http(ctx, "DELETE", f"/v1/vms/{vm.id}", expected=204)
    _forget(ctx, state, vm.id)
    _http(ctx, "GET", f"/v1/vms/{vm.id}", expected=404)
    _note(f"deleted {vm.id[:8]} ({vm.status})")


def action_exec(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, state.vms.values())
    if not _guest_ready(ctx, vm):
        return
    variant = rng.choice(["status", "argv", "cwd_stdin", "binary_stdin", "missing_cwd",
                          "large_output", "concurrent"])
    _note(f"exec {variant} on {vm.id[:8]} ({vm.status})")
    if variant == "status":
        out, err, code = token(rng, "o")[6:], token(rng, "e")[6:], rng.randrange(6)
        row = _exec(ctx, vm, {
            "command": 'printf "%s\\n" "$A"; printf "%s" "$B" >&2; exit "$C"',
            "env": {"A": out, "B": err, "C": str(code)},
        })
        assert (row["stdout"], row["stderr"], row["exit_code"], row["timed_out"]) == (
            out + "\n", err, code, False), row
        assert row["stdout_truncated"] is False and row["stderr_truncated"] is False, row
        assert isinstance(row["pid"], int) and row["pid"] > 0, row
    elif variant == "argv":
        word = token(rng, "w")[6:]
        row = _exec(ctx, vm, {"argv": ["printf", "%s|%s", f"{word} x", "$HOME"]})
        assert row["stdout"] == f"{word} x|$HOME" and row["exit_code"] == 0, row
    elif variant == "cwd_stdin":
        cwd = _pick(rng, vm.tree.dirs | {ROOT})
        text = f"stdin-{rng.getrandbits(32):08x}"
        row = _exec(ctx, vm, {"command": "pwd; cat", "cwd": cwd, "stdin": text})
        assert row["stdout"] == f"{cwd}\n{text}" and row["exit_code"] == 0, (cwd, row)
    elif variant == "binary_stdin":
        data = rng.randbytes(rng.randint(1, 48))
        row = _exec(ctx, vm, {"command": "od -An -tx1 -v",
                              "stdin_base64": base64.b64encode(data).decode()})
        assert row["stdout"].split() == [f"{byte:02x}" for byte in data], (data.hex(), row)
    elif variant == "missing_cwd":
        _exec(ctx, vm, {"command": "true", "cwd": f"{ROOT}/missing-{rng.getrandbits(32):08x}"},
              expected=404)
    elif variant == "large_output":
        size = rng.randint(50_000, 400_000)
        row = _exec(ctx, vm, {"command": f"head -c {size} /dev/zero | tr '\\0' x"})
        assert row["exit_code"] == 0 and row["stdout_truncated"] is False, {
            key: value for key, value in row.items() if key != "stdout"}
        assert row["stdout"] == "x" * size, f"large output: {len(row['stdout'])} of {size} bytes"
    else:
        count = rng.randint(2, 8)

        def job(index: int) -> str:
            return _exec(ctx, vm, {"command": 'sleep 1; echo "job-$I"', "env": {"I": str(index)}})["stdout"]

        with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
            outputs = list(pool.map(job, range(count)))
        assert outputs == [f"job-{index}\n" for index in range(count)], outputs
    _not_in_use(ctx, vm, "no session outlives its exec")


def action_exec_timeout(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, state.vms.values())
    if not _guest_ready(ctx, vm):
        return
    name = token(rng, "to")
    timeout_ms = rng.randint(800, 2500)
    _note(f"exec past a {timeout_ms} ms timeout on {vm.id[:8]}")
    started = time.monotonic()
    row = _exec(ctx, vm, {"command": f": {name}; echo before; while :; do sleep 0.2; done",
                          "timeout_ms": timeout_ms})
    elapsed = time.monotonic() - started
    assert row["timed_out"] is True and row["exit_code"] is None, row
    assert row["stdout"] == "before\n", row
    assert elapsed < timeout_ms / 1000 + 15, f"timeout returned after {elapsed:.1f}s"
    _token_gone(ctx, vm, name, "a command past its timeout is killed with its group")
    _not_in_use(ctx, vm, "a timed-out exec releases its session")


def action_exec_stream(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, state.vms.values())
    if not _guest_ready(ctx, vm):
        return
    if rng.random() < 0.3:
        name = token(rng, "st")
        _note(f"streamed exec past its timeout on {vm.id[:8]}")
        events = _stream(ctx, vm.id, {"command": f": {name}; echo up; while :; do sleep 0.2; done",
                                      "timeout_ms": rng.randint(800, 2000)})
        _woken(ctx, vm)
        assert events and events[-1][0] == "exit", events
        exit_data = events[-1][1]
        assert exit_data["exit_code"] is None and exit_data["timed_out"] is True, events
        _token_gone(ctx, vm, name, "a streamed command past its timeout is killed")
    else:
        code = rng.randrange(6)
        _note(f"streamed exec on {vm.id[:8]}")
        events = _stream(ctx, vm.id, {
            "command": 'echo one; sleep 0.3; echo two; echo err >&2; exit "$C"',
            "env": {"C": str(code)},
        })
        _woken(ctx, vm)
        assert events and events[0][0] == "start" and events[0][1]["pid"] > 0, events[:1]
        stdout = "".join(data["data"] for kind, data in events if kind == "stdout")
        stderr = "".join(data["data"] for kind, data in events if kind == "stderr")
        assert (stdout, stderr) == ("one\ntwo\n", "err\n"), events
        assert events[-1][0] == "exit", events
        assert events[-1][1]["exit_code"] == code and events[-1][1]["timed_out"] is False, events
    _not_in_use(ctx, vm, "a finished stream releases its session")


def action_stream_disconnect(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, state.vms.values())
    if not _guest_ready(ctx, vm):
        return
    name = token(rng, "sd")
    _note(f"stream cut off by the client on {vm.id[:8]}")
    events = _stream(
        ctx, vm.id, {"command": f": {name}; echo started; while :; do sleep 0.2; done",
                     "timeout_ms": 600_000},
        stop=lambda event: event[0] == "stdout" and "started" in event[1]["data"],
    )
    _woken(ctx, vm)
    assert events and events[0][0] == "start", events
    assert events[-1][0] == "stdout", f"the stream ended before the client left: {events}"
    _token_gone(ctx, vm, name, "closing a stream kills its command")
    _not_in_use(ctx, vm, "closing a stream releases its session")


def action_bg_start(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, [item for item in state.vms.values() if len(item.tree.bg) < 3])
    if vm is None or not _guest_ready(ctx, vm):
        return
    name = token(rng, "bg")
    log = f"{LOG_DIR}/{name}.log"
    body: dict[str, object] = {
        "command": f": {name}; i=0; while :; do echo tick-$i; i=$((i+1)); sleep 0.5; done",
        "background": True,
        "log_path": log,
    }
    if rng.random() < 0.5:
        body["timeout_ms"] = 1000  # must not apply to a background command
    _note(f"background {name} on {vm.id[:8]}")
    row = _exec(ctx, vm, body)
    assert isinstance(row["pid"], int) and row["pid"] > 0 and row["exit_code"] is None, row
    item = Background(row["pid"], log)
    vm.tree.bg[name] = item

    def probe():
        ticks = _log_ticks(ctx, vm, item)
        return None if ticks >= 2 else f"{log} has {ticks} ticks"

    _until(probe, 30, "a background command's output reaches its log_path")
    _not_in_use(ctx, vm, "a started background command holds no session")


def action_bg_kill(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, [item for item in state.vms.values() if item.tree.bg])
    if vm is None or not _guest_ready(ctx, vm):
        return
    name = _pick(rng, vm.tree.bg)
    item = vm.tree.bg[name]
    _note(f"kill background {name} on {vm.id[:8]}")
    _run(ctx, vm, f"kill {item.pid}")
    del vm.tree.bg[name]
    _token_gone(ctx, vm, name, "a killed background command is gone")


def _file_target(rng: random.Random, vm: SbxVm, allow_missing_parent: bool) -> str:
    directories = sorted(vm.tree.dirs)
    if allow_missing_parent and rng.random() < 0.2:
        parent = f"{rng.choice(BASE_DIRS)}/n{rng.randrange(3)}"
    else:
        parent = rng.choice(directories) if directories else BASE_DIRS[0]
    return f"{parent}/f{rng.randrange(6)}.bin"


def _write(ctx, state: State, vm: SbxVm, rng: random.Random, path: str, size: int,
           parents: bool, mode: str | None) -> bool:
    """Write a file through the API and the model. False when the step had to skip."""
    tree = vm.tree
    final = tree.resolve(path)
    if final is None or final in tree.dirs or final == ROOT:
        return False
    if path in tree.links and final not in tree.files:
        return False  # dangling link: what a write creates is not pinned down
    parent = posixpath.dirname(final)
    existing = tree.files.get(final)
    if tree.bytes() - (existing.size if existing else 0) + size > _budget(state, vm):
        return False
    seed = rng.getrandbits(48)
    data = content(seed, size)
    parent_known = parent == ROOT or parent in tree.dirs
    if not parent_known and posixpath.dirname(parent) not in tree.dirs | {ROOT} and not parents:
        return False
    if not parent_known and not parents:
        _put(ctx, vm, path, data, mode=mode, expected=404)
        return True
    _put(ctx, vm, path, data, parents=parents, mode=mode)
    if not parent_known:
        tree.add_dir(parent)
    kept_mode = mode if mode is not None else (existing.mode if existing else None)
    tree.files[final] = FileModel(seed, size, digest(data), kept_mode)
    info = _stat(ctx, vm, path)
    expected_type = "symlink" if path in tree.links else "file"
    assert info["type"] == expected_type, f"stat {path}: {info}"
    if expected_type == "file":
        assert info["size"] == size, f"stat {path}: {info}, wrote {size} bytes"
        if kept_mode is not None:
            assert info["mode"] == kept_mode, f"stat {path}: {info}, mode should be {kept_mode}"
    return True


def action_write(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, state.vms.values())
    if not _guest_ready(ctx, vm):
        return
    size = rng.choices(FILE_SIZES, FILE_SIZE_WEIGHTS)[0]
    for _ in range(8):
        path = _file_target(rng, vm, allow_missing_parent=True)
        mode = rng.choice([None, None, "0600", "0644", "0640"])
        parents = rng.random() < 0.5
        if _write(ctx, state, vm, rng, path, size, parents, mode):
            _note(f"wrote {size} bytes to {path} on {vm.id[:8]} parents={parents} mode={mode}")
            return
        size = min(size, 4096)


def action_read(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, state.vms.values())
    if not _guest_ready(ctx, vm):
        return
    tree = vm.tree
    readable = [path for path in list(tree.files) + list(tree.links)
                if tree.resolve(path) in tree.files]
    if rng.random() < 0.25 or not readable:
        directory = _pick(rng, tree.dirs | {ROOT})
        _, row = _json(ctx, "GET", f"/v1/vms/{vm.id}/files/list", query={"path": directory})
        _woken(ctx, vm)
        entries = {item["name"]: item["type"] for item in row["entries"]}
        names = [item["name"] for item in row["entries"]]
        assert names == sorted(names), f"list {directory} is not sorted: {names}"
        assert entries == tree.children(directory), (
            f"list {directory}: {entries}, expected {tree.children(directory)}")
        return
    path = _pick(rng, readable)
    item = tree.files[tree.resolve(path)]
    data = content(item.seed, item.size)
    if item.size and rng.random() < 0.4:
        offset = rng.randrange(item.size)
        length = rng.randint(1, min(1 << 20, item.size - offset))
        _, payload = _get(ctx, vm, path, offset=offset, length=length)
        assert payload == data[offset:offset + length], (
            f"range read {path} [{offset}, +{length}) differs")
        _note(f"ranged read of {path} on {vm.id[:8]}")
        return
    _, payload = _get(ctx, vm, path)
    assert digest(payload) == item.digest and len(payload) == item.size, (
        f"read {path}: {len(payload)} bytes sha256 {digest(payload)}, "
        f"expected {item.size} bytes {item.digest}")
    _note(f"read {path} ({item.size} bytes) on {vm.id[:8]}")


def action_move(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, [item for item in state.vms.values()
                     if (item.tree.files or item.tree.links) and item.tree.dirs])
    if vm is None or not _guest_ready(ctx, vm):
        return
    tree = vm.tree
    source = _pick(rng, list(tree.files) + list(tree.links))
    for _ in range(6):
        target = _file_target(rng, vm, allow_missing_parent=False)
        if target != source and target not in tree.dirs:
            break
    else:
        return
    _json(ctx, "POST", f"/v1/vms/{vm.id}/files/move", {"from": source, "to": target},
          expected=204)
    _woken(ctx, vm)
    tree.files.pop(target, None)
    tree.links.pop(target, None)
    if source in tree.files:
        tree.files[target] = tree.files.pop(source)
    else:
        tree.links[target] = tree.links.pop(source)
    _stat(ctx, vm, source, expected=404)
    _note(f"moved {source} to {target} on {vm.id[:8]}")


def action_delete_file(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, state.vms.values())
    if not _guest_ready(ctx, vm):
        return
    tree = vm.tree
    roll = rng.random()
    if roll < 0.6 and (tree.files or tree.links):
        path = _pick(rng, list(tree.files) + list(tree.links))
        _delete_path(ctx, vm, path)
        tree.files.pop(path, None)
        tree.links.pop(path, None)
        _stat(ctx, vm, path, expected=404)
        _note(f"deleted {path} on {vm.id[:8]}")
    elif tree.dirs:
        path = _pick(rng, tree.dirs)
        if tree.children(path) and roll < 0.75:
            _delete_path(ctx, vm, path, expected=409)
            _note(f"non-recursive delete of non-empty {path} refused on {vm.id[:8]}")
            return
        _delete_path(ctx, vm, path, recursive=True)
        tree.remove_tree(path)
        _stat(ctx, vm, path, expected=404)
        _note(f"deleted tree {path} on {vm.id[:8]}")
    else:
        _delete_path(ctx, vm, f"{ROOT}/none-{rng.getrandbits(32):08x}", expected=404)


def action_mkdir(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, state.vms.values())
    if not _guest_ready(ctx, vm):
        return
    parent = _pick(rng, vm.tree.dirs | {ROOT})
    path = f"{parent}/s{rng.randrange(3)}"
    if vm.tree.exists(path) or path.count("/") > 5:
        return
    deep = rng.random() < 0.3
    if deep:
        path = f"{path}/t{rng.randrange(3)}"
    _mkdir(ctx, vm, path, parents=deep or rng.random() < 0.5)
    vm.tree.add_dir(path)
    info = _stat(ctx, vm, path)
    assert info["type"] == "dir", info
    _note(f"mkdir {path} on {vm.id[:8]}")


def action_symlink(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, [item for item in state.vms.values() if item.tree.files and item.tree.dirs])
    if vm is None or not _guest_ready(ctx, vm):
        return
    tree = vm.tree
    target = _pick(rng, tree.files)
    directory = _pick(rng, tree.dirs)
    link = f"{directory}/l{rng.randrange(4)}"
    if tree.exists(link):
        return
    relative = posixpath.relpath(target, directory)
    _run(ctx, vm, 'ln -s "$T" "$L"', env={"T": relative, "L": link})
    tree.links[link] = relative
    info = _stat(ctx, vm, link)
    assert info["type"] == "symlink", f"stat describes the link, not its target: {info}"
    _, payload = _get(ctx, vm, link)
    assert digest(payload) == tree.files[target].digest, f"a read through {link} differs"
    size = rng.choice([0, 5, 4096, 70_000])
    seed = rng.getrandbits(48)
    data = content(seed, size)
    _put(ctx, vm, link, data)
    tree.files[target] = FileModel(seed, size, digest(data), tree.files[target].mode)
    assert _stat(ctx, vm, link)["type"] == "symlink", "a write through a link replaced the link"
    row = _run(ctx, vm, 'readlink "$L"', env={"L": link})
    assert row["stdout"].rstrip("\n") == relative, f"link target changed: {row['stdout']!r}"
    _note(f"link {link} -> {relative} written through on {vm.id[:8]}")


def action_symlink_chain(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, [item for item in state.vms.values() if item.tree.files])
    if vm is None or not _guest_ready(ctx, vm):
        return
    tree = vm.tree
    chain = f"{ROOT}/chain"
    if tree.exists(chain):
        return
    target = _pick(rng, tree.files)
    _mkdir(ctx, vm, chain, parents=False)
    relative = posixpath.relpath(target, chain)
    _run(ctx, vm, 't=$T; for i in $(seq 1 41); do ln -s "$t" "link$i" || exit 1; t=link$i; done',
         cwd=chain, env={"T": relative})
    seed = rng.getrandbits(48)
    data = content(seed, rng.randint(1, 512))
    _put(ctx, vm, f"{chain}/link40", data)
    tree.files[target] = FileModel(seed, len(data), digest(data), tree.files[target].mode)
    _put(ctx, vm, f"{chain}/link41", b"one hop too far", expected=400)
    _, payload = _get(ctx, vm, target)
    assert payload == data, "a refused write through 41 links changed the target"
    _delete_path(ctx, vm, chain, recursive=True)
    assert target in tree.files and _stat(ctx, vm, target)["type"] == "file", (
        "a recursive delete of the links reached the file they point at")
    _note(f"40 links followed, 41 refused, on {vm.id[:8]}")


def _refused_on_hibernated(ctx, vm: SbxVm, method: str, path: str, body: dict) -> None:
    _json(ctx, method, path, body, expected=409)
    _, row = _json(ctx, "GET", f"/v1/vms/{vm.id}")
    _check_record(row, vm.id, "hibernated")


def action_checkpoint(ctx, state: State, rng: random.Random) -> None:
    if len(state.snapshots) >= state.max_snapshots:
        action_delete_checkpoint(ctx, state, rng)
        return
    vm = _pick(rng, state.vms.values())
    if vm.status == "hibernated":
        _note(f"checkpoint of hibernated {vm.id[:8]} is refused")
        _refused_on_hibernated(ctx, vm, "POST", f"/v1/vms/{vm.id}/snapshot", {})
        return
    body: dict[str, object] = {}
    name = None
    if rng.random() < 0.7:
        name = f"soak-{rng.getrandbits(24):06x}"
        body["name"] = name
    if rng.random() < 0.2:
        body["diff"] = True
    before = _listed_snapshot_ids(ctx)
    try:
        _, row = _json(ctx, "POST", f"/v1/vms/{vm.id}/snapshot", body, timeout=300)
    except Exception:
        _adopt_unknown_snapshots(ctx, state, before)
        raise
    snapshot_id = str(uuid.UUID(row["snapshot_id"]))
    state.snapshots[snapshot_id] = Checkpoint(snapshot_id, vm.id, vm.family, vm.tree.copy(),
                                              vm.head)
    assert set(row) <= {"snapshot_id", "parent_snapshot_id", "name"}, row
    assert row.get("name") == name, (name, row)
    if vm.head != HEAD_UNKNOWN:
        assert row.get("parent_snapshot_id") == vm.head, (
            f"checkpoint parent {row.get('parent_snapshot_id')}, expected the head {vm.head}")
    if vm.head == HEAD_UNKNOWN:
        # The answer names the head the VM had: the model learns it back.
        state.snapshots[snapshot_id].parent = row.get("parent_snapshot_id")
    vm.head = snapshot_id
    vm.rollback_ok.add(snapshot_id)
    _note(f"checkpoint {snapshot_id[:8]} of {vm.id[:8]} name={name}")


def _adopt_unknown_snapshots(ctx, state: State, before: set[str]) -> None:
    try:
        appeared = _listed_snapshot_ids(ctx) - before - set(state.snapshots)
    except Exception:  # noqa: BLE001
        return
    state.orphan_snapshots |= appeared


def action_rollback(ctx, state: State, rng: random.Random) -> None:
    candidates = [vm for vm in state.vms.values() if vm.rollback_ok & set(state.snapshots)]
    vm = _pick(rng, candidates)
    if vm is None:
        return
    if vm.status == "hibernated":
        target = _pick(rng, vm.rollback_ok & set(state.snapshots))
        if target is None:
            return
        _note(f"rollback of hibernated {vm.id[:8]} is refused")
        _refused_on_hibernated(ctx, vm, "POST", f"/v1/vms/{vm.id}/rollback",
                               {"snapshot_id": target})
        return
    if rng.random() < 0.15:
        foreign = [item.id for item in state.snapshots.values() if item.family != vm.family]
        target = _pick(rng, foreign) if foreign and rng.random() < 0.7 else str(uuid.uuid4())
        _json(ctx, "POST", f"/v1/vms/{vm.id}/rollback", {"snapshot_id": target}, expected=404)
        _note(f"rollback of {vm.id[:8]} to a checkpoint not its own is refused")
        return
    target = _pick(rng, vm.rollback_ok & set(state.snapshots))
    _, row = _json(ctx, "POST", f"/v1/vms/{vm.id}/rollback", {"snapshot_id": target},
                   timeout=300)
    _check_record(row, vm.id, "running")
    vm.tree = state.snapshots[target].tree.copy()
    vm.head = target
    _note(f"rolled {vm.id[:8]} back to {target[:8]}")
    _background_progresses(ctx, vm, rng, "after a rollback")


def action_restore(ctx, state: State, rng: random.Random) -> None:
    if _room(state) < 1:
        return
    if state.deleted_snapshots and rng.random() < 0.15:
        gone = rng.choice(state.deleted_snapshots)
        _json(ctx, "POST", "/v1/restore", {"snapshot_id": gone}, expected=404)
        _note("restore from a deleted checkpoint is refused")
        return
    snapshot = _pick(rng, state.snapshots.values())
    if snapshot is None or _capacity_full(ctx, 1):
        return
    before = _listed_vm_ids(ctx)
    try:
        status, row = _json(ctx, "POST", "/v1/restore", {"snapshot_id": snapshot.id},
                            expected={201, 429}, timeout=300)
    except Exception:
        _adopt_unknown(ctx, state, before)
        raise
    if status == 429:
        assert _capacity_full(ctx, 1), "restore answered 429 although the node has room"
        return
    source = state.vms.get(snapshot.vm_id)
    vm = SbxVm(row["id"], snapshot.family, snapshot.tree.copy(), head=snapshot.id,
               rollback_ok={snapshot.id}, max_bytes=source.max_bytes if source else None)
    _adopt(ctx, state, vm.id, vm)
    _check_record(row, status="running")
    _note(f"restored {vm.id[:8]} from {snapshot.id[:8]}")
    _background_progresses(ctx, vm, rng, "after a restore")


def _forget_snapshot(state: State, snapshot_id: str) -> None:
    gone = state.snapshots.pop(snapshot_id)
    for vm in state.vms.values():
        vm.rollback_ok.discard(snapshot_id)
        if vm.head == snapshot_id:
            vm.head = gone.parent
    for item in state.snapshots.values():
        if item.parent == snapshot_id:
            item.parent = gone.parent
    state.deleted_snapshots = (state.deleted_snapshots + [snapshot_id])[-16:]


def action_delete_checkpoint(ctx, state: State, rng: random.Random) -> None:
    snapshot = _pick(rng, state.snapshots.values())
    if snapshot is None:
        return
    _http(ctx, "DELETE", f"/v1/snapshots/{snapshot.id}", expected=204, timeout=300)
    _forget_snapshot(state, snapshot.id)
    assert snapshot.id not in _listed_snapshot_ids(ctx), "a deleted checkpoint is still listed"
    _note(f"deleted checkpoint {snapshot.id[:8]}")


def action_fork(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, state.vms.values())
    room = _room(state)
    if vm is None or room < 1:
        return
    if vm.status == "hibernated":
        _note(f"fork of hibernated {vm.id[:8]} is refused")
        _refused_on_hibernated(ctx, vm, "POST", f"/v1/vms/{vm.id}/fork", {})
        return
    body: dict[str, object] = {}
    if rng.random() < 0.6:
        body["count"] = rng.randint(1, min(4, room))
        if rng.random() < 0.5 and len(state.snapshots) < state.max_snapshots:
            body["keep_snapshot"] = True
    count = int(body.get("count", 1))
    keep = bool(body.get("keep_snapshot"))
    if _capacity_full(ctx, count):
        _note(f"fork of {count} skipped: the node is full")
        return
    vms_before = _listed_vm_ids(ctx)
    snapshots_before = _listed_snapshot_ids(ctx)
    try:
        status, row = _json(ctx, "POST", f"/v1/vms/{vm.id}/fork", body,
                            expected={201, 429}, timeout=600)
        if status == 429:
            assert _listed_vm_ids(ctx) == vms_before, "a refused fork left children behind"
            _note(f"fork {body} answered 429 (capacity or busy storage); retrying once")
            time.sleep(2)
            status, row = _json(ctx, "POST", f"/v1/vms/{vm.id}/fork", body,
                                expected=201, timeout=600)
    except Exception:
        _adopt_unknown(ctx, state, vms_before)
        _adopt_unknown_snapshots(ctx, state, snapshots_before)
        raise
    children = row.get("vms") or [row["vm"]]
    kept = row.get("snapshot_id")
    for child in children:
        _adopt(ctx, state, child["id"], SbxVm(child["id"], vm.family, vm.tree.copy(),
                                               head=kept if keep else vm.head,
                                               rollback_ok={kept} if keep and kept else set(),
                                               max_bytes=vm.max_bytes))
    if kept and not keep:
        state.orphan_snapshots.add(kept)
        vm.head = HEAD_UNKNOWN
        for child in children:
            state.vms[child["id"]].head = HEAD_UNKNOWN
        _note(f"fork returned capture {kept[:8]} it could not delete; deleting it at teardown")
    assert row["source_vm_id"] == vm.id, row
    assert len(children) == count, f"asked for {count} children, got {len(children)}"
    assert row["vm"]["id"] == children[0]["id"], row
    ids = [child["id"] for child in children]
    assert len(set(ids)) == count and vm.id not in ids, ids
    for child in children:
        _check_record(child, status="running")
    if keep:
        assert kept, f"keep_snapshot returned no snapshot_id: {row}"
        state.snapshots[kept] = Checkpoint(kept, vm.id, vm.family, vm.tree.copy(), vm.head)
        vm.head = kept
        vm.rollback_ok.add(kept)
    # Without keep_snapshot the source keeps its head: a single fork does not
    # move it (api.rs fork_vm), and deleting a multi-fork's capture moves the
    # source and the children back to its parent (checkpoints.rs).
    _note(f"forked {vm.id[:8]} into {len(ids)} ({' '.join(item[:8] for item in ids)}) "
          f"keep_snapshot={keep}")
    for child_id in ids:
        child = state.vms[child_id]
        seed = rng.getrandbits(48)
        data = content(seed, 64)
        path = f"{BASE_DIRS[0]}/who-{child_id[:8]}"
        _put(ctx, child, path, data, parents=True)
        child.tree.add_dir(BASE_DIRS[0])
        child.tree.files[path] = FileModel(seed, 64, digest(data))
    _background_progresses(ctx, state.vms[ids[0]], rng, "in a fork child")


def action_hibernate(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, _running(state))
    if vm is None:
        return
    _, row = _json(ctx, "POST", f"/v1/vms/{vm.id}/hibernate", {}, timeout=300)
    _check_record(row, vm.id, "hibernated")
    _set_status(ctx, vm, "hibernated")
    _json(ctx, "POST", f"/v1/vms/{vm.id}/hibernate", {}, expected=409)
    _note(f"hibernated {vm.id[:8]}")
    if rng.random() < 0.4:
        _wake(ctx, state, vm, rng)


def _wake(ctx, state: State, vm: SbxVm, rng: random.Random) -> None:
    how = rng.choice(["resume", "exec", "read", "list", "stat"])
    if how != "resume" and not _guest_ready(ctx, vm):
        return
    if how == "resume":
        if _capacity_full(ctx, 1):
            _json(ctx, "POST", f"/v1/vms/{vm.id}/resume", {}, expected=429)
            return
        _, row = _json(ctx, "POST", f"/v1/vms/{vm.id}/resume", {}, timeout=300)
        _check_record(row, vm.id, "running")
        _woken(ctx, vm)
    elif how == "exec":
        assert _run(ctx, vm, "echo awake")["stdout"] == "awake\n"
    elif how == "read" and vm.tree.files:
        path = _pick(rng, vm.tree.files)
        _, payload = _get(ctx, vm, path)
        assert digest(payload) == vm.tree.files[path].digest, f"{path} differs after a wake"
    elif how == "list":
        _, row = _json(ctx, "GET", f"/v1/vms/{vm.id}/files/list", query={"path": ROOT})
        _woken(ctx, vm)
        assert {item["name"]: item["type"] for item in row["entries"]} == vm.tree.children(ROOT)
    else:
        _stat(ctx, vm, BASE_DIRS[0] if BASE_DIRS[0] in vm.tree.dirs else ROOT)
    _, row = _json(ctx, "GET", f"/v1/vms/{vm.id}")
    _check_record(row, vm.id, "running")
    _note(f"woke {vm.id[:8]} by {how}")
    _verify_guest(ctx, vm, f"after a wake by {how}")
    _background_progresses(ctx, vm, rng, "after a wake")


def action_wake(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, [item for item in state.vms.values() if item.status == "hibernated"])
    if vm is not None:
        _wake(ctx, state, vm, rng)


def action_idle(ctx, state: State, rng: random.Random) -> None:
    timeout = rng.choice([5, 5, 6, 8])
    vm = None
    if _room(state) >= 1 and rng.random() < 0.3:
        vm = _create(ctx, state, rng, idle_timeout=timeout)
    if vm is None:
        vm = _pick(rng, _running(state))
        if vm is None:
            return
        _, row = _json(ctx, "PUT", f"/v1/vms/{vm.id}/idle-policy", {"idle_timeout_secs": timeout})
        assert row["vm_id"] == vm.id and row["idle_timeout_secs"] == timeout, row
    if rng.random() < 0.3:
        _json(ctx, "PUT", f"/v1/vms/{vm.id}/idle-policy",
              {"idle_timeout_secs": rng.randint(0, 4)}, expected=400)
    _, row = _json(ctx, "GET", f"/v1/vms/{vm.id}/idle-policy")
    assert row["idle_timeout_secs"] == timeout, row
    if rng.random() < 0.3:
        started = time.monotonic()
        result = _run(ctx, vm, f"sleep {timeout + 2}; echo done", timeout_ms=(timeout + 30) * 1000)
        assert result["stdout"] == "done\n", result
        _, row = _json(ctx, "GET", f"/v1/vms/{vm.id}")
        assert row["status"] == "running", (
            f"a {time.monotonic() - started:.0f}s command did not keep the VM awake: {row}")
    _note(f"{vm.id[:8]} idle_timeout_secs={timeout}: waiting for it to hibernate")

    def hibernated():
        _, current = _json(ctx, "GET", f"/v1/vms/{vm.id}")
        return None if current["status"] == "hibernated" else f"status {current['status']}"

    _until(hibernated, timeout + 60, "an unused VM hibernates after its idle timeout", interval=1)
    _set_status(ctx, vm, "hibernated")
    _, row = _json(ctx, "GET", f"/v1/vms/{vm.id}/idle-policy")
    assert row["idle_timeout_secs"] == timeout and row["in_use"] is False, (
        f"the idle timeout does not survive hibernation: {row}")
    _, current = _json(ctx, "GET", f"/v1/vms/{vm.id}")
    assert current["status"] == "hibernated", f"reading the idle policy woke the VM: {current}"
    _host_hibernated(ctx, vm)
    _wake(ctx, state, vm, rng)
    _, row = _json(ctx, "PUT", f"/v1/vms/{vm.id}/idle-policy", {"idle_timeout_secs": None})
    assert row["idle_timeout_secs"] is None, row


def action_session_probe(ctx, state: State, rng: random.Random) -> None:
    vm = _pick(rng, _running(state))
    if vm is not None:
        _session_probe(ctx, vm)


def _session_probe(ctx, vm: SbxVm) -> None:
    """All of a VM's agent sessions at once must be admitted: none leaked."""
    sessions = int(getattr(ctx, "agent_sessions_per_vm", 32))

    def job(index: int) -> tuple[int, object]:
        return _json(ctx, "POST", f"/v1/vms/{vm.id}/exec",
                     {"command": 'sleep 2; echo "s$I"', "env": {"I": str(index)},
                      "timeout_ms": 60_000},
                     expected={200, 429}, timeout=150)

    with concurrent.futures.ThreadPoolExecutor(max_workers=sessions) as pool:
        results = list(pool.map(job, range(sessions)))
    refused = [(index, row) for index, (status, row) in enumerate(results) if status == 429]
    leaked = [item for item in refused if "already runs" in json.dumps(item[1])]
    assert not leaked, (
        f"{len(leaked)} of {sessions} concurrent sessions on {vm.id} were refused by the "
        f"per-VM session limit: a session was leaked earlier: {leaked[0][1]}")
    assert not refused, (
        f"{len(refused)} of {sessions} concurrent sessions on {vm.id} were refused with 429 "
        f"by something other than the session limit (rate budget?): {refused[0][1]}")
    for index, (_, row) in enumerate(results):
        assert row["exit_code"] == 0 and row["stdout"] == f"s{index}\n", row
    _not_in_use(ctx, vm, "after the session probe")
    _note(f"{sessions} concurrent sessions admitted on {vm.id[:8]}")


ACTIONS = {
    "create": (action_create, 3),
    "delete_vm": (action_delete_vm, 2),
    "exec": (action_exec, 6),
    "exec_timeout": (action_exec_timeout, 2),
    "exec_stream": (action_exec_stream, 3),
    "stream_disconnect": (action_stream_disconnect, 2),
    "bg_start": (action_bg_start, 3),
    "bg_kill": (action_bg_kill, 2),
    "write": (action_write, 7),
    "read": (action_read, 4),
    "move": (action_move, 3),
    "delete_file": (action_delete_file, 2),
    "mkdir": (action_mkdir, 2),
    "symlink": (action_symlink, 3),
    "symlink_chain": (action_symlink_chain, 1),
    "checkpoint": (action_checkpoint, 4),
    "rollback": (action_rollback, 4),
    "restore": (action_restore, 2),
    "delete_checkpoint": (action_delete_checkpoint, 2),
    "fork": (action_fork, 4),
    "hibernate": (action_hibernate, 3),
    "wake": (action_wake, 3),
    "idle": (action_idle, 2),
    "session_probe": (action_session_probe, 1),
}


def feasible(state: State) -> list[str]:
    """Actions that can do something in this state, in a fixed order."""
    names = []
    has_vm = bool(state.vms)
    running = bool(_running(state))
    for name in ACTIONS:
        if name == "create":
            ok = _room(state) >= 1
        elif name in {"restore"}:
            ok = _room(state) >= 1 and (bool(state.snapshots) or bool(state.deleted_snapshots))
        elif name == "fork":
            ok = _room(state) >= 1 and has_vm
        elif name == "delete_vm":
            ok = len(state.vms) > 1 or _room(state) < 1
        elif name == "delete_checkpoint":
            ok = bool(state.snapshots)
        elif name == "rollback":
            ok = any(vm.rollback_ok & set(state.snapshots) for vm in state.vms.values())
        elif name in {"hibernate", "idle", "session_probe"}:
            ok = running
        elif name == "wake":
            ok = any(vm.status == "hibernated" for vm in state.vms.values())
        elif name == "bg_kill":
            ok = any(vm.tree.bg for vm in state.vms.values())
        elif name in {"move", "symlink", "symlink_chain"}:
            ok = any(vm.tree.files for vm in state.vms.values())
        else:
            ok = has_vm
        if ok:
            names.append(name)
    return names


def choose(state: State, rng: random.Random) -> str:
    names = feasible(state)
    if not state.vms or not names:
        return "create"
    return rng.choices(names, [ACTIONS[name][1] for name in names])[0]


# --- host facts ---


def _host_processes_naming(ids: set[str]) -> dict[str, list[int]]:
    found: dict[str, list[int]] = {}
    if not ids:
        return found
    pattern = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    try:
        entries = os.listdir("/proc")
    except OSError:
        return found
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as handle:
                text = handle.read().decode(errors="replace")
        except OSError:
            continue
        for vm_id in set(pattern.findall(text)) & ids:
            found.setdefault(vm_id, []).append(int(entry))
    return found


def _host_hibernated(ctx, vm: SbxVm) -> None:
    if not _database_readable(ctx):
        return

    def probe():
        rows = ctx.database_rows(
            "select status,pid,socket_path,runtime_jail_path from vms where id = ?", (vm.id,))
        if not rows or rows[0]["status"] != "hibernated":
            return f"database row {rows}"
        if any(rows[0][key] for key in ("pid", "socket_path", "runtime_jail_path")):
            return f"a hibernated VM keeps runtime state: {rows[0]}"
        procs = _host_processes_naming({vm.id})
        return f"processes {procs} still name it" if procs else None

    _until(probe, 15, f"hibernated VM {vm.id} holds nothing on the host")


def _host_check(ctx, state: State) -> list[str]:
    if not _database_readable(ctx):
        return []
    problems: list[str] = []
    ids = set(state.vms) | state.deleted_vms
    rows = {row["id"]: row for row in ctx.database_rows("select id,status,pid from vms")
            if row["id"] in ids}
    for vm in state.vms.values():
        row = rows.get(vm.id)
        if row is None or row["status"] != vm.status:
            problems.append(f"database has {row} for {vm.id}, model says {vm.status}")
        elif vm.status == "running":
            pid = row["pid"]
            if not pid or not os.path.exists(f"/proc/{pid}"):
                problems.append(f"running VM {vm.id} has no live VMM (pid {pid})")
    for vm_id in state.deleted_vms:
        row = rows.get(vm_id)
        if row is not None and row["status"] != "stopped":
            problems.append(f"deleted VM {vm_id} has database status {row['status']}")
    asleep = {vm.id for vm in state.vms.values() if vm.status == "hibernated"}
    for vm_id, pids in sorted(_host_processes_naming(state.deleted_vms | asleep).items()):
        problems.append(f"host processes {pids} still name {'deleted' if vm_id in state.deleted_vms else 'hibernated'} VM {vm_id}")
    jail_base = getattr(ctx, "jail_base", None)
    if jail_base:
        # supervisor.rs Jails::root_for: <jail base>/tarit-<vm id>.
        for vm_id in sorted(state.deleted_vms):
            if os.path.exists(os.path.join(jail_base, f"tarit-{vm_id}")):
                problems.append(f"jail {jail_base}/tarit-{vm_id} outlives its deleted VM")
    return problems


# --- the phase contract ---


def setup(ctx) -> None:
    state = _state(ctx)
    _note(f"max_vms={state.max_vms} max_snapshots={state.max_snapshots} "
          f"max_bytes={state.max_bytes} probe_every={state.probe_every}")


def step(ctx, rng: random.Random) -> None:
    state = _state(ctx)
    name = choose(state, rng)
    state.actions[name] = state.actions.get(name, 0) + 1
    _note(f"action={name} vms={len(state.vms)} snapshots={len(state.snapshots)}")
    ACTIONS[name][0](ctx, state, rng)


def check(ctx) -> None:
    state = getattr(ctx, STATE_ATTR, None)
    if state is None:
        return
    state.checks += 1
    problems: list[str] = []
    listed = {row["id"]: row for row in _json(ctx, "GET", "/v1/vms")[1]}
    listed_snapshots = _listed_snapshot_ids(ctx)
    for vm in sorted(state.vms.values(), key=lambda item: item.id):
        if vm.id not in listed:
            problems.append(f"VM {vm.id} is not listed")
            continue
        _, policy = _json(ctx, "GET", f"/v1/vms/{vm.id}/idle-policy")
        if policy["idle_timeout_secs"] is not None:
            problems.append(f"VM {vm.id} has an idle timer armed between steps: {policy}")
        if policy["in_use"] is not False:
            _until(lambda vm=vm: None if _json(ctx, "GET", f"/v1/vms/{vm.id}/idle-policy")[1]["in_use"] is False
                   else "in use", 15, f"VM {vm.id} is in use with no request open: a session leaked")
        _, tree = _json(ctx, "GET", f"/v1/vms/{vm.id}/snapshots")
        listed_ids = {item["snapshot_id"] for item in tree["snapshots"]}
        own = {item.id for item in state.snapshots.values() if item.vm_id == vm.id}
        if not own <= listed_ids:
            problems.append(f"VM {vm.id} does not list its checkpoints {sorted(own - listed_ids)}")
        foreign = {item.id for item in state.snapshots.values() if item.family != vm.family}
        if listed_ids & foreign:
            problems.append(f"VM {vm.id} lists checkpoints of unrelated VMs {sorted(listed_ids & foreign)}")
        if vm.head != HEAD_UNKNOWN and tree.get("head_snapshot_id") != vm.head:
            problems.append(f"VM {vm.id} head is {tree.get('head_snapshot_id')}, expected {vm.head}")
        _, row = _json(ctx, "GET", f"/v1/vms/{vm.id}")
        try:
            _check_record(row, vm.id, vm.status)
        except AssertionError as error:
            problems.append(f"VM {vm.id}: {error} (metadata reads must not wake it)")
            continue
        if vm.status == "running":
            scan = _scan(ctx, vm)
            problems += [f"VM {vm.id}: {item}" for item in compare(vm.tree, scan)]
            lasting = vm.zombies & scan.zombies
            if lasting:
                problems.append(f"VM {vm.id}: zombie processes {sorted(lasting)} outlive two checks")
            vm.zombies = scan.zombies
    for vm_id in sorted(state.deleted_vms & set(listed)):
        problems.append(f"deleted VM {vm_id} is still listed")
    missing = set(state.snapshots) - listed_snapshots
    if missing:
        problems.append(f"checkpoints not listed: {sorted(missing)}")
    resurrected = set(state.deleted_snapshots) & listed_snapshots
    if resurrected:
        problems.append(f"deleted checkpoints listed again: {sorted(resurrected)}")
    if _host_check(ctx, state):
        try:
            _until(lambda: "; ".join(_host_check(ctx, state)) or None, 15,
                   "host state of the phase's VMs")
        except AssertionError as error:
            problems.append(str(error))
    running = sorted(_running(state), key=lambda item: item.id)
    if not problems and running and state.checks % state.probe_every == 0:
        vm = running[state.probe_cursor % len(running)]
        state.probe_cursor += 1
        _session_probe(ctx, vm)
    assert not problems, f"{PHASE} check failed:\n  " + "\n  ".join(problems)


def teardown(ctx) -> None:
    state = getattr(ctx, STATE_ATTR, None)
    if state is None:
        return
    errors: list[str] = []
    mine = set(state.snapshots) | state.orphan_snapshots | set(state.deleted_snapshots)
    for vm_id in sorted(state.vms):
        try:
            _http(ctx, "DELETE", f"/v1/vms/{vm_id}", expected={204, 404}, timeout=300)
            _forget(ctx, state, vm_id)
        except Exception as error:  # noqa: BLE001 - keep deleting
            errors.append(f"delete VM {vm_id}: {error}")
    for snapshot_id in sorted(set(state.snapshots) | state.orphan_snapshots):
        try:
            _http(ctx, "DELETE", f"/v1/snapshots/{snapshot_id}", expected={204, 404}, timeout=300)
            state.snapshots.pop(snapshot_id, None)
            state.orphan_snapshots.discard(snapshot_id)
        except Exception as error:  # noqa: BLE001
            errors.append(f"delete checkpoint {snapshot_id}: {error}")
    try:
        left = _listed_vm_ids(ctx) & state.deleted_vms
        if left:
            errors.append(f"VMs still listed after teardown: {sorted(left)}")
        listed = _listed_snapshot_ids(ctx) & mine
        if listed:
            errors.append(f"checkpoints still listed after teardown: {sorted(listed)}")
    except Exception as error:  # noqa: BLE001
        errors.append(f"listing after teardown: {error}")
    if _database_readable(ctx):
        try:
            _until(lambda: (lambda procs: None if not procs else f"{procs}")(
                _host_processes_naming(state.deleted_vms)), 30,
                "no host process names a deleted VM")
        except AssertionError as error:
            errors.append(str(error))
    _note(f"teardown: actions {dict(sorted(state.actions.items()))}")
    _note(f"teardown: transient retries {dict(sorted(state.retries.items()))}")
    if errors:
        raise AssertionError(f"{PHASE} teardown:\n  " + "\n  ".join(errors))


if __name__ == "__main__":
    from soak_phases import run_standalone

    sys.exit(run_standalone(sys.modules[__name__]))
