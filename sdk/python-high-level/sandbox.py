"""One object per sandbox VM: run commands, move files, checkpoint, fork, sleep.

    from tarit_sdk.sandbox import Sandbox

    with Sandbox.create(idle_timeout=300, egress=["pypi.org:443"]) as sbx:
        sbx.files.write("/work/app.py", "print('hi')", parents=True)
        print(sbx.run("python3 /work/app.py").stdout)
        clean = sbx.checkpoint("clean")
        sbx.run("rm -rf /work")
        sbx.rollback(clean)

        build = sbx.start("make -C /work")
        for chunk in build.logs():
            print(chunk.data, end="")
        print(build.wait().exit_code)

Secrets the sandbox should use without seeing them go through ``Secrets`` and
``Sandbox.create(secrets=[...])``.

The server address and API key come from the arguments, or from ``TARIT_URL``
and ``TARIT_API_KEY``. ``AsyncSandbox`` and ``AsyncSecrets`` have the same
methods for asyncio.
"""

from __future__ import annotations

import base64
import json
import os
import re
import time
from collections import abc
from collections.abc import AsyncGenerator, Generator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal, NotRequired, Self, TypedDict
from uuid import UUID

import httpx

from .high_level import (
    AsyncPtyConnection,
    AsyncTaritClient,
    PtyConnection,
    TaritApiError,
    TaritClient,
    _error_code,
    _error_message,
)
from .models.create_volume_request import CreateVolumeRequest
from .models.vm_volume_attachment_request_format import VmVolumeAttachmentRequestFormat
from .models.vm_volume_attachment_request_mode import VmVolumeAttachmentRequestMode
from .models.volume import Volume
from .models.volume_provider import VolumeProvider

URL_ENV = "TARIT_URL"
API_KEY_ENV = "TARIT_API_KEY"

# The server gives up on a lifecycle request after TARIT_API_REQUEST_TIMEOUT_MS (180 s unless
# configured otherwise). Waiting a little longer lets its answer arrive instead of a client timeout.
LIFECYCLE_TIMEOUT = 190.0
# Added to a command's own timeout: time to wake a hibernated VM and to carry the result back.
COMMAND_GRACE = 30.0
DEFAULT_COMMAND_TIMEOUT = 30.0
EGRESS_UPDATE_ATTEMPTS = 4

FileType = Literal["file", "dir", "symlink", "other"]
Command = str | Sequence[str]


class CommandFailed(Exception):
    """A command exited non-zero or ran out of time. ``result`` holds its output."""

    def __init__(self, command: str, result: CommandResult) -> None:
        self.command = command
        self.result = result
        outcome = "timed out" if result.timed_out else f"exited with status {result.exit_code}"
        tail = result.stderr.strip()[-512:]
        super().__init__(f"{command!r} {outcome}" + (f": {tail}" if tail else ""))


@dataclass(frozen=True)
class CommandResult:
    exit_code: int | None
    """Exit status, or 128 plus the signal number. ``None`` when the command timed out."""
    stdout: str
    stderr: str
    timed_out: bool
    duration_ms: int
    pid: int | None = None
    stdout_truncated: bool = False
    stderr_truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


@dataclass(frozen=True)
class Started:
    pid: int


@dataclass(frozen=True)
class Stdout:
    data: str


@dataclass(frozen=True)
class Stderr:
    data: str


@dataclass(frozen=True)
class Exited:
    exit_code: int | None
    timed_out: bool
    duration_ms: int

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


ExecEvent = Started | Stdout | Stderr | Exited

ProcessStatus = Literal["running", "exited", "lost"]


@dataclass(frozen=True)
class ProcessInfo:
    """A background command the sandbox keeps a record of."""

    id: str
    pid: int
    """Process id in the guest. The command leads a process group with the same id."""
    status: ProcessStatus
    """``lost``: the guest process that watched the command died without recording how it ended."""
    exit_code: int | None
    """Exit status, or 128 plus the signal number. ``None`` until the command exits."""
    started_at: datetime | None
    ended_at: datetime | None
    command: str | None
    argv: tuple[str, ...] | None
    stdout_bytes: int
    """Bytes written to standard output so far, including bytes no longer kept."""
    stderr_bytes: int

    @property
    def running(self) -> bool:
        return self.status == "running"

    @property
    def ok(self) -> bool:
        return self.exit_code == 0


@dataclass(frozen=True)
class ProcessOutput:
    """Output of a background command from given byte offsets."""

    process: ProcessInfo
    stdout: str
    stderr: str
    stdout_offset: int
    """Where ``stdout`` starts: later than asked when those bytes were dropped (each stream keeps 1 MiB)."""
    stdout_next_offset: int
    stderr_offset: int
    stderr_next_offset: int
    complete: bool
    """The command has ended and there is nothing more to read."""


@dataclass(frozen=True)
class FileInfo:
    path: str
    name: str
    type: FileType
    size: int
    mode: str
    """Permission bits in octal, such as ``0644``."""
    uid: int
    gid: int
    modified_at: datetime | None

    @property
    def is_dir(self) -> bool:
        return self.type == "dir"


@dataclass(frozen=True)
class Checkpoint:
    """A snapshot of a sandbox: memory, devices and disk at one instant."""

    id: UUID
    name: str | None = None
    parent_id: UUID | None = None
    source_vm_id: UUID | None = None
    created_at: datetime | None = None
    size_bytes: int | None = None
    is_head: bool = False
    """The sandbox currently descends from this checkpoint."""
    allocated_bytes: int | None = None
    """Space its files take on disk; ``size_bytes`` is their length. ``None``: not known."""


@dataclass(frozen=True)
class IdleStatus:
    timeout: int | None
    """Seconds without use before the sandbox is hibernated. ``None``: never."""
    in_use: bool
    idle_for: int | None
    """Seconds since the last use. ``None`` while in use or not running."""


@dataclass(frozen=True)
class EgressRule:
    rule: str
    kind: Literal["address", "domain"]
    addresses: tuple[str, ...] = ()
    """For a host name, the IPv4 addresses it opens right now."""
    resolved_at: datetime | None = None
    error: str | None = None
    """Why the last lookup of a host name failed."""


@dataclass(frozen=True)
class Egress:
    rules: tuple[EgressRule, ...]
    allow_existing: bool
    revision: int
    applied: tuple[str, ...] | None
    """Address rules installed on the host. ``None`` unless the sandbox is running."""
    refresh_interval: int
    hold: int

    @property
    def allowlist(self) -> list[str]:
        return [rule.rule for rule in self.rules]


class EventsTruncated(Exception):
    """Events were dropped by retention before they were read.

    State built from the feed is incomplete; rebuild it, then follow on from ``after``.
    """

    def __init__(self, after: int) -> None:
        super().__init__(f"events were dropped by retention; rebuild state, then follow from cursor {after}")
        self.after = after


@dataclass(frozen=True)
class VmEvent:
    """A status a sandbox took. ``cursor`` orders events; pass it as ``after`` to read on."""

    cursor: int
    type: str
    vm_id: UUID
    status: str
    previous_status: str | None
    at: datetime | None


@dataclass(frozen=True)
class SecretInfo:
    """A stored secret, without its value."""

    name: str
    version: int
    hosts: tuple[str, ...]
    header: str
    format: str
    created_at: datetime | None
    updated_at: datetime | None


@dataclass(frozen=True)
class Recording:
    """One recorded command (``exec``), shell session (``pty``) or file operation (``file``)."""

    id: UUID
    kind: str
    summary: str
    started_at: datetime | None
    ended_at: datetime | None
    bytes: int
    truncated: bool


@dataclass(frozen=True)
class SandboxInfo:
    id: UUID
    status: str
    memory_mib: int
    vcpus: int
    created_at: datetime | None
    updated_at: datetime | None
    startup_path: str | None = None
    labels: Mapping[str, str] = field(default_factory=dict)


# --- request and response shaping, shared by the sync and async classes ---


def _settings(base_url: str | None, api_key: str | None) -> tuple[str, str]:
    url = base_url or os.environ.get(URL_ENV)
    key = api_key or os.environ.get(API_KEY_ENV)
    if not url:
        raise ValueError(f"pass base_url or set {URL_ENV}")
    if not key:
        raise ValueError(f"pass api_key or set {API_KEY_ENV}")
    return url, key


def _time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _uuid(value: object) -> UUID | None:
    return UUID(value) if isinstance(value, str) else None


def _snapshot_id(checkpoint: Checkpoint | UUID | str) -> str:
    if isinstance(checkpoint, Checkpoint):
        return str(checkpoint.id)
    return str(UUID(str(checkpoint)))


def _fail(operation: str, response: httpx.Response) -> TaritApiError:
    content = response.content
    return TaritApiError(operation, response.status_code, _error_message(content), code=_error_code(content))


def _object(operation: str, response: httpx.Response, *expected: int) -> dict[str, Any]:
    if response.status_code not in (expected or (200,)):
        raise _fail(operation, response)
    body: object = response.json()
    if not isinstance(body, dict):
        raise TaritApiError(operation, response.status_code, "response is not a JSON object")
    return body


def _empty(operation: str, response: httpx.Response, *expected: int) -> None:
    if response.status_code not in (expected or (204,)):
        raise _fail(operation, response)


def _info(body: Mapping[str, Any]) -> SandboxInfo:
    return SandboxInfo(
        id=UUID(body["id"]),
        status=str(body["status"]),
        memory_mib=int(body["memory_mib"]),
        vcpus=int(body["vcpus"]),
        created_at=_time(body.get("created_at")),
        updated_at=_time(body.get("updated_at")),
        startup_path=body.get("startup_path"),
        labels=dict(body.get("labels") or {}),
    )


class VolumeMount(TypedDict):
    """Use mount_path="/" on the first disk to boot it. Omit mount_path for a raw data disk."""

    volume_id: UUID | str
    mode: VmVolumeAttachmentRequestMode
    mount_path: NotRequired[str]
    format: NotRequired[VmVolumeAttachmentRequestFormat]


def _create_body(
    *,
    memory_mib: int | None,
    vcpus: int | None,
    image: str | None,
    idle_timeout: int | None,
    egress: Sequence[str] | None,
    secrets: Sequence[str] | None,
    egress_exit: str | None,
    env: Mapping[str, str] | None,
    labels: Mapping[str, str] | None,
    record: bool,
    warm_only: bool,
    vm_id: UUID | str | None,
    volumes: Sequence[VolumeMount] | None,
    options: Mapping[str, Any] | None,
) -> dict[str, Any]:
    body: dict[str, Any] = dict(options or {})
    if memory_mib is not None:
        body["memory_mib"] = memory_mib
    if vcpus is not None:
        body["vcpus"] = vcpus
    if image is not None:
        body["image"] = image
    if idle_timeout is not None:
        body["idle_timeout_secs"] = idle_timeout
    if egress is not None:
        body["egress"] = {"allowlist": list(egress)}
    if secrets is not None:
        body["secrets"] = list(secrets)
    if egress_exit is not None:
        body["egress_exit"] = egress_exit
    if env is not None:
        body["env"] = dict(env)
    if labels is not None:
        body["labels"] = dict(labels)
    if record:
        body["record"] = True
    if warm_only:
        body["warm_only"] = True
    if volumes is not None:
        body["volumes"] = [{**item, "volume_id": str(item["volume_id"])} for item in volumes]
    if vm_id is not None:
        body["id"] = str(vm_id)
    return body


def _command_text(command: Command) -> str:
    return command if isinstance(command, str) else " ".join(command)


def _exec_body(
    command: Command,
    *,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
    stdin: str | bytes | None = None,
    timeout: float | None = None,
    uid: int | None = None,
    gid: int | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {}
    if isinstance(command, str):
        body["command"] = command
    else:
        body["argv"] = list(command)
    if env:
        body["env"] = dict(env)
    if cwd is not None:
        body["cwd"] = cwd
    if isinstance(stdin, str):
        body["stdin"] = stdin
    elif stdin is not None:
        body["stdin_base64"] = base64.b64encode(stdin).decode("ascii")
    if timeout is not None:
        if timeout <= 0:
            raise ValueError("timeout must be greater than zero")
        body["timeout_ms"] = max(1, round(timeout * 1000))
    if uid is not None:
        body["uid"] = uid
    if gid is not None:
        body["gid"] = gid
    return body


def _command_timeout(timeout: float | None) -> httpx.Timeout:
    return httpx.Timeout((timeout or DEFAULT_COMMAND_TIMEOUT) + COMMAND_GRACE)


def _command_result(body: Mapping[str, Any]) -> CommandResult:
    return CommandResult(
        exit_code=body.get("exit_code"),
        stdout=str(body.get("stdout", "")),
        stderr=str(body.get("stderr", "")),
        timed_out=bool(body.get("timed_out", False)),
        duration_ms=int(body.get("duration_ms", 0)),
        pid=body.get("pid"),
        stdout_truncated=bool(body.get("stdout_truncated", False)),
        stderr_truncated=bool(body.get("stderr_truncated", False)),
    )


def _checked(command: Command, result: CommandResult, check: bool) -> CommandResult:
    if check and not result.ok:
        raise CommandFailed(_command_text(command), result)
    return result


class _EventStream:
    """Turns the lines of a ``text/event-stream`` exec response into events."""

    def __init__(self) -> None:
        self._event = ""
        self._data: list[str] = []
        self.finished = False

    def feed(self, line: str) -> ExecEvent | None:
        if line.startswith(":"):
            return None
        if line:
            field, _, value = line.partition(":")
            value = value.removeprefix(" ")
            if field == "event":
                self._event = value
            elif field == "data":
                self._data.append(value)
            return None
        name, data = self._event, "\n".join(self._data)
        self._event, self._data = "", []
        if not name:
            return None
        try:
            payload: object = json.loads(data)
        except json.JSONDecodeError as error:
            raise TaritApiError("exec", 200, f"malformed {name} event") from error
        if not isinstance(payload, dict):
            raise TaritApiError("exec", 200, f"malformed {name} event")
        if name == "start":
            return Started(pid=int(payload["pid"]))
        if name == "stdout":
            return Stdout(str(payload.get("data", "")))
        if name == "stderr":
            return Stderr(str(payload.get("data", "")))
        if name == "exit":
            self.finished = True
            return Exited(
                exit_code=payload.get("exit_code"),
                timed_out=bool(payload.get("timed_out", False)),
                duration_ms=int(payload.get("duration_ms", 0)),
            )
        if name == "error":
            raise TaritApiError("exec", 200, str(payload.get("error", "command failed")))
        return None

    def end(self) -> None:
        if not self.finished:
            raise TaritApiError("exec", 200, "the event stream ended before the command exited")


def _file_info(directory: str, body: Mapping[str, Any], *, path: str | None = None) -> FileInfo:
    name = str(body.get("name", ""))
    if path is None:
        path = f"{directory.rstrip('/')}/{name}"
    return FileInfo(
        path=path,
        name=name or path.rstrip("/").rsplit("/", 1)[-1],
        type=body["type"],
        size=int(body["size"]),
        mode=str(body["mode"]),
        uid=int(body["uid"]),
        gid=int(body["gid"]),
        modified_at=_time(body.get("modified_at")),
    )


def _write_params(path: str, mode: str | None, parents: bool, uid: int | None, gid: int | None) -> dict[str, Any]:
    params: dict[str, Any] = {"path": path}
    if mode is not None:
        params["mode"] = mode
    if parents:
        params["parents"] = "true"
    if uid is not None:
        params["uid"] = uid
    if gid is not None:
        params["gid"] = gid
    return params


def _read_params(path: str, offset: int | None, length: int | None) -> dict[str, Any]:
    params: dict[str, Any] = {"path": path}
    if offset is not None:
        params["offset"] = offset
    if length is not None:
        params["length"] = length
    return params


def _checkpoint(body: Mapping[str, Any], head: UUID | None = None) -> Checkpoint:
    snapshot_id = UUID(body["snapshot_id"])
    return Checkpoint(
        id=snapshot_id,
        name=body.get("name"),
        parent_id=_uuid(body.get("parent_snapshot_id")),
        source_vm_id=_uuid(body.get("source_vm_id")),
        created_at=_time(body.get("created_at")),
        size_bytes=body.get("size_bytes"),
        is_head=snapshot_id == head,
        allocated_bytes=body.get("allocated_bytes"),
    )


def _checkpoints(body: Mapping[str, Any]) -> list[Checkpoint]:
    head = _uuid(body.get("head_snapshot_id"))
    return [_checkpoint(item, head) for item in body.get("snapshots", [])]


def _fork_body(count: int, keep_checkpoint: bool) -> dict[str, Any]:
    if count < 1:
        raise ValueError("count must be at least 1")
    body: dict[str, Any] = {}
    if count != 1:
        body["count"] = count
    if keep_checkpoint:
        body["keep_snapshot"] = True
    return body


def _fork_children(body: Mapping[str, Any]) -> list[SandboxInfo]:
    # A server from before `count` existed returns only `vm`.
    return [_info(item) for item in body.get("vms") or [body["vm"]]]


def _idle(body: Mapping[str, Any]) -> IdleStatus:
    return IdleStatus(
        timeout=body.get("idle_timeout_secs"), in_use=bool(body["in_use"]), idle_for=body.get("idle_secs")
    )


def _egress(body: Mapping[str, Any]) -> Egress:
    applied = body.get("applied")
    return Egress(
        rules=tuple(
            EgressRule(
                rule=str(item["rule"]),
                kind=item["kind"],
                addresses=tuple(item.get("addresses") or ()),
                resolved_at=_time(item.get("resolved_at")),
                error=item.get("error"),
            )
            for item in body.get("rules", [])
        ),
        allow_existing=bool(body.get("allow_existing", False)),
        revision=int(body["revision"]),
        applied=None if applied is None else tuple(applied),
        refresh_interval=int(body.get("refresh_interval_secs", 0)),
        hold=int(body.get("hold_secs", 0)),
    )


# The server waits at most 60 s on a long poll. Asking for less keeps each request well inside
# proxies' idle timeouts; a wait longer than this is made of several polls.
PROCESS_POLL = 30.0


def _wait_ms(seconds: float) -> int:
    return max(0, min(int(seconds * 1000), 60_000))


def _process_info(body: Mapping[str, Any]) -> ProcessInfo:
    argv = body.get("argv")
    return ProcessInfo(
        id=str(body["exec_id"]),
        pid=int(body["pid"]),
        status=body["status"],
        exit_code=body.get("exit_code"),
        started_at=_time(body.get("started_at")),
        ended_at=_time(body.get("ended_at")),
        command=body.get("command"),
        argv=None if argv is None else tuple(str(arg) for arg in argv),
        stdout_bytes=int(body.get("stdout_bytes", 0)),
        stderr_bytes=int(body.get("stderr_bytes", 0)),
    )


def _process_output(body: Mapping[str, Any]) -> ProcessOutput:
    return ProcessOutput(
        process=_process_info(body["exec"]),
        stdout=str(body.get("stdout", "")),
        stderr=str(body.get("stderr", "")),
        stdout_offset=int(body["stdout_offset"]),
        stdout_next_offset=int(body["stdout_next_offset"]),
        stderr_offset=int(body["stderr_offset"]),
        stderr_next_offset=int(body["stderr_next_offset"]),
        complete=bool(body["complete"]),
    )


def _output_params(stdout_offset: int, stderr_offset: int, wait: float, max_bytes: int | None) -> dict[str, Any]:
    params: dict[str, Any] = {
        "stdout_offset": stdout_offset,
        "stderr_offset": stderr_offset,
        "wait_ms": _wait_ms(wait),
    }
    if max_bytes is not None:
        params["max_bytes"] = max_bytes
    return params


def _started_process(body: Mapping[str, Any]) -> tuple[str, int]:
    pid = body.get("pid")
    exec_id = body.get("exec_id")
    if not isinstance(pid, int):
        raise TaritApiError("exec", 200, "the server did not report a process id")
    if not isinstance(exec_id, str):
        raise TaritApiError(
            "exec",
            200,
            f"the command started as pid {pid}, but this sandbox's guest agent cannot track commands; "
            "use an image built with the current agent",
        )
    return exec_id, pid


def _poll_timeout(wait: float) -> httpx.Timeout:
    return httpx.Timeout(wait + COMMAND_GRACE)


def _secret(body: Mapping[str, Any]) -> SecretInfo:
    return SecretInfo(
        name=str(body["name"]),
        version=int(body["version"]),
        hosts=tuple(body.get("hosts") or ()),
        header=str(body["header"]),
        format=str(body["format"]),
        created_at=_time(body.get("created_at")),
        updated_at=_time(body.get("updated_at")),
    )


def _secret_body(value: str, hosts: Sequence[str], header: str | None, format: str | None) -> dict[str, Any]:
    body: dict[str, Any] = {"value": value, "hosts": list(hosts)}
    if header is not None:
        body["header"] = header
    if format is not None:
        body["format"] = format
    return body


def _names(body: Mapping[str, Any]) -> list[str]:
    return [str(name) for name in body.get("secrets", [])]


# The server's grammar for a secret name, checked before the name goes into a URL path.
_SECRET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def _secret_path(name: str) -> str:
    if not isinstance(name, str) or not _SECRET_NAME.fullmatch(name):
        raise ValueError(
            f"bad secret name {name!r}: use 1-64 letters, digits, '_', '-' or '.', starting with a letter or digit"
        )
    return f"/v1/secrets/{name}"


EVENT_WAIT = 25


def _event(body: Mapping[str, Any]) -> VmEvent:
    return VmEvent(
        cursor=int(body["cursor"]),
        type=str(body["type"]),
        vm_id=UUID(body["vm_id"]),
        status=str(body["status"]),
        previous_status=body.get("previous_status"),
        at=_time(body.get("at")),
    )


def _event_params(after: int | None, vm_id: UUID | None, node: str | None) -> dict[str, Any]:
    params: dict[str, Any] = {"wait_secs": EVENT_WAIT}
    if after is not None:
        params["after"] = after
    if vm_id is not None:
        params["vm_id"] = str(vm_id)
    if node is not None:
        params["node"] = node
    return params


def _event_page(body: Mapping[str, Any]) -> tuple[list[VmEvent], int, str | None]:
    events = [_event(item) for item in body.get("events", [])]
    if body.get("truncated"):
        raise EventsTruncated(events[0].cursor - 1 if events else int(body["cursor"]))
    node = body.get("node")
    return events, int(body["cursor"]), node if isinstance(node, str) else None


def _label_params(labels: Mapping[str, str] | None) -> httpx.QueryParams:
    return httpx.QueryParams([("label", f"{key}={value}") for key, value in (labels or {}).items()])


def _infos(operation: str, response: httpx.Response) -> list[SandboxInfo]:
    if response.status_code != 200:
        raise _fail(operation, response)
    body: object = response.json()
    if not isinstance(body, list):
        raise TaritApiError(operation, response.status_code, "response is not a JSON array")
    return [_info(item) for item in body]


def _deleted(vm_id: UUID, response: httpx.Response) -> Checkpoint | None:
    if response.status_code == 200:
        checkpoint = _object("delete sandbox", response)["checkpoint"]
        return Checkpoint(
            id=UUID(checkpoint["snapshot_id"]),
            name=checkpoint.get("name"),
            parent_id=_uuid(checkpoint.get("parent_snapshot_id")),
            source_vm_id=vm_id,
            created_at=None,
            size_bytes=None,
            is_head=False,
        )
    _empty("delete sandbox", response, 204, 404)
    return None


def _recording(body: Mapping[str, Any]) -> Recording:
    return Recording(
        id=UUID(body["id"]),
        kind=str(body["kind"]),
        summary=str(body["summary"]),
        started_at=_time(body.get("started_at")),
        ended_at=_time(body.get("ended_at")),
        bytes=int(body["bytes"]),
        truncated=bool(body["truncated"]),
    )


def _recording_params(kind: str | None) -> dict[str, str]:
    return {} if kind is None else {"kind": kind}


def _content(operation: str, response: httpx.Response) -> bytes:
    if response.status_code != 200:
        raise _fail(operation, response)
    return response.content


# --- synchronous ---


# The guest agent's grammar for a command id. Checked before the id goes into a URL path, where
# "../" would otherwise reach another endpoint, such as the sandbox's own DELETE.
_PROCESS_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _process_id(id: str) -> str:
    if not isinstance(id, str) or not _PROCESS_ID.fullmatch(id):
        raise ValueError(f"bad process id {id!r}: use 1-64 letters, digits, '-' or '_'")
    return id


class Process:
    """A background command started with :meth:`Sandbox.start`.

    The guest keeps the command's record, so this handle works across a hibernation and wake, and
    :meth:`Sandbox.process` rebuilds one from ``id`` in another program.
    """

    def __init__(self, sandbox: Sandbox, id: str, pid: int | None = None) -> None:
        self.sandbox = sandbox
        self.id = _process_id(id)
        self.pid = pid

    def _request(self, method: str, suffix: str = "", **kwargs: Any) -> httpx.Response:
        return self.sandbox._request(method, f"/exec/{self.id}{suffix}", **kwargs)

    def _info(self, wait: float) -> ProcessInfo:
        response = self._request("GET", params={"wait_ms": _wait_ms(wait)}, timeout=_poll_timeout(wait))
        info = _process_info(_object("get process", response))
        self.pid = info.pid
        return info

    def info(self) -> ProcessInfo:
        return self._info(0.0)

    def wait(self, timeout: float | None = None) -> ProcessInfo:
        """Wait for the command to end and return its record. Raises ``TimeoutError`` after ``timeout`` seconds."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            left = PROCESS_POLL if deadline is None else min(PROCESS_POLL, deadline - time.monotonic())
            info = self._info(max(left, 0.0))
            if not info.running:
                return info
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError(f"process {self.id} still running after {timeout} s")

    def output(
        self,
        *,
        stdout_offset: int = 0,
        stderr_offset: int = 0,
        wait: float = 0.0,
        max_bytes: int | None = None,
    ) -> ProcessOutput:
        """Output from byte offsets. With ``wait``, waits up to that many seconds for more output or the end."""
        params = _output_params(stdout_offset, stderr_offset, wait, max_bytes)
        response = self._request("GET", "/output", params=params, timeout=_poll_timeout(wait))
        return _process_output(_object("process output", response))

    def logs(self, *, stdout_offset: int = 0, stderr_offset: int = 0) -> Generator[Stdout | Stderr, None, ProcessInfo]:
        """Yield output as it arrives, until the command has ended and all of it was read."""
        while True:
            chunk = self.output(stdout_offset=stdout_offset, stderr_offset=stderr_offset, wait=PROCESS_POLL)
            if chunk.stdout:
                yield Stdout(chunk.stdout)
            if chunk.stderr:
                yield Stderr(chunk.stderr)
            stdout_offset, stderr_offset = chunk.stdout_next_offset, chunk.stderr_next_offset
            if chunk.complete:
                return chunk.process

    def kill(self, signal: int | str = "KILL") -> None:
        """Send a signal, by number or name such as ``"TERM"``, to the command's process group."""
        _empty("kill process", self._request("POST", "/kill", json={"signal": signal}))

    def remove(self) -> None:
        """Kill the command if it runs, and forget it."""
        _empty("remove process", self._request("DELETE", timeout=COMMAND_GRACE))

    def __repr__(self) -> str:
        return f"Process({self.id!r}, pid={self.pid})"


class Files:
    """Files inside one sandbox. Paths are absolute paths in the guest."""

    def __init__(self, sandbox: Sandbox) -> None:
        self._sandbox = sandbox

    def read(self, path: str, *, offset: int | None = None, length: int | None = None) -> bytes:
        response = self._sandbox._request("GET", "/files", params=_read_params(path, offset, length))
        if response.status_code != 200:
            raise _fail("read file", response)
        return response.content

    def read_text(self, path: str, *, encoding: str = "utf-8") -> str:
        return self.read(path).decode(encoding)

    def download(self, path: str, local_path: str | os.PathLike[str]) -> int:
        """Stream a guest file to a local file. Returns the number of bytes written."""
        written = 0
        with self._sandbox._http.stream(
            "GET", self._sandbox._path("/files"), params={"path": path}, timeout=LIFECYCLE_TIMEOUT
        ) as response:
            if response.status_code != 200:
                response.read()
                raise _fail("read file", response)
            with open(local_path, "wb") as out:
                for chunk in response.iter_bytes():
                    written += out.write(chunk)
        return written

    def write(
        self,
        path: str,
        data: str | bytes | abc.Iterable[bytes],
        *,
        mode: str | None = None,
        parents: bool = False,
        uid: int | None = None,
        gid: int | None = None,
    ) -> int:
        """Replace a file atomically. Returns the number of bytes written."""
        content = data.encode() if isinstance(data, str) else data
        response = self._sandbox._request(
            "PUT",
            "/files",
            params=_write_params(path, mode, parents, uid, gid),
            content=content,
            headers={"Content-Type": "application/octet-stream"},
            timeout=LIFECYCLE_TIMEOUT,
        )
        return int(_object("write file", response)["bytes_written"])

    def upload(
        self, local_path: str | os.PathLike[str], path: str, *, mode: str | None = None, parents: bool = False
    ) -> int:
        """Stream a local file into the guest. Returns the number of bytes written."""
        with open(local_path, "rb") as source:
            return self.write(path, iter(lambda: source.read(1 << 20), b""), mode=mode, parents=parents)

    def list(self, path: str) -> list[FileInfo]:
        body = _object("list directory", self._sandbox._request("GET", "/files/list", params={"path": path}))
        return [_file_info(str(body.get("path", path)), entry) for entry in body["entries"]]

    def stat(self, path: str) -> FileInfo:
        body = _object("stat file", self._sandbox._request("GET", "/files/stat", params={"path": path}))
        return _file_info("", body, path=path)

    def exists(self, path: str) -> bool:
        try:
            self.stat(path)
        except TaritApiError as error:
            if error.status_code == 404:
                return False
            raise
        return True

    def mkdir(self, path: str, *, parents: bool = True, mode: str | None = None) -> None:
        body: dict[str, Any] = {"path": path, "parents": parents}
        if mode is not None:
            body["mode"] = mode
        _empty("make directory", self._sandbox._request("POST", "/files/mkdir", json=body))

    def remove(self, path: str, *, recursive: bool = False) -> None:
        params: dict[str, Any] = {"path": path}
        if recursive:
            params["recursive"] = "true"
        _empty("remove file", self._sandbox._request("DELETE", "/files", params=params))

    def move(self, source: str, destination: str) -> None:
        response = self._sandbox._request("POST", "/files/move", json={"from": source, "to": destination})
        _empty("move file", response)


class Sandbox:
    """A sandbox VM. Make one with :meth:`create`, :meth:`connect` or :meth:`restore`."""

    def __init__(
        self, vm_id: UUID | str, client: TaritClient, *, owns_client: bool = False, owns_vm: bool = False
    ) -> None:
        self.id = UUID(str(vm_id))
        self.client = client
        self.files = Files(self)
        self._owns_client = owns_client
        self._owns_vm = owns_vm
        self._settings: tuple[str, str] | None = None

    # construction

    @classmethod
    def _open(cls, client: TaritClient | None, base_url: str | None, api_key: str | None) -> tuple[TaritClient, bool]:
        if client is not None:
            return client, False
        url, key = _settings(base_url, api_key)
        return TaritClient(url, key), True

    @classmethod
    def create(
        cls,
        *,
        memory_mib: int | None = None,
        vcpus: int | None = None,
        image: str | None = None,
        idle_timeout: int | None = None,
        egress: Sequence[str] | None = None,
        secrets: Sequence[str] | None = None,
        egress_exit: str | None = None,
        env: Mapping[str, str] | None = None,
        labels: Mapping[str, str] | None = None,
        record: bool = False,
        warm_only: bool = False,
        volumes: Sequence[VolumeMount] | None = None,
        id: UUID | str | None = None,
        options: Mapping[str, Any] | None = None,
        client: TaritClient | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
    ) -> Self:
        """Start a sandbox.

        ``idle_timeout`` hibernates it after that many seconds without use; the next call wakes it.
        ``egress`` is what it may reach (``"pypi.org:443"``, ``"10.0.0.0/8"``, ``"1.1.1.1:53/udp"``);
        without it a networked sandbox reaches nothing. ``volumes`` attaches existing disks.
        Set ``mount_path`` to mount one in the guest and ``format="ext4"`` to initialize an empty disk.
        ``options`` passes additional create fields through to the server. ``secrets`` names secrets (see :class:`Secrets`) the
        server adds to the sandbox's HTTPS requests to their hosts; the sandbox never sees them.
        ``egress_exit`` is the node's named exit its traffic leaves from. ``env`` is given to
        every command and shell in it. ``labels`` let :meth:`find` find it again.
        ``record`` records its commands, shells and file operations; see :meth:`recordings`.
        ``warm_only`` takes a VM waiting in the node's warm pool or raises :class:`TaritApiError`
        with ``code`` ``"no_warm_vm"`` at once, having created nothing.
        """
        opened, owned = cls._open(client, base_url, api_key)
        try:
            body = _create_body(
                memory_mib=memory_mib,
                vcpus=vcpus,
                image=image,
                idle_timeout=idle_timeout,
                egress=egress,
                secrets=secrets,
                egress_exit=egress_exit,
                env=env,
                labels=labels,
                record=record,
                warm_only=warm_only,
                vm_id=id,
                volumes=volumes,
                options=options,
            )
            response = opened.raw.get_httpx_client().post("/v1/vms", json=body, timeout=LIFECYCLE_TIMEOUT)
            created = _object("create sandbox", response, 201, 200)
        except BaseException:
            if owned:
                opened.close()
            raise
        return cls(created["id"], opened, owns_client=owned, owns_vm=True)._configured(base_url, api_key)

    @classmethod
    def find(
        cls,
        labels: Mapping[str, str] | None = None,
        *,
        client: TaritClient | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
    ) -> list[SandboxInfo]:
        """The tenant's sandboxes that carry every one of ``labels``; all of them without."""
        opened, owned = cls._open(client, base_url, api_key)
        try:
            return _infos("find sandboxes", opened.raw.get_httpx_client().get("/v1/vms", params=_label_params(labels)))
        finally:
            if owned:
                opened.close()

    @classmethod
    def connect(
        cls,
        vm_id: UUID | str,
        *,
        client: TaritClient | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
    ) -> Self:
        """Attach to a sandbox that already exists. Leaving a ``with`` block does not delete it."""
        opened, owned = cls._open(client, base_url, api_key)
        sandbox = cls(vm_id, opened, owns_client=owned)._configured(base_url, api_key)
        try:
            sandbox.info()
        except BaseException:
            sandbox.close()
            raise
        return sandbox

    @classmethod
    def restore(
        cls,
        checkpoint: Checkpoint | UUID | str,
        *,
        id: UUID | str | None = None,
        client: TaritClient | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
    ) -> Self:
        """Start a new sandbox from a checkpoint. The checkpoint's source is not touched."""
        opened, owned = cls._open(client, base_url, api_key)
        try:
            body: dict[str, Any] = {"snapshot_id": _snapshot_id(checkpoint)}
            if id is not None:
                body["id"] = str(id)
            response = opened.raw.get_httpx_client().post("/v1/restore", json=body, timeout=LIFECYCLE_TIMEOUT)
            record = _object("restore sandbox", response, 201, 200)
        except BaseException:
            if owned:
                opened.close()
            raise
        return cls(record["id"], opened, owns_client=owned, owns_vm=True)._configured(base_url, api_key)

    def _configured(self, base_url: str | None, api_key: str | None) -> Self:
        if self._owns_client:
            self._settings = _settings(base_url, api_key)
        return self

    def _sibling(self, vm_id: UUID) -> Self:
        # A sandbox that opened its own connection gives each child one too, so closing or
        # leaving one sandbox never cuts off another. A caller-supplied client is shared.
        if self._settings is None:
            return type(self)(vm_id, self.client, owns_vm=True)
        child = type(self)(vm_id, TaritClient(*self._settings), owns_client=True, owns_vm=True)
        child._settings = self._settings
        return child

    # plumbing

    @property
    def _http(self) -> httpx.Client:
        return self.client.raw.get_httpx_client()

    def _path(self, suffix: str = "") -> str:
        return f"/v1/vms/{self.id}{suffix}"

    def _request(self, method: str, suffix: str, **kwargs: Any) -> httpx.Response:
        return self._http.request(method, self._path(suffix), **kwargs)

    def _lifecycle(self, operation: str, suffix: str, body: Mapping[str, Any] | None = None) -> dict[str, Any]:
        response = self._request("POST", suffix, json=body, timeout=LIFECYCLE_TIMEOUT)
        return _object(operation, response, 200, 201)

    # commands

    def run(
        self,
        command: Command,
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        stdin: str | bytes | None = None,
        timeout: float | None = None,
        uid: int | None = None,
        gid: int | None = None,
        check: bool = False,
    ) -> CommandResult:
        """Run a command and wait for it.

        A string runs under ``sh -c``; a list is an exact argument vector. ``timeout`` is in
        seconds (30 by default). A command that fails still returns: look at ``exit_code`` and
        ``timed_out``, call with ``check=True`` to raise :class:`CommandFailed` instead.
        """
        body = _exec_body(command, env=env, cwd=cwd, stdin=stdin, timeout=timeout, uid=uid, gid=gid)
        response = self._request("POST", "/exec", json=body, timeout=_command_timeout(timeout))
        return _checked(command, _command_result(_object("exec", response)), check)

    def stream(
        self,
        command: Command,
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        stdin: str | bytes | None = None,
        timeout: float | None = None,
        uid: int | None = None,
        gid: int | None = None,
    ) -> Generator[ExecEvent, None, None]:
        """Run a command and yield its output as it is produced.

        Yields :class:`Started`, then :class:`Stdout` and :class:`Stderr` chunks, then one
        :class:`Exited`. Leaving the loop early, or calling ``close()``, kills the command.
        """
        body = _exec_body(command, env=env, cwd=cwd, stdin=stdin, timeout=timeout, uid=uid, gid=gid)
        body["stream"] = True
        events = _EventStream()
        with self._http.stream(
            "POST",
            self._path("/exec"),
            json=body,
            headers={"Accept": "text/event-stream"},
            timeout=_command_timeout(timeout),
        ) as response:
            if response.status_code != 200:
                response.read()
                raise _fail("exec", response)
            for line in response.iter_lines():
                event = events.feed(line)
                if event is not None:
                    yield event
                if events.finished:
                    return
        events.end()

    def spawn(
        self,
        command: Command,
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        log_path: str | None = None,
        uid: int | None = None,
        gid: int | None = None,
    ) -> int:
        """Start a long-lived command and return its process id without waiting for it.

        Its output is appended to ``log_path`` in the guest. :meth:`start` also returns a handle to
        its exit code and output.
        """
        body = _exec_body(command, env=env, cwd=cwd, uid=uid, gid=gid)
        body["background"] = True
        if log_path is not None:
            body["log_path"] = log_path
        result = _command_result(_object("exec", self._request("POST", "/exec", json=body, timeout=COMMAND_GRACE)))
        if result.pid is None:
            raise TaritApiError("exec", 200, "the server did not report a process id")
        return result.pid

    def start(
        self,
        command: Command,
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        log_path: str | None = None,
        uid: int | None = None,
        gid: int | None = None,
    ) -> Process:
        """Start a command in the background and return a handle to wait for it, read its output or kill it.

        The guest keeps its exit code and the newest 1 MiB of each output stream. ``log_path`` also
        appends the output to that file in the guest.
        """
        body = _exec_body(command, env=env, cwd=cwd, uid=uid, gid=gid)
        body["background"] = True
        if log_path is not None:
            body["log_path"] = log_path
        exec_id, pid = _started_process(
            _object("exec", self._request("POST", "/exec", json=body, timeout=COMMAND_GRACE))
        )
        return Process(self, exec_id, pid)

    def process(self, id: str) -> Process:
        """A handle to a background command started earlier, by its id."""
        return Process(self, id)

    def processes(self) -> list[ProcessInfo]:
        """Every background command the guest keeps a record of, oldest first."""
        body = _object("list processes", self._request("GET", "/exec"))
        return [_process_info(item) for item in body.get("commands", [])]

    def pty(self, *, shell: str | None = None, cols: int = 80, rows: int = 24) -> PtyConnection:
        """Open an interactive terminal."""
        return self.client.open_pty(self.id, shell=shell, cols=cols, rows=rows)

    # state

    def info(self) -> SandboxInfo:
        return _info(_object("get sandbox", self._request("GET", "")))

    @property
    def status(self) -> str:
        """``running``, ``hibernated``, ``paused``, ... Asks the server each time."""
        return self.info().status

    def hibernate(self) -> SandboxInfo:
        """Write the sandbox to disk and free its memory and CPU. The next call wakes it."""
        return _info(self._lifecycle("hibernate sandbox", "/hibernate"))

    def resume(self) -> SandboxInfo:
        """Wake a hibernated sandbox, or continue a paused one."""
        return _info(self._lifecycle("resume sandbox", "/resume"))

    def pause(self) -> SandboxInfo:
        """Stop the vCPUs and keep memory resident."""
        return _info(self._lifecycle("pause sandbox", "/pause"))

    def idle(self) -> IdleStatus:
        return _idle(_object("get idle policy", self._request("GET", "/idle-policy")))

    def set_idle_timeout(self, seconds: int | None) -> IdleStatus:
        """Hibernate after this many seconds without use. ``None`` turns it off."""
        response = self._request("PUT", "/idle-policy", json={"idle_timeout_secs": seconds})
        return _idle(_object("set idle policy", response))

    # checkpoints and forks

    def checkpoint(self, name: str | None = None) -> Checkpoint:
        """Snapshot the running sandbox. The new checkpoint becomes its head."""
        body = {} if name is None else {"name": name}
        return _checkpoint({"source_vm_id": str(self.id), **self._lifecycle("checkpoint sandbox", "/snapshot", body)})

    def checkpoints(self) -> list[Checkpoint]:
        """Every checkpoint this sandbox can be rolled back to, newest first."""
        return _checkpoints(_object("list checkpoints", self._request("GET", "/snapshots")))

    def head(self) -> Checkpoint | None:
        """The checkpoint this sandbox currently descends from."""
        return next((item for item in self.checkpoints() if item.is_head), None)

    def rollback(self, checkpoint: Checkpoint | UUID | str) -> SandboxInfo:
        """Put this sandbox back to a checkpoint, in place. Its id and address are kept.

        Everything since the checkpoint is lost, running commands included.
        """
        return _info(self._lifecycle("roll back sandbox", "/rollback", {"snapshot_id": _snapshot_id(checkpoint)}))

    def delete_checkpoint(self, checkpoint: Checkpoint | UUID | str) -> None:
        """Delete a checkpoint and its files. One that is already gone is not an error.

        Checkpoints are kept until deleted. The server refuses one that a hibernated sandbox
        would wake from or that a branch points at; checkpoints taken after it stay usable.
        """
        response = self._http.delete(f"/v1/snapshots/{_snapshot_id(checkpoint)}", timeout=LIFECYCLE_TIMEOUT)
        _empty("delete checkpoint", response, 204, 404)

    def fork(self) -> Self:
        """Start a copy of this sandbox as it is now: memory, processes and disk."""
        return self.fork_many(1)[0]

    def fork_many(self, count: int, *, keep_checkpoint: bool = False) -> list[Self]:
        """Start ``count`` copies from one capture of this sandbox. All of them or none.

        With ``keep_checkpoint`` the capture stays as a checkpoint: it becomes the head of this
        sandbox and of every copy, so any of them can be rolled back to the fork point.
        """
        body = self._lifecycle("fork sandbox", "/fork", _fork_body(count, keep_checkpoint))
        return [self._sibling(child.id) for child in _fork_children(body)]

    # egress

    def egress(self) -> Egress:
        """The egress policy, with what each host name resolves to right now."""
        return _egress(_object("get egress policy", self._request("GET", "/egress-policy/resolved")))

    def set_egress(self, allow: Sequence[str], *, allow_existing: bool = False) -> Egress:
        """Replace what the sandbox may reach. An empty list closes it off."""
        for attempt in range(EGRESS_UPDATE_ATTEMPTS):
            current = _object("get egress policy", self._request("GET", "/egress-policy"))
            body = {
                "expected_revision": current["revision"],
                "allowlist": list(allow),
                "allow_existing": allow_existing,
            }
            response = self._request("PUT", "/egress-policy", json=body, timeout=LIFECYCLE_TIMEOUT)
            # 409 with a changed revision means someone else updated the policy in between.
            if response.status_code != 409 or attempt == EGRESS_UPDATE_ATTEMPTS - 1:
                _object("set egress policy", response)
                break
        return self.egress()

    # secrets

    def secrets(self) -> list[str]:
        """Names of the secrets the server adds to this sandbox's HTTPS requests."""
        return _names(_object("get secrets", self._request("GET", "/secrets")))

    def set_secrets(self, secrets: Sequence[str]) -> list[str]:
        """Replace the bound secrets. An empty list removes them. Returns once they work."""
        response = self._request("PUT", "/secrets", json={"secrets": list(secrets)}, timeout=LIFECYCLE_TIMEOUT)
        return _names(_object("set secrets", response))

    def egress_exit(self) -> str | None:
        """The named exit the sandbox's traffic leaves from; ``None`` for the node's default."""
        exit_name: str | None = _object("get egress exit", self._request("GET", "/egress-exit"))["exit"]
        return exit_name

    def set_egress_exit(self, exit_name: str | None) -> None:
        """Send new connections from another exit; ``None`` for the node's default."""
        _object("set egress exit", self._request("PUT", "/egress-exit", json={"exit": exit_name}))

    # environment

    def env(self) -> dict[str, str]:
        """Variables given to every command and shell in the sandbox."""
        return dict(_object("get env", self._request("GET", "/env"))["env"])

    def set_env(self, env: Mapping[str, str]) -> dict[str, str]:
        """Replace them. Commands and shells started afterwards get the new ones; ``{}`` removes them."""
        return dict(_object("set env", self._request("PUT", "/env", json={"env": dict(env)}))["env"])

    # recordings

    def set_recording(self, enabled: bool, *, pty_input: bool = False) -> None:
        """Record what is done in the sandbox from now on, or stop.

        ``pty_input`` also records what is typed into shells, including text typed without echo.
        """
        body = {"enabled": enabled, "pty_input": pty_input}
        _object("set recording", self._request("PUT", "/recording", json=body))

    def recordings(self, *, kind: str | None = None) -> list[Recording]:
        """Recordings of commands, shells and file operations, newest first."""
        body = _object("list recordings", self._request("GET", "/recordings", params=_recording_params(kind)))
        return [_recording(item) for item in body.get("recordings", [])]

    def recording(self, recording: Recording | UUID | str) -> bytes:
        """A recording's content: NDJSON for a command, asciicast v2 for a shell, JSON for a file operation."""
        rid = recording.id if isinstance(recording, Recording) else recording
        return _content("read recording", self._request("GET", f"/recordings/{rid}"))

    # teardown

    def events(self, *, after: int | None = None) -> Generator[VmEvent, None, None]:
        """Yield this sandbox's statuses as it takes them; see :func:`follow_events`."""
        return follow_events(after=after, vm_id=self.id, client=self.client)

    def labels(self) -> dict[str, str]:
        return dict(_object("get labels", self._request("GET", "/labels"))["labels"])

    def set_labels(self, labels: Mapping[str, str]) -> dict[str, str]:
        """Replace the labels :meth:`find` finds the sandbox by. ``{}`` removes them."""
        return dict(_object("set labels", self._request("PUT", "/labels", json={"labels": dict(labels)}))["labels"])

    def delete(self, *, checkpoint: bool = False) -> Checkpoint | None:
        """Stop and remove the sandbox. A sandbox that is already gone is not an error.

        With ``checkpoint`` it is checkpointed first, and the checkpoint is returned for
        :meth:`restore`.
        """
        params = {"checkpoint": "true"} if checkpoint else None
        return _deleted(self.id, self._request("DELETE", "", params=params, timeout=LIFECYCLE_TIMEOUT))

    def close(self) -> None:
        """Close the connection this sandbox opened. The sandbox itself keeps running."""
        if self._owns_client:
            self.client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        try:
            if self._owns_vm:
                self.delete()
        finally:
            self.close()

    def __repr__(self) -> str:
        return f"{type(self).__name__}({str(self.id)!r})"


def _volume_body(
    name: str,
    size_bytes: int | None,
    provider: VolumeProvider,
    volume_id: UUID | str | None,
    source: UUID | str | None,
    source_image: str | None,
    source_vm_id: UUID | str | None,
    snapshot: bool,
) -> dict[str, Any]:
    request = CreateVolumeRequest(name=name, provider=provider)
    if snapshot:
        request.snapshot = True
    if size_bytes is not None:
        request.size_bytes = size_bytes
    if source_image is not None:
        request.source_image = source_image
    if source_vm_id is not None:
        request.source_vm_id = UUID(str(source_vm_id))
    if volume_id is not None and source is not None and UUID(str(volume_id)) == UUID(str(source)):
        raise ValueError("a clone needs an id other than its source's")
    if volume_id is not None:
        request.id = UUID(str(volume_id))
    if source is not None:
        request.source_volume_id = UUID(str(source))
    return request.to_dict()


def _volume_list(response: httpx.Response) -> list[Volume]:
    if response.status_code != 200:
        raise _fail("list volumes", response)
    items = response.json()
    if not isinstance(items, list):
        raise TaritApiError("list volumes", response.status_code, "response is not a JSON array")
    return [Volume.from_dict(item) for item in items]


class Volumes:
    """Manage persistent disks independently of the sandboxes that attach them."""

    def __init__(
        self, *, client: TaritClient | None = None, base_url: str | None = None, api_key: str | None = None
    ) -> None:
        self.client, self._owns_client = Sandbox._open(client, base_url, api_key)

    @property
    def _http(self) -> httpx.Client:
        return self.client.raw.get_httpx_client()

    def create(
        self,
        name: str,
        *,
        size_bytes: int | None = None,
        provider: VolumeProvider = "local_block",
        id: UUID | str | None = None,
        source_volume_id: UUID | str | None = None,
        source_image: str | None = None,
        source_vm_id: UUID | str | None = None,
        snapshot: bool = False,
    ) -> Volume:
        """Create a blank disk, import an image, or copy a disk. Set snapshot=True for a read-only copy."""
        body = _volume_body(name, size_bytes, provider, id, source_volume_id, source_image, source_vm_id, snapshot)
        response = self._http.post("/v1/volumes", json=body, timeout=LIFECYCLE_TIMEOUT)
        return Volume.from_dict(_object("create volume", response, 201, 200))

    def rollback(self, volume_id: UUID | str, *, source_volume_id: UUID | str, expected_revision: int) -> Volume:
        """Replace a detached disk from a detached checkpoint, keeping the destination ID."""
        response = self._http.post(
            f"/v1/volumes/{UUID(str(volume_id))}/rollback",
            json={"source_volume_id": str(UUID(str(source_volume_id))), "expected_revision": expected_revision},
            timeout=LIFECYCLE_TIMEOUT,
        )
        return Volume.from_dict(_object("roll back volume", response))

    def get(self, volume_id: UUID | str) -> Volume:
        response = self._http.get(f"/v1/volumes/{UUID(str(volume_id))}")
        return Volume.from_dict(_object("get volume", response))

    def list(self) -> list[Volume]:
        return _volume_list(self._http.get("/v1/volumes"))

    def delete(self, volume_id: UUID | str) -> None:
        """Delete a detached volume and its data. A missing volume is already gone."""
        response = self._http.delete(f"/v1/volumes/{UUID(str(volume_id))}", timeout=LIFECYCLE_TIMEOUT)
        _empty("delete volume", response, 204, 404)

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


class Secrets:
    """The tenant's secrets for the egress proxy. Values are write-only.

    secrets = Secrets()
    secrets.put("openai", key, hosts=["api.openai.com"])
    with Sandbox.create(secrets=["openai"], egress=["api.openai.com:443"]) as sbx:
        sbx.run("curl -s https://api.openai.com/v1/models")
    """

    def __init__(
        self, *, client: TaritClient | None = None, base_url: str | None = None, api_key: str | None = None
    ) -> None:
        self.client, self._owns_client = Sandbox._open(client, base_url, api_key)

    @property
    def _http(self) -> httpx.Client:
        return self.client.raw.get_httpx_client()

    def put(
        self,
        name: str,
        value: str,
        *,
        hosts: Sequence[str],
        header: str | None = None,
        format: str | None = None,
    ) -> SecretInfo:
        """Store or replace a secret. It is sent only to ``hosts``, over HTTPS.

        Without ``header`` it goes in ``Authorization`` as ``Bearer <value>``. ``format`` places the
        value in the header, for example ``"token {value}"``.
        """
        response = self._http.put(_secret_path(name), json=_secret_body(value, hosts, header, format))
        return _secret(_object("put secret", response))

    def get(self, name: str) -> SecretInfo:
        return _secret(_object("get secret", self._http.get(_secret_path(name))))

    def list(self) -> list[SecretInfo]:
        body = _object("list secrets", self._http.get("/v1/secrets"))
        return [_secret(item) for item in body.get("secrets", [])]

    def delete(self, name: str) -> None:
        """Delete a secret. Sandboxes bound to it stop receiving it. A missing secret is not an error."""
        _empty("delete secret", self._http.delete(_secret_path(name)), 204, 404)

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


def follow_events(
    *,
    after: int | None = None,
    vm_id: UUID | str | None = None,
    client: TaritClient | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
) -> Generator[VmEvent, None, None]:
    """Yield the statuses the tenant's sandboxes take, in order, until the caller stops.

    Starts after ``after`` (an event's ``cursor``), or now when it is ``None``. Keep the last
    cursor to resume without missing anything. Raises :class:`EventsTruncated` if events were
    dropped by retention before they were read. Cursors belong to the node that served them;
    a request that reaches another node fails instead of reading a different feed.
    """
    opened, owned = Sandbox._open(client, base_url, api_key)
    vm = None if vm_id is None else UUID(str(vm_id))
    try:
        http = opened.raw.get_httpx_client()
        node: str | None = None
        while True:
            response = http.get("/v1/events", params=_event_params(after, vm, node), timeout=EVENT_WAIT + 30)
            events, after, node = _event_page(_object("read events", response))
            yield from events
    finally:
        if owned:
            opened.close()


# --- asyncio ---


class AsyncFiles:
    """Files inside one sandbox. Paths are absolute paths in the guest."""

    def __init__(self, sandbox: AsyncSandbox) -> None:
        self._sandbox = sandbox

    async def read(self, path: str, *, offset: int | None = None, length: int | None = None) -> bytes:
        response = await self._sandbox._request("GET", "/files", params=_read_params(path, offset, length))
        if response.status_code != 200:
            raise _fail("read file", response)
        return response.content

    async def read_text(self, path: str, *, encoding: str = "utf-8") -> str:
        return (await self.read(path)).decode(encoding)

    async def write(
        self,
        path: str,
        data: str | bytes | abc.AsyncIterator[bytes],
        *,
        mode: str | None = None,
        parents: bool = False,
        uid: int | None = None,
        gid: int | None = None,
    ) -> int:
        """Replace a file atomically. Returns the number of bytes written."""
        content = data.encode() if isinstance(data, str) else data
        response = await self._sandbox._request(
            "PUT",
            "/files",
            params=_write_params(path, mode, parents, uid, gid),
            content=content,
            headers={"Content-Type": "application/octet-stream"},
            timeout=LIFECYCLE_TIMEOUT,
        )
        return int(_object("write file", response)["bytes_written"])

    async def list(self, path: str) -> list[FileInfo]:
        body = _object("list directory", await self._sandbox._request("GET", "/files/list", params={"path": path}))
        return [_file_info(str(body.get("path", path)), entry) for entry in body["entries"]]

    async def stat(self, path: str) -> FileInfo:
        body = _object("stat file", await self._sandbox._request("GET", "/files/stat", params={"path": path}))
        return _file_info("", body, path=path)

    async def exists(self, path: str) -> bool:
        try:
            await self.stat(path)
        except TaritApiError as error:
            if error.status_code == 404:
                return False
            raise
        return True

    async def mkdir(self, path: str, *, parents: bool = True, mode: str | None = None) -> None:
        body: dict[str, Any] = {"path": path, "parents": parents}
        if mode is not None:
            body["mode"] = mode
        _empty("make directory", await self._sandbox._request("POST", "/files/mkdir", json=body))

    async def remove(self, path: str, *, recursive: bool = False) -> None:
        params: dict[str, Any] = {"path": path}
        if recursive:
            params["recursive"] = "true"
        _empty("remove file", await self._sandbox._request("DELETE", "/files", params=params))

    async def move(self, source: str, destination: str) -> None:
        response = await self._sandbox._request("POST", "/files/move", json={"from": source, "to": destination})
        _empty("move file", response)


class AsyncProcess:
    """A background command started with :meth:`AsyncSandbox.start`. See :class:`Process`."""

    def __init__(self, sandbox: AsyncSandbox, id: str, pid: int | None = None) -> None:
        self.sandbox = sandbox
        self.id = _process_id(id)
        self.pid = pid

    async def _request(self, method: str, suffix: str = "", **kwargs: Any) -> httpx.Response:
        return await self.sandbox._request(method, f"/exec/{self.id}{suffix}", **kwargs)

    async def _info(self, wait: float) -> ProcessInfo:
        response = await self._request("GET", params={"wait_ms": _wait_ms(wait)}, timeout=_poll_timeout(wait))
        info = _process_info(_object("get process", response))
        self.pid = info.pid
        return info

    async def info(self) -> ProcessInfo:
        return await self._info(0.0)

    async def wait(self, timeout: float | None = None) -> ProcessInfo:
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            left = PROCESS_POLL if deadline is None else min(PROCESS_POLL, deadline - time.monotonic())
            info = await self._info(max(left, 0.0))
            if not info.running:
                return info
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError(f"process {self.id} still running after {timeout} s")

    async def output(
        self,
        *,
        stdout_offset: int = 0,
        stderr_offset: int = 0,
        wait: float = 0.0,
        max_bytes: int | None = None,
    ) -> ProcessOutput:
        params = _output_params(stdout_offset, stderr_offset, wait, max_bytes)
        response = await self._request("GET", "/output", params=params, timeout=_poll_timeout(wait))
        return _process_output(_object("process output", response))

    async def logs(self, *, stdout_offset: int = 0, stderr_offset: int = 0) -> AsyncGenerator[Stdout | Stderr, None]:
        while True:
            chunk = await self.output(stdout_offset=stdout_offset, stderr_offset=stderr_offset, wait=PROCESS_POLL)
            if chunk.stdout:
                yield Stdout(chunk.stdout)
            if chunk.stderr:
                yield Stderr(chunk.stderr)
            stdout_offset, stderr_offset = chunk.stdout_next_offset, chunk.stderr_next_offset
            if chunk.complete:
                return

    async def kill(self, signal: int | str = "KILL") -> None:
        _empty("kill process", await self._request("POST", "/kill", json={"signal": signal}))

    async def remove(self) -> None:
        _empty("remove process", await self._request("DELETE", timeout=COMMAND_GRACE))

    def __repr__(self) -> str:
        return f"AsyncProcess({self.id!r}, pid={self.pid})"


class AsyncSandbox:
    """Asyncio variant of :class:`Sandbox`, with the same methods."""

    def __init__(
        self, vm_id: UUID | str, client: AsyncTaritClient, *, owns_client: bool = False, owns_vm: bool = False
    ) -> None:
        self.id = UUID(str(vm_id))
        self.client = client
        self.files = AsyncFiles(self)
        self._owns_client = owns_client
        self._owns_vm = owns_vm
        self._settings: tuple[str, str] | None = None

    @classmethod
    def _open(
        cls, client: AsyncTaritClient | None, base_url: str | None, api_key: str | None
    ) -> tuple[AsyncTaritClient, bool]:
        if client is not None:
            return client, False
        url, key = _settings(base_url, api_key)
        return AsyncTaritClient(url, key), True

    @classmethod
    async def create(
        cls,
        *,
        memory_mib: int | None = None,
        vcpus: int | None = None,
        image: str | None = None,
        idle_timeout: int | None = None,
        egress: Sequence[str] | None = None,
        secrets: Sequence[str] | None = None,
        egress_exit: str | None = None,
        env: Mapping[str, str] | None = None,
        labels: Mapping[str, str] | None = None,
        record: bool = False,
        warm_only: bool = False,
        volumes: Sequence[VolumeMount] | None = None,
        id: UUID | str | None = None,
        options: Mapping[str, Any] | None = None,
        client: AsyncTaritClient | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
    ) -> Self:
        opened, owned = cls._open(client, base_url, api_key)
        try:
            body = _create_body(
                memory_mib=memory_mib,
                vcpus=vcpus,
                image=image,
                idle_timeout=idle_timeout,
                egress=egress,
                secrets=secrets,
                egress_exit=egress_exit,
                env=env,
                labels=labels,
                record=record,
                warm_only=warm_only,
                vm_id=id,
                volumes=volumes,
                options=options,
            )
            http = opened.raw.get_async_httpx_client()
            created = _object(
                "create sandbox", await http.post("/v1/vms", json=body, timeout=LIFECYCLE_TIMEOUT), 201, 200
            )
        except BaseException:
            if owned:
                await opened.close()
            raise
        return cls(created["id"], opened, owns_client=owned, owns_vm=True)._configured(base_url, api_key)

    @classmethod
    async def find(
        cls,
        labels: Mapping[str, str] | None = None,
        *,
        client: AsyncTaritClient | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
    ) -> list[SandboxInfo]:
        opened, owned = cls._open(client, base_url, api_key)
        try:
            http = opened.raw.get_async_httpx_client()
            return _infos("find sandboxes", await http.get("/v1/vms", params=_label_params(labels)))
        finally:
            if owned:
                await opened.close()

    @classmethod
    async def connect(
        cls,
        vm_id: UUID | str,
        *,
        client: AsyncTaritClient | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
    ) -> Self:
        opened, owned = cls._open(client, base_url, api_key)
        sandbox = cls(vm_id, opened, owns_client=owned)._configured(base_url, api_key)
        try:
            await sandbox.info()
        except BaseException:
            await sandbox.close()
            raise
        return sandbox

    @classmethod
    async def restore(
        cls,
        checkpoint: Checkpoint | UUID | str,
        *,
        id: UUID | str | None = None,
        client: AsyncTaritClient | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
    ) -> Self:
        opened, owned = cls._open(client, base_url, api_key)
        try:
            body: dict[str, Any] = {"snapshot_id": _snapshot_id(checkpoint)}
            if id is not None:
                body["id"] = str(id)
            http = opened.raw.get_async_httpx_client()
            response = await http.post("/v1/restore", json=body, timeout=LIFECYCLE_TIMEOUT)
            record = _object("restore sandbox", response, 201, 200)
        except BaseException:
            if owned:
                await opened.close()
            raise
        return cls(record["id"], opened, owns_client=owned, owns_vm=True)._configured(base_url, api_key)

    def _configured(self, base_url: str | None, api_key: str | None) -> Self:
        if self._owns_client:
            self._settings = _settings(base_url, api_key)
        return self

    def _sibling(self, vm_id: UUID) -> Self:
        if self._settings is None:
            return type(self)(vm_id, self.client, owns_vm=True)
        child = type(self)(vm_id, AsyncTaritClient(*self._settings), owns_client=True, owns_vm=True)
        child._settings = self._settings
        return child

    @property
    def _http(self) -> httpx.AsyncClient:
        return self.client.raw.get_async_httpx_client()

    def _path(self, suffix: str = "") -> str:
        return f"/v1/vms/{self.id}{suffix}"

    async def _request(self, method: str, suffix: str, **kwargs: Any) -> httpx.Response:
        return await self._http.request(method, self._path(suffix), **kwargs)

    async def _lifecycle(self, operation: str, suffix: str, body: Mapping[str, Any] | None = None) -> dict[str, Any]:
        response = await self._request("POST", suffix, json=body, timeout=LIFECYCLE_TIMEOUT)
        return _object(operation, response, 200, 201)

    async def run(
        self,
        command: Command,
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        stdin: str | bytes | None = None,
        timeout: float | None = None,
        uid: int | None = None,
        gid: int | None = None,
        check: bool = False,
    ) -> CommandResult:
        body = _exec_body(command, env=env, cwd=cwd, stdin=stdin, timeout=timeout, uid=uid, gid=gid)
        response = await self._request("POST", "/exec", json=body, timeout=_command_timeout(timeout))
        return _checked(command, _command_result(_object("exec", response)), check)

    async def stream(
        self,
        command: Command,
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        stdin: str | bytes | None = None,
        timeout: float | None = None,
        uid: int | None = None,
        gid: int | None = None,
    ) -> AsyncGenerator[ExecEvent, None]:
        body = _exec_body(command, env=env, cwd=cwd, stdin=stdin, timeout=timeout, uid=uid, gid=gid)
        body["stream"] = True
        events = _EventStream()
        async with self._http.stream(
            "POST",
            self._path("/exec"),
            json=body,
            headers={"Accept": "text/event-stream"},
            timeout=_command_timeout(timeout),
        ) as response:
            if response.status_code != 200:
                await response.aread()
                raise _fail("exec", response)
            async for line in response.aiter_lines():
                event = events.feed(line)
                if event is not None:
                    yield event
                if events.finished:
                    return
        events.end()

    async def spawn(
        self,
        command: Command,
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        log_path: str | None = None,
        uid: int | None = None,
        gid: int | None = None,
    ) -> int:
        body = _exec_body(command, env=env, cwd=cwd, uid=uid, gid=gid)
        body["background"] = True
        if log_path is not None:
            body["log_path"] = log_path
        response = await self._request("POST", "/exec", json=body, timeout=COMMAND_GRACE)
        result = _command_result(_object("exec", response))
        if result.pid is None:
            raise TaritApiError("exec", 200, "the server did not report a process id")
        return result.pid

    async def start(
        self,
        command: Command,
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        log_path: str | None = None,
        uid: int | None = None,
        gid: int | None = None,
    ) -> AsyncProcess:
        body = _exec_body(command, env=env, cwd=cwd, uid=uid, gid=gid)
        body["background"] = True
        if log_path is not None:
            body["log_path"] = log_path
        response = await self._request("POST", "/exec", json=body, timeout=COMMAND_GRACE)
        exec_id, pid = _started_process(_object("exec", response))
        return AsyncProcess(self, exec_id, pid)

    def process(self, id: str) -> AsyncProcess:
        return AsyncProcess(self, id)

    async def processes(self) -> list[ProcessInfo]:
        body = _object("list processes", await self._request("GET", "/exec"))
        return [_process_info(item) for item in body.get("commands", [])]

    async def pty(self, *, shell: str | None = None, cols: int = 80, rows: int = 24) -> AsyncPtyConnection:
        return await self.client.open_pty(self.id, shell=shell, cols=cols, rows=rows)

    async def info(self) -> SandboxInfo:
        return _info(_object("get sandbox", await self._request("GET", "")))

    async def hibernate(self) -> SandboxInfo:
        return _info(await self._lifecycle("hibernate sandbox", "/hibernate"))

    async def resume(self) -> SandboxInfo:
        return _info(await self._lifecycle("resume sandbox", "/resume"))

    async def pause(self) -> SandboxInfo:
        return _info(await self._lifecycle("pause sandbox", "/pause"))

    async def idle(self) -> IdleStatus:
        return _idle(_object("get idle policy", await self._request("GET", "/idle-policy")))

    async def set_idle_timeout(self, seconds: int | None) -> IdleStatus:
        response = await self._request("PUT", "/idle-policy", json={"idle_timeout_secs": seconds})
        return _idle(_object("set idle policy", response))

    async def checkpoint(self, name: str | None = None) -> Checkpoint:
        body = {} if name is None else {"name": name}
        taken = await self._lifecycle("checkpoint sandbox", "/snapshot", body)
        return _checkpoint({"source_vm_id": str(self.id), **taken})

    async def checkpoints(self) -> list[Checkpoint]:
        return _checkpoints(_object("list checkpoints", await self._request("GET", "/snapshots")))

    async def head(self) -> Checkpoint | None:
        return next((item for item in await self.checkpoints() if item.is_head), None)

    async def rollback(self, checkpoint: Checkpoint | UUID | str) -> SandboxInfo:
        body = {"snapshot_id": _snapshot_id(checkpoint)}
        return _info(await self._lifecycle("roll back sandbox", "/rollback", body))

    async def delete_checkpoint(self, checkpoint: Checkpoint | UUID | str) -> None:
        response = await self._http.delete(f"/v1/snapshots/{_snapshot_id(checkpoint)}", timeout=LIFECYCLE_TIMEOUT)
        _empty("delete checkpoint", response, 204, 404)

    async def fork(self) -> Self:
        return (await self.fork_many(1))[0]

    async def fork_many(self, count: int, *, keep_checkpoint: bool = False) -> list[Self]:
        body = await self._lifecycle("fork sandbox", "/fork", _fork_body(count, keep_checkpoint))
        return [self._sibling(child.id) for child in _fork_children(body)]

    async def egress(self) -> Egress:
        return _egress(_object("get egress policy", await self._request("GET", "/egress-policy/resolved")))

    async def set_egress(self, allow: Sequence[str], *, allow_existing: bool = False) -> Egress:
        for attempt in range(EGRESS_UPDATE_ATTEMPTS):
            current = _object("get egress policy", await self._request("GET", "/egress-policy"))
            body = {
                "expected_revision": current["revision"],
                "allowlist": list(allow),
                "allow_existing": allow_existing,
            }
            response = await self._request("PUT", "/egress-policy", json=body, timeout=LIFECYCLE_TIMEOUT)
            if response.status_code != 409 or attempt == EGRESS_UPDATE_ATTEMPTS - 1:
                _object("set egress policy", response)
                break
        return await self.egress()

    async def set_recording(self, enabled: bool, *, pty_input: bool = False) -> None:
        body = {"enabled": enabled, "pty_input": pty_input}
        _object("set recording", await self._request("PUT", "/recording", json=body))

    async def recordings(self, *, kind: str | None = None) -> list[Recording]:
        response = await self._request("GET", "/recordings", params=_recording_params(kind))
        return [_recording(item) for item in _object("list recordings", response).get("recordings", [])]

    async def recording(self, recording: Recording | UUID | str) -> bytes:
        rid = recording.id if isinstance(recording, Recording) else recording
        return _content("read recording", await self._request("GET", f"/recordings/{rid}"))

    async def secrets(self) -> list[str]:
        return _names(_object("get secrets", await self._request("GET", "/secrets")))

    async def set_secrets(self, secrets: Sequence[str]) -> list[str]:
        response = await self._request("PUT", "/secrets", json={"secrets": list(secrets)}, timeout=LIFECYCLE_TIMEOUT)
        return _names(_object("set secrets", response))

    async def egress_exit(self) -> str | None:
        exit_name: str | None = _object("get egress exit", await self._request("GET", "/egress-exit"))["exit"]
        return exit_name

    async def set_egress_exit(self, exit_name: str | None) -> None:
        _object("set egress exit", await self._request("PUT", "/egress-exit", json={"exit": exit_name}))

    def events(self, *, after: int | None = None) -> AsyncGenerator[VmEvent, None]:
        return afollow_events(after=after, vm_id=self.id, client=self.client)

    async def env(self) -> dict[str, str]:
        return dict(_object("get env", await self._request("GET", "/env"))["env"])

    async def set_env(self, env: Mapping[str, str]) -> dict[str, str]:
        return dict(_object("set env", await self._request("PUT", "/env", json={"env": dict(env)}))["env"])

    async def labels(self) -> dict[str, str]:
        return dict(_object("get labels", await self._request("GET", "/labels"))["labels"])

    async def set_labels(self, labels: Mapping[str, str]) -> dict[str, str]:
        response = await self._request("PUT", "/labels", json={"labels": dict(labels)})
        return dict(_object("set labels", response)["labels"])

    async def delete(self, *, checkpoint: bool = False) -> Checkpoint | None:
        params = {"checkpoint": "true"} if checkpoint else None
        return _deleted(self.id, await self._request("DELETE", "", params=params, timeout=LIFECYCLE_TIMEOUT))

    async def close(self) -> None:
        if self._owns_client:
            await self.client.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_args: object) -> None:
        try:
            if self._owns_vm:
                await self.delete()
        finally:
            await self.close()

    def __repr__(self) -> str:
        return f"{type(self).__name__}({str(self.id)!r})"


class AsyncVolumes:
    """Manage persistent disks independently of the sandboxes that attach them."""

    def __init__(
        self, *, client: AsyncTaritClient | None = None, base_url: str | None = None, api_key: str | None = None
    ) -> None:
        self.client, self._owns_client = AsyncSandbox._open(client, base_url, api_key)

    @property
    def _http(self) -> httpx.AsyncClient:
        return self.client.raw.get_async_httpx_client()

    async def create(
        self,
        name: str,
        *,
        size_bytes: int | None = None,
        provider: VolumeProvider = "local_block",
        id: UUID | str | None = None,
        source_volume_id: UUID | str | None = None,
        source_image: str | None = None,
        source_vm_id: UUID | str | None = None,
        snapshot: bool = False,
    ) -> Volume:
        """Create a blank disk, import an image, or copy a disk. Set snapshot=True for a read-only copy."""
        body = _volume_body(name, size_bytes, provider, id, source_volume_id, source_image, source_vm_id, snapshot)
        response = await self._http.post("/v1/volumes", json=body, timeout=LIFECYCLE_TIMEOUT)
        return Volume.from_dict(_object("create volume", response, 201, 200))

    async def rollback(self, volume_id: UUID | str, *, source_volume_id: UUID | str, expected_revision: int) -> Volume:
        """Replace a detached disk from a detached checkpoint, keeping the destination ID."""
        response = await self._http.post(
            f"/v1/volumes/{UUID(str(volume_id))}/rollback",
            json={"source_volume_id": str(UUID(str(source_volume_id))), "expected_revision": expected_revision},
            timeout=LIFECYCLE_TIMEOUT,
        )
        return Volume.from_dict(_object("roll back volume", response))

    async def get(self, volume_id: UUID | str) -> Volume:
        response = await self._http.get(f"/v1/volumes/{UUID(str(volume_id))}")
        return Volume.from_dict(_object("get volume", response))

    async def list(self) -> list[Volume]:
        return _volume_list(await self._http.get("/v1/volumes"))

    async def delete(self, volume_id: UUID | str) -> None:
        """Delete a detached volume and its data. A missing volume is already gone."""
        response = await self._http.delete(f"/v1/volumes/{UUID(str(volume_id))}", timeout=LIFECYCLE_TIMEOUT)
        _empty("delete volume", response, 204, 404)

    async def close(self) -> None:
        if self._owns_client:
            await self.client.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self.close()


class AsyncSecrets:
    """Asyncio variant of :class:`Secrets`."""

    def __init__(
        self, *, client: AsyncTaritClient | None = None, base_url: str | None = None, api_key: str | None = None
    ) -> None:
        self.client, self._owns_client = AsyncSandbox._open(client, base_url, api_key)

    @property
    def _http(self) -> httpx.AsyncClient:
        return self.client.raw.get_async_httpx_client()

    async def put(
        self,
        name: str,
        value: str,
        *,
        hosts: Sequence[str],
        header: str | None = None,
        format: str | None = None,
    ) -> SecretInfo:
        response = await self._http.put(_secret_path(name), json=_secret_body(value, hosts, header, format))
        return _secret(_object("put secret", response))

    async def get(self, name: str) -> SecretInfo:
        return _secret(_object("get secret", await self._http.get(_secret_path(name))))

    async def list(self) -> list[SecretInfo]:
        body = _object("list secrets", await self._http.get("/v1/secrets"))
        return [_secret(item) for item in body.get("secrets", [])]

    async def delete(self, name: str) -> None:
        _empty("delete secret", await self._http.delete(_secret_path(name)), 204, 404)

    async def close(self) -> None:
        if self._owns_client:
            await self.client.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self.close()


async def afollow_events(
    *,
    after: int | None = None,
    vm_id: UUID | str | None = None,
    client: AsyncTaritClient | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
) -> AsyncGenerator[VmEvent, None]:
    """Asyncio variant of :func:`follow_events`."""
    opened, owned = AsyncSandbox._open(client, base_url, api_key)
    vm = None if vm_id is None else UUID(str(vm_id))
    try:
        http = opened.raw.get_async_httpx_client()
        node: str | None = None
        while True:
            response = await http.get("/v1/events", params=_event_params(after, vm, node), timeout=EVENT_WAIT + 30)
            events, after, node = _event_page(_object("read events", response))
            for event in events:
                yield event
    finally:
        if owned:
            await opened.close()
