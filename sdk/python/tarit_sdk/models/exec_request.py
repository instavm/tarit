from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, TypeVar, cast

from attrs import define as _attrs_define

from ..types import UNSET, Unset

if TYPE_CHECKING:
    from ..models.exec_request_env import ExecRequestEnv


T = TypeVar("T", bound="ExecRequest")


@_attrs_define
class ExecRequest:
    """A command to run in a VM. Give exactly one of `command` and `argv`.

    Attributes:
        command (str | Unset): A shell command line, run with `sh -c`.
        argv (list[str] | Unset): An exact argument vector, run without a shell. `argv[0]` is looked up in `PATH`.
        env (ExecRequestEnv | Unset): Environment variables added to the command's environment.
        cwd (str | Unset): Absolute working directory. The command fails to start with 404 if it does not exist.
        stdin (str | Unset): Text written to the command's standard input, which is then closed. Without `stdin` or
            `stdin_base64` standard input is `/dev/null`.
        stdin_base64 (str | Unset): Standard input as base64, for bytes that are not text. Not with `stdin`.
        timeout_ms (int | Unset): Time the command may run before its whole process group is killed. A buffered request
            also rejects values above the server's API request deadline (`TARIT_API_REQUEST_TIMEOUT_MS`, default 180000); a
            streamed or background request does not. Default: 30000.
        uid (int | Unset): Numeric user id to run as. Defaults to the agent's user, root.
        gid (int | Unset): Numeric group id to run as.
        background (bool | Unset): Start the command and return once it is running, without waiting for it. It keeps
            running after the request ends and is not subject to `timeout_ms`. Takes no standard input and cannot be
            streamed.

            The response carries an `exec_id`. Use it with `/v1/vms/{id}/exec/{exec_id}` to wait for the command, read its
            exit code and output, signal it or remove it. The guest keeps that record, so it is still there after the VM
            hibernates and wakes, and a fork of the VM gets a copy.
             Default: False.
        log_path (str | Unset): Absolute path a background command's output is also appended to. Only with `background`.
        stream (bool | Unset): Send output as server-sent events while the command runs. `Accept: text/event-stream`
            selects the same. Default: False.
    """

    command: str | Unset = UNSET
    argv: list[str] | Unset = UNSET
    env: ExecRequestEnv | Unset = UNSET
    cwd: str | Unset = UNSET
    stdin: str | Unset = UNSET
    stdin_base64: str | Unset = UNSET
    timeout_ms: int | Unset = 30000
    uid: int | Unset = UNSET
    gid: int | Unset = UNSET
    background: bool | Unset = False
    log_path: str | Unset = UNSET
    stream: bool | Unset = False

    def to_dict(self) -> dict[str, Any]:
        command = self.command

        argv: list[str] | Unset = UNSET
        if not isinstance(self.argv, Unset):
            argv = self.argv

        env: dict[str, Any] | Unset = UNSET
        if not isinstance(self.env, Unset):
            env = self.env.to_dict()

        cwd = self.cwd

        stdin = self.stdin

        stdin_base64 = self.stdin_base64

        timeout_ms = self.timeout_ms

        uid = self.uid

        gid = self.gid

        background = self.background

        log_path = self.log_path

        stream = self.stream

        field_dict: dict[str, Any] = {}

        field_dict.update({})
        if command is not UNSET:
            field_dict["command"] = command
        if argv is not UNSET:
            field_dict["argv"] = argv
        if env is not UNSET:
            field_dict["env"] = env
        if cwd is not UNSET:
            field_dict["cwd"] = cwd
        if stdin is not UNSET:
            field_dict["stdin"] = stdin
        if stdin_base64 is not UNSET:
            field_dict["stdin_base64"] = stdin_base64
        if timeout_ms is not UNSET:
            field_dict["timeout_ms"] = timeout_ms
        if uid is not UNSET:
            field_dict["uid"] = uid
        if gid is not UNSET:
            field_dict["gid"] = gid
        if background is not UNSET:
            field_dict["background"] = background
        if log_path is not UNSET:
            field_dict["log_path"] = log_path
        if stream is not UNSET:
            field_dict["stream"] = stream

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.exec_request_env import ExecRequestEnv  # noqa: PLC0415

        d = dict(src_dict)
        command = d.pop("command", UNSET)

        argv = cast(list[str], d.pop("argv", UNSET))

        _env = d.pop("env", UNSET)
        env: ExecRequestEnv | Unset
        if isinstance(_env, Unset):
            env = UNSET
        else:
            env = ExecRequestEnv.from_dict(_env)

        cwd = d.pop("cwd", UNSET)

        stdin = d.pop("stdin", UNSET)

        stdin_base64 = d.pop("stdin_base64", UNSET)

        timeout_ms = d.pop("timeout_ms", UNSET)

        uid = d.pop("uid", UNSET)

        gid = d.pop("gid", UNSET)

        background = d.pop("background", UNSET)

        log_path = d.pop("log_path", UNSET)

        stream = d.pop("stream", UNSET)

        exec_request = cls(
            command=command,
            argv=argv,
            env=env,
            cwd=cwd,
            stdin=stdin,
            stdin_base64=stdin_base64,
            timeout_ms=timeout_ms,
            uid=uid,
            gid=gid,
            background=background,
            log_path=log_path,
            stream=stream,
        )

        return exec_request
