from __future__ import annotations

import datetime
from collections.abc import Mapping
from typing import Any, TypeVar, cast

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..models.exec_info_status import ExecInfoStatus, check_exec_info_status

T = TypeVar("T", bound="ExecInfo")


@_attrs_define
class ExecInfo:
    """
    Attributes:
        exec_id (str):
        pid (int): Process id in the guest. The command leads its own process group, which has the same id.
        status (ExecInfoStatus): `lost` means the guest process that watched the command died without recording how it
            ended, for example at the hands of the guest's OOM killer.
        exit_code (int | None): Exit status, or 128 plus the signal number if a signal ended it. `null` until the
            command has exited.
        started_at (datetime.datetime): Start time by the guest's clock.
        ended_at (datetime.datetime | None):
        command (None | str): The command line, cut to 4096 bytes. `null` when the command was given as `argv`.
        argv (list[str] | None): The argument vector, as far as its first 4096 bytes go. `null` when the command was
            given as `command`.
        stdout_bytes (int): Bytes written to standard output so far, including bytes no longer kept.
        stderr_bytes (int):
    """

    exec_id: str
    pid: int
    status: ExecInfoStatus
    exit_code: int | None
    started_at: datetime.datetime
    ended_at: datetime.datetime | None
    command: None | str
    argv: list[str] | None
    stdout_bytes: int
    stderr_bytes: int
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        exec_id = self.exec_id

        pid = self.pid

        status: str = self.status

        exit_code: int | None
        exit_code = self.exit_code

        started_at = self.started_at.isoformat()

        ended_at: None | str
        if isinstance(self.ended_at, datetime.datetime):
            ended_at = self.ended_at.isoformat()
        else:
            ended_at = self.ended_at

        command: None | str
        command = self.command

        argv: list[str] | None
        if isinstance(self.argv, list):
            argv = self.argv

        else:
            argv = self.argv

        stdout_bytes = self.stdout_bytes

        stderr_bytes = self.stderr_bytes

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "exec_id": exec_id,
                "pid": pid,
                "status": status,
                "exit_code": exit_code,
                "started_at": started_at,
                "ended_at": ended_at,
                "command": command,
                "argv": argv,
                "stdout_bytes": stdout_bytes,
                "stderr_bytes": stderr_bytes,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        exec_id = d.pop("exec_id")

        pid = d.pop("pid")

        status = check_exec_info_status(d.pop("status"))

        def _parse_exit_code(data: object) -> int | None:
            if data is None:
                return data
            return cast(int | None, data)

        exit_code = _parse_exit_code(d.pop("exit_code"))

        started_at = datetime.datetime.fromisoformat(d.pop("started_at"))

        def _parse_ended_at(data: object) -> datetime.datetime | None:
            if data is None:
                return data
            try:
                if not isinstance(data, str):
                    raise TypeError()
                ended_at_type_0 = datetime.datetime.fromisoformat(data)

                return ended_at_type_0
            except (TypeError, ValueError, AttributeError, KeyError):
                pass
            return cast(datetime.datetime | None, data)

        ended_at = _parse_ended_at(d.pop("ended_at"))

        def _parse_command(data: object) -> None | str:
            if data is None:
                return data
            return cast(None | str, data)

        command = _parse_command(d.pop("command"))

        def _parse_argv(data: object) -> list[str] | None:
            if data is None:
                return data
            try:
                if not isinstance(data, list):
                    raise TypeError()
                argv_type_0 = cast(list[str], data)

                return argv_type_0
            except (TypeError, ValueError, AttributeError, KeyError):
                pass
            return cast(list[str] | None, data)

        argv = _parse_argv(d.pop("argv"))

        stdout_bytes = d.pop("stdout_bytes")

        stderr_bytes = d.pop("stderr_bytes")

        exec_info = cls(
            exec_id=exec_id,
            pid=pid,
            status=status,
            exit_code=exit_code,
            started_at=started_at,
            ended_at=ended_at,
            command=command,
            argv=argv,
            stdout_bytes=stdout_bytes,
            stderr_bytes=stderr_bytes,
        )

        exec_info.additional_properties = d
        return exec_info

    @property
    def additional_keys(self) -> list[str]:
        return list(self.additional_properties.keys())

    def __getitem__(self, key: str) -> Any:
        return self.additional_properties[key]

    def __setitem__(self, key: str, value: Any) -> None:
        self.additional_properties[key] = value

    def __delitem__(self, key: str) -> None:
        del self.additional_properties[key]

    def __contains__(self, key: str) -> bool:
        return key in self.additional_properties
