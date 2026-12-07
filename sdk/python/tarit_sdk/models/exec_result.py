from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, cast

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

T = TypeVar("T", bound="ExecResult")


@_attrs_define
class ExecResult:
    """
    Attributes:
        exit_code (int | None): The command's exit status, or 128 plus the signal number if a signal ended it. `null`
            when the command timed out or was started in the background.
        stdout (str): Standard output, with bytes that are not UTF-8 replaced by U+FFFD. At most 4 MiB; see
            `stdout_truncated`.
        stderr (str):
        stdout_truncated (bool): The command wrote more than 4 MiB to standard output and the rest was dropped. Stream
            the request, or redirect to a file and read that, to get all of it.
        stderr_truncated (bool):
        duration_ms (int):
        pid (int | None): Process id of the command in the guest. It leads its own process group.
        timed_out (bool): The command ran past `timeout_ms` and was killed. Output it produced before that is still
            returned.
        exec_id (None | str | Unset): Id of a background command, for `/v1/vms/{id}/exec/{exec_id}`. `null` for a
            command that ran to completion, and for a background command in a VM whose guest agent predates tracked
            commands.
    """

    exit_code: int | None
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    duration_ms: int
    pid: int | None
    timed_out: bool
    exec_id: None | str | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        exit_code: int | None
        exit_code = self.exit_code

        stdout = self.stdout

        stderr = self.stderr

        stdout_truncated = self.stdout_truncated

        stderr_truncated = self.stderr_truncated

        duration_ms = self.duration_ms

        pid: int | None
        pid = self.pid

        timed_out = self.timed_out

        exec_id: None | str | Unset
        if isinstance(self.exec_id, Unset):
            exec_id = UNSET
        else:
            exec_id = self.exec_id

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "exit_code": exit_code,
                "stdout": stdout,
                "stderr": stderr,
                "stdout_truncated": stdout_truncated,
                "stderr_truncated": stderr_truncated,
                "duration_ms": duration_ms,
                "pid": pid,
                "timed_out": timed_out,
            }
        )
        if exec_id is not UNSET:
            field_dict["exec_id"] = exec_id

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)

        def _parse_exit_code(data: object) -> int | None:
            if data is None:
                return data
            return cast(int | None, data)

        exit_code = _parse_exit_code(d.pop("exit_code"))

        stdout = d.pop("stdout")

        stderr = d.pop("stderr")

        stdout_truncated = d.pop("stdout_truncated")

        stderr_truncated = d.pop("stderr_truncated")

        duration_ms = d.pop("duration_ms")

        def _parse_pid(data: object) -> int | None:
            if data is None:
                return data
            return cast(int | None, data)

        pid = _parse_pid(d.pop("pid"))

        timed_out = d.pop("timed_out")

        def _parse_exec_id(data: object) -> None | str | Unset:
            if data is None:
                return data
            if isinstance(data, Unset):
                return data
            return cast(None | str | Unset, data)

        exec_id = _parse_exec_id(d.pop("exec_id", UNSET))

        exec_result = cls(
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            stdout_truncated=stdout_truncated,
            stderr_truncated=stderr_truncated,
            duration_ms=duration_ms,
            pid=pid,
            timed_out=timed_out,
            exec_id=exec_id,
        )

        exec_result.additional_properties = d
        return exec_result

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
