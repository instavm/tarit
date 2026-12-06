from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, TypeVar

from attrs import define as _attrs_define
from attrs import field as _attrs_field

if TYPE_CHECKING:
    from ..models.exec_info import ExecInfo


T = TypeVar("T", bound="ExecOutput")


@_attrs_define
class ExecOutput:
    """
    Attributes:
        exec_ (ExecInfo):
        stdout (str): Standard output from `stdout_offset`, with bytes that are not UTF-8 replaced by U+FFFD. While the
            command runs, a character cut at the end is left for the next read.
        stderr (str):
        stdout_offset (int): Byte offset where `stdout` starts. Later than the offset asked for when those bytes were
            already dropped; each stream keeps its newest 1 MiB.
        stdout_next_offset (int): The `stdout_offset` to ask for next.
        stderr_offset (int):
        stderr_next_offset (int):
        complete (bool): The command has ended and this response reaches the end of both streams.
    """

    exec_: ExecInfo
    stdout: str
    stderr: str
    stdout_offset: int
    stdout_next_offset: int
    stderr_offset: int
    stderr_next_offset: int
    complete: bool
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        exec_ = self.exec_.to_dict()

        stdout = self.stdout

        stderr = self.stderr

        stdout_offset = self.stdout_offset

        stdout_next_offset = self.stdout_next_offset

        stderr_offset = self.stderr_offset

        stderr_next_offset = self.stderr_next_offset

        complete = self.complete

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "exec": exec_,
                "stdout": stdout,
                "stderr": stderr,
                "stdout_offset": stdout_offset,
                "stdout_next_offset": stdout_next_offset,
                "stderr_offset": stderr_offset,
                "stderr_next_offset": stderr_next_offset,
                "complete": complete,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.exec_info import ExecInfo  # noqa: PLC0415

        d = dict(src_dict)
        exec_ = ExecInfo.from_dict(d.pop("exec"))

        stdout = d.pop("stdout")

        stderr = d.pop("stderr")

        stdout_offset = d.pop("stdout_offset")

        stdout_next_offset = d.pop("stdout_next_offset")

        stderr_offset = d.pop("stderr_offset")

        stderr_next_offset = d.pop("stderr_next_offset")

        complete = d.pop("complete")

        exec_output = cls(
            exec_=exec_,
            stdout=stdout,
            stderr=stderr,
            stdout_offset=stdout_offset,
            stdout_next_offset=stdout_next_offset,
            stderr_offset=stderr_offset,
            stderr_next_offset=stderr_next_offset,
            complete=complete,
        )

        exec_output.additional_properties = d
        return exec_output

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
