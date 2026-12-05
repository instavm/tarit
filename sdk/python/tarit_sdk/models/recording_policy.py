from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar

from attrs import define as _attrs_define

from ..types import UNSET, Unset

T = TypeVar("T", bound="RecordingPolicy")


@_attrs_define
class RecordingPolicy:
    """
    Attributes:
        enabled (bool):
        pty_input (bool | Unset): Record what is typed into PTY and SSH sessions too. Off unless asked for: input
            includes
            what is typed while the terminal does not echo, such as passwords. Needs `enabled`.
             Default: False.
    """

    enabled: bool
    pty_input: bool | Unset = False

    def to_dict(self) -> dict[str, Any]:
        enabled = self.enabled

        pty_input = self.pty_input

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "enabled": enabled,
            }
        )
        if pty_input is not UNSET:
            field_dict["pty_input"] = pty_input

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        enabled = d.pop("enabled")

        pty_input = d.pop("pty_input", UNSET)

        recording_policy = cls(
            enabled=enabled,
            pty_input=pty_input,
        )

        return recording_policy
