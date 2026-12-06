from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, cast

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..models.exec_kill_request_signal_type_1 import ExecKillRequestSignalType1, check_exec_kill_request_signal_type_1
from ..types import UNSET, Unset

T = TypeVar("T", bound="ExecKillRequest")


@_attrs_define
class ExecKillRequest:
    """
    Attributes:
        signal (ExecKillRequestSignalType1 | int | Unset): Signal to send to the command's process group, as a number or
            a name such as `TERM`. Defaults to `KILL`.
    """

    signal: ExecKillRequestSignalType1 | int | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        signal: int | str | Unset
        if isinstance(self.signal, Unset):
            signal = UNSET
        elif isinstance(self.signal, str):
            signal = self.signal
        else:
            signal = self.signal

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update({})
        if signal is not UNSET:
            field_dict["signal"] = signal

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)

        def _parse_signal(data: object) -> ExecKillRequestSignalType1 | int | Unset:
            if isinstance(data, Unset):
                return data
            try:
                if not isinstance(data, str):
                    raise TypeError()
                signal_type_1 = check_exec_kill_request_signal_type_1(data)

                return signal_type_1
            except (TypeError, ValueError, AttributeError, KeyError):
                pass
            return cast(ExecKillRequestSignalType1 | int | Unset, data)

        signal = _parse_signal(d.pop("signal", UNSET))

        exec_kill_request = cls(
            signal=signal,
        )

        exec_kill_request.additional_properties = d
        return exec_kill_request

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
