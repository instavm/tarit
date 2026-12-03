from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, cast

from attrs import define as _attrs_define

from ..types import UNSET, Unset

T = TypeVar("T", bound="IdlePolicyRequest")


@_attrs_define
class IdlePolicyRequest:
    """
    Attributes:
        idle_timeout_secs (int | None | Unset): Seconds without use after which the VM is hibernated. `null` or absent
            turns idle hibernation off.
    """

    idle_timeout_secs: int | None | Unset = UNSET

    def to_dict(self) -> dict[str, Any]:
        idle_timeout_secs: int | None | Unset
        if isinstance(self.idle_timeout_secs, Unset):
            idle_timeout_secs = UNSET
        else:
            idle_timeout_secs = self.idle_timeout_secs

        field_dict: dict[str, Any] = {}

        field_dict.update({})
        if idle_timeout_secs is not UNSET:
            field_dict["idle_timeout_secs"] = idle_timeout_secs

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)

        def _parse_idle_timeout_secs(data: object) -> int | None | Unset:
            if data is None:
                return data
            if isinstance(data, Unset):
                return data
            return cast(int | None | Unset, data)

        idle_timeout_secs = _parse_idle_timeout_secs(d.pop("idle_timeout_secs", UNSET))

        idle_policy_request = cls(
            idle_timeout_secs=idle_timeout_secs,
        )

        return idle_policy_request
