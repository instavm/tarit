from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, cast
from uuid import UUID

from attrs import define as _attrs_define
from attrs import field as _attrs_field

T = TypeVar("T", bound="IdlePolicy")


@_attrs_define
class IdlePolicy:
    """
    Attributes:
        vm_id (UUID):
        idle_timeout_secs (int | None): Seconds without use after which the VM is hibernated. `null` when it is never
            hibernated for being idle.
        in_use (bool): A command, file transfer, PTY, SSH session or share request is open on the VM right now.
        idle_secs (int | None): Seconds since the VM was last used. `null` while it is in use or not running.
    """

    vm_id: UUID
    idle_timeout_secs: int | None
    in_use: bool
    idle_secs: int | None
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        vm_id = str(self.vm_id)

        idle_timeout_secs: int | None
        idle_timeout_secs = self.idle_timeout_secs

        in_use = self.in_use

        idle_secs: int | None
        idle_secs = self.idle_secs

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "vm_id": vm_id,
                "idle_timeout_secs": idle_timeout_secs,
                "in_use": in_use,
                "idle_secs": idle_secs,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        vm_id = UUID(d.pop("vm_id"))

        def _parse_idle_timeout_secs(data: object) -> int | None:
            if data is None:
                return data
            return cast(int | None, data)

        idle_timeout_secs = _parse_idle_timeout_secs(d.pop("idle_timeout_secs"))

        in_use = d.pop("in_use")

        def _parse_idle_secs(data: object) -> int | None:
            if data is None:
                return data
            return cast(int | None, data)

        idle_secs = _parse_idle_secs(d.pop("idle_secs"))

        idle_policy = cls(
            vm_id=vm_id,
            idle_timeout_secs=idle_timeout_secs,
            in_use=in_use,
            idle_secs=idle_secs,
        )

        idle_policy.additional_properties = d
        return idle_policy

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
