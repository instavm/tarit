from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

T = TypeVar("T", bound="SnapshotVmBody")


@_attrs_define
class SnapshotVmBody:
    """
    Attributes:
        diff (bool | Unset): Accepted for compatibility. Every snapshot is standalone; capture pauses the guest only for
            pages changed since the snapshot it was restored from or last wrote, whenever the VMM can use that snapshot as a
            base. Default: False.
        name (str | Unset): A label for the snapshot, shown wherever it is listed. Names need not be unique. No control
            characters.
    """

    diff: bool | Unset = False
    name: str | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        diff = self.diff

        name = self.name

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update({})
        if diff is not UNSET:
            field_dict["diff"] = diff
        if name is not UNSET:
            field_dict["name"] = name

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        diff = d.pop("diff", UNSET)

        name = d.pop("name", UNSET)

        snapshot_vm_body = cls(
            diff=diff,
            name=name,
        )

        snapshot_vm_body.additional_properties = d
        return snapshot_vm_body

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
