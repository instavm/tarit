from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar
from uuid import UUID

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

T = TypeVar("T", bound="SnapshotVmResponse200")


@_attrs_define
class SnapshotVmResponse200:
    """
    Attributes:
        snapshot_id (UUID):
        parent_snapshot_id (UUID | Unset): The snapshot the VM descended from when this one was taken. Absent for the
            first snapshot of a VM that was not restored from one.
        name (str | Unset):
    """

    snapshot_id: UUID
    parent_snapshot_id: UUID | Unset = UNSET
    name: str | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        snapshot_id = str(self.snapshot_id)

        parent_snapshot_id: str | Unset = UNSET
        if not isinstance(self.parent_snapshot_id, Unset):
            parent_snapshot_id = str(self.parent_snapshot_id)

        name = self.name

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "snapshot_id": snapshot_id,
            }
        )
        if parent_snapshot_id is not UNSET:
            field_dict["parent_snapshot_id"] = parent_snapshot_id
        if name is not UNSET:
            field_dict["name"] = name

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        snapshot_id = UUID(d.pop("snapshot_id"))

        _parent_snapshot_id = d.pop("parent_snapshot_id", UNSET)
        parent_snapshot_id: UUID | Unset
        if isinstance(_parent_snapshot_id, Unset):
            parent_snapshot_id = UNSET
        else:
            parent_snapshot_id = UUID(_parent_snapshot_id)

        name = d.pop("name", UNSET)

        snapshot_vm_response_200 = cls(
            snapshot_id=snapshot_id,
            parent_snapshot_id=parent_snapshot_id,
            name=name,
        )

        snapshot_vm_response_200.additional_properties = d
        return snapshot_vm_response_200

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
