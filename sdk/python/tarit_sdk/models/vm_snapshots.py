from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, TypeVar
from uuid import UUID

from attrs import define as _attrs_define

from ..types import UNSET, Unset

if TYPE_CHECKING:
    from ..models.snapshot import Snapshot


T = TypeVar("T", bound="VmSnapshots")


@_attrs_define
class VmSnapshots:
    """
    Attributes:
        vm_id (UUID):
        snapshots (list[Snapshot]): Every snapshot the VM can be rolled back to, newest first.
        head_snapshot_id (UUID | Unset): The snapshot the VM currently descends from. The next snapshot of the VM gets
            this one as its parent.
    """

    vm_id: UUID
    snapshots: list[Snapshot]
    head_snapshot_id: UUID | Unset = UNSET

    def to_dict(self) -> dict[str, Any]:
        vm_id = str(self.vm_id)

        snapshots = []
        for snapshots_item_data in self.snapshots:
            snapshots_item = snapshots_item_data.to_dict()
            snapshots.append(snapshots_item)

        head_snapshot_id: str | Unset = UNSET
        if not isinstance(self.head_snapshot_id, Unset):
            head_snapshot_id = str(self.head_snapshot_id)

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "vm_id": vm_id,
                "snapshots": snapshots,
            }
        )
        if head_snapshot_id is not UNSET:
            field_dict["head_snapshot_id"] = head_snapshot_id

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.snapshot import Snapshot  # noqa: PLC0415

        d = dict(src_dict)
        vm_id = UUID(d.pop("vm_id"))

        snapshots = []
        _snapshots = d.pop("snapshots")
        for snapshots_item_data in _snapshots:
            snapshots_item = Snapshot.from_dict(snapshots_item_data)

            snapshots.append(snapshots_item)

        _head_snapshot_id = d.pop("head_snapshot_id", UNSET)
        head_snapshot_id: UUID | Unset
        if isinstance(_head_snapshot_id, Unset):
            head_snapshot_id = UNSET
        else:
            head_snapshot_id = UUID(_head_snapshot_id)

        vm_snapshots = cls(
            vm_id=vm_id,
            snapshots=snapshots,
            head_snapshot_id=head_snapshot_id,
        )

        return vm_snapshots
