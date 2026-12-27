from __future__ import annotations

import datetime
from collections.abc import Mapping
from typing import Any, TypeVar
from uuid import UUID

from attrs import define as _attrs_define

from ..types import UNSET, Unset

T = TypeVar("T", bound="Snapshot")


@_attrs_define
class Snapshot:
    """
    Attributes:
        snapshot_id (UUID):
        source_vm_id (UUID):
        created_at (datetime.datetime):
        size_bytes (int | Unset): The length of the snapshot's files. They can be sparse and then take less space than
            this; see `allocated_bytes`.
        memory_mib (int | Unset):
        vcpus (int | Unset):
        parent_snapshot_id (UUID | Unset): The snapshot the source VM descended from when this one was taken (the one it
            was last restored from, rolled back to, or snapshotted at). When that snapshot has been deleted this is its
            nearest surviving ancestor. Absent for the first snapshot of a VM that was not restored from one.
        name (str | Unset): The label given when the snapshot was taken.
        allocated_bytes (int | Unset): The space the snapshot's files take on disk, measured once when the snapshot was
            complete. Blocks shared with other files, such as reflinked copies on XFS or btrfs, count in full for each file,
            so the sum over several snapshots can be more than the disk space they use together. Absent for snapshots taken
            before this field existed, and when the file system does not report it.
    """

    snapshot_id: UUID
    source_vm_id: UUID
    created_at: datetime.datetime
    size_bytes: int | Unset = UNSET
    memory_mib: int | Unset = UNSET
    vcpus: int | Unset = UNSET
    parent_snapshot_id: UUID | Unset = UNSET
    name: str | Unset = UNSET
    allocated_bytes: int | Unset = UNSET

    def to_dict(self) -> dict[str, Any]:
        snapshot_id = str(self.snapshot_id)

        source_vm_id = str(self.source_vm_id)

        created_at = self.created_at.isoformat()

        size_bytes = self.size_bytes

        memory_mib = self.memory_mib

        vcpus = self.vcpus

        parent_snapshot_id: str | Unset = UNSET
        if not isinstance(self.parent_snapshot_id, Unset):
            parent_snapshot_id = str(self.parent_snapshot_id)

        name = self.name

        allocated_bytes = self.allocated_bytes

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "snapshot_id": snapshot_id,
                "source_vm_id": source_vm_id,
                "created_at": created_at,
            }
        )
        if size_bytes is not UNSET:
            field_dict["size_bytes"] = size_bytes
        if memory_mib is not UNSET:
            field_dict["memory_mib"] = memory_mib
        if vcpus is not UNSET:
            field_dict["vcpus"] = vcpus
        if parent_snapshot_id is not UNSET:
            field_dict["parent_snapshot_id"] = parent_snapshot_id
        if name is not UNSET:
            field_dict["name"] = name
        if allocated_bytes is not UNSET:
            field_dict["allocated_bytes"] = allocated_bytes

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        snapshot_id = UUID(d.pop("snapshot_id"))

        source_vm_id = UUID(d.pop("source_vm_id"))

        created_at = datetime.datetime.fromisoformat(d.pop("created_at"))

        size_bytes = d.pop("size_bytes", UNSET)

        memory_mib = d.pop("memory_mib", UNSET)

        vcpus = d.pop("vcpus", UNSET)

        _parent_snapshot_id = d.pop("parent_snapshot_id", UNSET)
        parent_snapshot_id: UUID | Unset
        if isinstance(_parent_snapshot_id, Unset):
            parent_snapshot_id = UNSET
        else:
            parent_snapshot_id = UUID(_parent_snapshot_id)

        name = d.pop("name", UNSET)

        allocated_bytes = d.pop("allocated_bytes", UNSET)

        snapshot = cls(
            snapshot_id=snapshot_id,
            source_vm_id=source_vm_id,
            created_at=created_at,
            size_bytes=size_bytes,
            memory_mib=memory_mib,
            vcpus=vcpus,
            parent_snapshot_id=parent_snapshot_id,
            name=name,
            allocated_bytes=allocated_bytes,
        )

        return snapshot
