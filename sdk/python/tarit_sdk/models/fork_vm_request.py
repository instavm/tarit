from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar
from uuid import UUID

from attrs import define as _attrs_define

from ..types import UNSET, Unset

T = TypeVar("T", bound="ForkVmRequest")


@_attrs_define
class ForkVmRequest:
    """
    Attributes:
        id (UUID | Unset): Optional child VM id; generated when omitted. Ids of deleted VMs stay reserved for
            TARIT_STOPPED_VM_RETENTION_HOURS (24 by default). Names the child of a single fork, so it cannot be combined
            with `count` or `keep_snapshot`.
        count (int | Unset): How many children to create; one when omitted. They all start from one capture of the
            source, so they are identical at the moment they start.
        keep_snapshot (bool | Unset): Off when omitted. Keep the capture the children start from as a snapshot of the
            source. It is returned as `snapshot_id`, becomes the head of the source and of every child, and can be restored
            or rolled back to later.
    """

    id: UUID | Unset = UNSET
    count: int | Unset = UNSET
    keep_snapshot: bool | Unset = UNSET

    def to_dict(self) -> dict[str, Any]:
        id: str | Unset = UNSET
        if not isinstance(self.id, Unset):
            id = str(self.id)

        count = self.count

        keep_snapshot = self.keep_snapshot

        field_dict: dict[str, Any] = {}

        field_dict.update({})
        if id is not UNSET:
            field_dict["id"] = id
        if count is not UNSET:
            field_dict["count"] = count
        if keep_snapshot is not UNSET:
            field_dict["keep_snapshot"] = keep_snapshot

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        _id = d.pop("id", UNSET)
        id: UUID | Unset
        if isinstance(_id, Unset):
            id = UNSET
        else:
            id = UUID(_id)

        count = d.pop("count", UNSET)

        keep_snapshot = d.pop("keep_snapshot", UNSET)

        fork_vm_request = cls(
            id=id,
            count=count,
            keep_snapshot=keep_snapshot,
        )

        return fork_vm_request
