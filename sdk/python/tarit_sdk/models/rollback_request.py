from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar
from uuid import UUID

from attrs import define as _attrs_define

T = TypeVar("T", bound="RollbackRequest")


@_attrs_define
class RollbackRequest:
    """
    Attributes:
        snapshot_id (UUID): One of the snapshots listed by `GET /v1/vms/{id}/snapshots`.
    """

    snapshot_id: UUID

    def to_dict(self) -> dict[str, Any]:
        snapshot_id = str(self.snapshot_id)

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "snapshot_id": snapshot_id,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        snapshot_id = UUID(d.pop("snapshot_id"))

        rollback_request = cls(
            snapshot_id=snapshot_id,
        )

        return rollback_request
