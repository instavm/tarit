from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar
from uuid import UUID

from attrs import define as _attrs_define

T = TypeVar("T", bound="RollbackVolumeRequest")


@_attrs_define
class RollbackVolumeRequest:
    """
    Attributes:
        source_volume_id (UUID):
        expected_revision (int): Current revision of the destination, from getVolume. A replay with an old revision is
            refused.
    """

    source_volume_id: UUID
    expected_revision: int

    def to_dict(self) -> dict[str, Any]:
        source_volume_id = str(self.source_volume_id)

        expected_revision = self.expected_revision

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "source_volume_id": source_volume_id,
                "expected_revision": expected_revision,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        source_volume_id = UUID(d.pop("source_volume_id"))

        expected_revision = d.pop("expected_revision")

        rollback_volume_request = cls(
            source_volume_id=source_volume_id,
            expected_revision=expected_revision,
        )

        return rollback_volume_request
