from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar
from uuid import UUID

from attrs import define as _attrs_define

from ..models.create_volume_request_provider import CreateVolumeRequestProvider, check_create_volume_request_provider
from ..types import UNSET, Unset

T = TypeVar("T", bound="CreateVolumeRequest")


@_attrs_define
class CreateVolumeRequest:
    """
    Attributes:
        name (str):
        size_bytes (int): Local block volumes are limited to 1 TiB. The NFS limit is set by TARIT_SHARED_BLOCK_MAX_BYTES
            (1 TiB by default).
        id (UUID | Unset): Optional client-selected identity for idempotent replay.
        provider (CreateVolumeRequestProvider | Unset):  Default: 'local_block'.
        source_volume_id (UUID | Unset): Start as a copy of this volume of the same tenant and provider, for a provider
            whose
            `clones` capability is true. `size_bytes` must be the source's size. The source must be
            `available` with no VM attached; for the whole copy it is `copying`, which no VM can attach
            and no request can delete, so the copy is of one instant. Refused with `409` while it is
            attached or being copied. A `local_block` source is copied by the host that holds it;
            another host answers `409`. Retrying with the same `id` is safe: concurrent copies into one
            volume publish one complete copy.
    """

    name: str
    size_bytes: int
    id: UUID | Unset = UNSET
    provider: CreateVolumeRequestProvider | Unset = "local_block"
    source_volume_id: UUID | Unset = UNSET

    def to_dict(self) -> dict[str, Any]:
        name = self.name

        size_bytes = self.size_bytes

        id: str | Unset = UNSET
        if not isinstance(self.id, Unset):
            id = str(self.id)

        provider: str | Unset = UNSET
        if not isinstance(self.provider, Unset):
            provider = self.provider

        source_volume_id: str | Unset = UNSET
        if not isinstance(self.source_volume_id, Unset):
            source_volume_id = str(self.source_volume_id)

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "name": name,
                "size_bytes": size_bytes,
            }
        )
        if id is not UNSET:
            field_dict["id"] = id
        if provider is not UNSET:
            field_dict["provider"] = provider
        if source_volume_id is not UNSET:
            field_dict["source_volume_id"] = source_volume_id

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        name = d.pop("name")

        size_bytes = d.pop("size_bytes")

        _id = d.pop("id", UNSET)
        id: UUID | Unset
        if isinstance(_id, Unset):
            id = UNSET
        else:
            id = UUID(_id)

        _provider = d.pop("provider", UNSET)
        provider: CreateVolumeRequestProvider | Unset
        if isinstance(_provider, Unset):
            provider = UNSET
        else:
            provider = check_create_volume_request_provider(_provider)

        _source_volume_id = d.pop("source_volume_id", UNSET)
        source_volume_id: UUID | Unset
        if isinstance(_source_volume_id, Unset):
            source_volume_id = UNSET
        else:
            source_volume_id = UUID(_source_volume_id)

        create_volume_request = cls(
            name=name,
            size_bytes=size_bytes,
            id=id,
            provider=provider,
            source_volume_id=source_volume_id,
        )

        return create_volume_request
