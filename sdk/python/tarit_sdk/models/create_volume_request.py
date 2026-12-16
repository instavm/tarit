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
        size_bytes (int | Unset): Required for a blank volume. Defaults to the source size for copies. Local block
            volumes are limited to 1 TiB. The NFS limit is set by TARIT_SHARED_BLOCK_MAX_BYTES (1 TiB by default).
        id (UUID | Unset): Optional client-selected identity for idempotent replay.
        provider (CreateVolumeRequestProvider | Unset):  Default: 'local_block'.
        source_volume_id (UUID | Unset): Clone a same-tenant volume on the same provider. Fleet requests follow the disk
            owner. The source must be detached unless source_vm_id identifies its paused VM.
            A supplied size must match. Clone the result again before boot to keep a recovery point.
        snapshot (bool | Unset): With source_volume_id, make a read-only recovery volume. Defaults to false. It can be
            cloned, read or
            deleted. It cannot be attached for writing or used as a rollback destination.
        source_image (str | Unset): Initialize a boot disk from an admitted operator image reference or "@default" for
            the
            configured root filesystem. Mutually exclusive with source_volume_id. If specified,
            size_bytes must match the image. Signed-image-only nodes refuse "@default".
        source_vm_id (UUID | Unset): With source_volume_id, take a disk-only checkpoint of this paused VM's attached
            volume
            through any fleet node. The VM stays paused. Sync in the guest before pausing for application
            consistency. Repeat for each disk before resuming. The result is an independent volume.
    """

    name: str
    size_bytes: int | Unset = UNSET
    id: UUID | Unset = UNSET
    provider: CreateVolumeRequestProvider | Unset = "local_block"
    source_volume_id: UUID | Unset = UNSET
    snapshot: bool | Unset = UNSET
    source_image: str | Unset = UNSET
    source_vm_id: UUID | Unset = UNSET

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

        snapshot = self.snapshot

        source_image = self.source_image

        source_vm_id: str | Unset = UNSET
        if not isinstance(self.source_vm_id, Unset):
            source_vm_id = str(self.source_vm_id)

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "name": name,
            }
        )
        if size_bytes is not UNSET:
            field_dict["size_bytes"] = size_bytes
        if id is not UNSET:
            field_dict["id"] = id
        if provider is not UNSET:
            field_dict["provider"] = provider
        if source_volume_id is not UNSET:
            field_dict["source_volume_id"] = source_volume_id
        if snapshot is not UNSET:
            field_dict["snapshot"] = snapshot
        if source_image is not UNSET:
            field_dict["source_image"] = source_image
        if source_vm_id is not UNSET:
            field_dict["source_vm_id"] = source_vm_id

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        name = d.pop("name")

        size_bytes = d.pop("size_bytes", UNSET)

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

        snapshot = d.pop("snapshot", UNSET)

        source_image = d.pop("source_image", UNSET)

        _source_vm_id = d.pop("source_vm_id", UNSET)
        source_vm_id: UUID | Unset
        if isinstance(_source_vm_id, Unset):
            source_vm_id = UNSET
        else:
            source_vm_id = UUID(_source_vm_id)

        create_volume_request = cls(
            name=name,
            size_bytes=size_bytes,
            id=id,
            provider=provider,
            source_volume_id=source_volume_id,
            snapshot=snapshot,
            source_image=source_image,
            source_vm_id=source_vm_id,
        )

        return create_volume_request
