from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar
from uuid import UUID

from attrs import define as _attrs_define

from ..models.vm_volume_attachment_request_format import (
    VmVolumeAttachmentRequestFormat,
    check_vm_volume_attachment_request_format,
)
from ..models.vm_volume_attachment_request_mode import (
    VmVolumeAttachmentRequestMode,
    check_vm_volume_attachment_request_mode,
)
from ..types import UNSET, Unset

T = TypeVar("T", bound="VmVolumeAttachmentRequest")


@_attrs_define
class VmVolumeAttachmentRequest:
    """
    Attributes:
        volume_id (UUID):
        mode (VmVolumeAttachmentRequestMode):
        mount_path (str | Unset): Mount the volume at this absolute path in the guest once the VM runs (read-only for a
            `read_only` attachment). The create fails, and leaves no VM, if the mount fails.
            The exact path / on the first attachment selects a persistent boot disk instead of
            the ephemeral image overlay. Requires read_write, no format, and no image or rootfs_path.
            The disk must already contain a bootable filesystem. Signed-image-only nodes refuse this mode.
             Example: /workspace.
        format_ (VmVolumeAttachmentRequestFormat | Unset): With `mount_path`, make this filesystem first when `blkid`
            finds none on the volume, as on
            a new volume. A volume that has one is mounted as it is. Needs `read_write`.
    """

    volume_id: UUID
    mode: VmVolumeAttachmentRequestMode
    mount_path: str | Unset = UNSET
    format_: VmVolumeAttachmentRequestFormat | Unset = UNSET

    def to_dict(self) -> dict[str, Any]:
        volume_id = str(self.volume_id)

        mode: str = self.mode

        mount_path = self.mount_path

        format_: str | Unset = UNSET
        if not isinstance(self.format_, Unset):
            format_ = self.format_

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "volume_id": volume_id,
                "mode": mode,
            }
        )
        if mount_path is not UNSET:
            field_dict["mount_path"] = mount_path
        if format_ is not UNSET:
            field_dict["format"] = format_

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        volume_id = UUID(d.pop("volume_id"))

        mode = check_vm_volume_attachment_request_mode(d.pop("mode"))

        mount_path = d.pop("mount_path", UNSET)

        _format_ = d.pop("format", UNSET)
        format_: VmVolumeAttachmentRequestFormat | Unset
        if isinstance(_format_, Unset):
            format_ = UNSET
        else:
            format_ = check_vm_volume_attachment_request_format(_format_)

        vm_volume_attachment_request = cls(
            volume_id=volume_id,
            mode=mode,
            mount_path=mount_path,
            format_=format_,
        )

        return vm_volume_attachment_request
