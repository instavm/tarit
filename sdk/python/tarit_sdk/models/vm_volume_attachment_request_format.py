from typing import Literal

VmVolumeAttachmentRequestFormat = Literal["ext4"]

VM_VOLUME_ATTACHMENT_REQUEST_FORMAT_VALUES: set[VmVolumeAttachmentRequestFormat] = {
    "ext4",
}


def check_vm_volume_attachment_request_format(value: str) -> VmVolumeAttachmentRequestFormat:
    if value in VM_VOLUME_ATTACHMENT_REQUEST_FORMAT_VALUES:
        return value
    raise TypeError(f"Unexpected value {value!r}. Expected one of {VM_VOLUME_ATTACHMENT_REQUEST_FORMAT_VALUES!r}")
