from typing import Literal

VolumeStatus = Literal["available", "copying", "creating", "deleting", "error"]

VOLUME_STATUS_VALUES: set[VolumeStatus] = {
    "available",
    "copying",
    "creating",
    "deleting",
    "error",
}


def check_volume_status(value: str) -> VolumeStatus:
    if value in VOLUME_STATUS_VALUES:
        return value
    raise TypeError(f"Unexpected value {value!r}. Expected one of {VOLUME_STATUS_VALUES!r}")
