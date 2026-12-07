from typing import Literal

RecordingInfoKind = Literal["exec", "file", "pty"]

RECORDING_INFO_KIND_VALUES: set[RecordingInfoKind] = {
    "exec",
    "file",
    "pty",
}


def check_recording_info_kind(value: str) -> RecordingInfoKind:
    if value in RECORDING_INFO_KIND_VALUES:
        return value
    raise TypeError(f"Unexpected value {value!r}. Expected one of {RECORDING_INFO_KIND_VALUES!r}")
