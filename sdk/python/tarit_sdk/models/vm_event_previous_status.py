from typing import Literal

VmEventPreviousStatus = Literal["creating", "error", "hibernated", "paused", "running", "stopped", "suspended"]

VM_EVENT_PREVIOUS_STATUS_VALUES: set[VmEventPreviousStatus] = {
    "creating",
    "error",
    "hibernated",
    "paused",
    "running",
    "stopped",
    "suspended",
}


def check_vm_event_previous_status(value: str) -> VmEventPreviousStatus:
    if value in VM_EVENT_PREVIOUS_STATUS_VALUES:
        return value
    raise TypeError(f"Unexpected value {value!r}. Expected one of {VM_EVENT_PREVIOUS_STATUS_VALUES!r}")
