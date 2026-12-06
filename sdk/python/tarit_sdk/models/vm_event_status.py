from typing import Literal

VmEventStatus = Literal["creating", "error", "hibernated", "paused", "running", "stopped", "suspended"]

VM_EVENT_STATUS_VALUES: set[VmEventStatus] = {
    "creating",
    "error",
    "hibernated",
    "paused",
    "running",
    "stopped",
    "suspended",
}


def check_vm_event_status(value: str) -> VmEventStatus:
    if value in VM_EVENT_STATUS_VALUES:
        return value
    raise TypeError(f"Unexpected value {value!r}. Expected one of {VM_EVENT_STATUS_VALUES!r}")
