from typing import Literal

ListVmRecordingsKind = Literal["exec", "file", "pty"]

LIST_VM_RECORDINGS_KIND_VALUES: set[ListVmRecordingsKind] = {
    "exec",
    "file",
    "pty",
}


def check_list_vm_recordings_kind(value: str) -> ListVmRecordingsKind:
    if value in LIST_VM_RECORDINGS_KIND_VALUES:
        return value
    raise TypeError(f"Unexpected value {value!r}. Expected one of {LIST_VM_RECORDINGS_KIND_VALUES!r}")
