from typing import Literal

ExecInfoStatus = Literal["exited", "lost", "running"]

EXEC_INFO_STATUS_VALUES: set[ExecInfoStatus] = {
    "exited",
    "lost",
    "running",
}


def check_exec_info_status(value: str) -> ExecInfoStatus:
    if value in EXEC_INFO_STATUS_VALUES:
        return value
    raise TypeError(f"Unexpected value {value!r}. Expected one of {EXEC_INFO_STATUS_VALUES!r}")
