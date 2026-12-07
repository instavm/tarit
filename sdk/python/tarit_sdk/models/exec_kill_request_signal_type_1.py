from typing import Literal

ExecKillRequestSignalType1 = Literal["CONT", "HUP", "INT", "KILL", "QUIT", "STOP", "TERM", "USR1", "USR2"]

EXEC_KILL_REQUEST_SIGNAL_TYPE_1_VALUES: set[ExecKillRequestSignalType1] = {
    "CONT",
    "HUP",
    "INT",
    "KILL",
    "QUIT",
    "STOP",
    "TERM",
    "USR1",
    "USR2",
}


def check_exec_kill_request_signal_type_1(value: str) -> ExecKillRequestSignalType1:
    if value in EXEC_KILL_REQUEST_SIGNAL_TYPE_1_VALUES:
        return value
    raise TypeError(f"Unexpected value {value!r}. Expected one of {EXEC_KILL_REQUEST_SIGNAL_TYPE_1_VALUES!r}")
