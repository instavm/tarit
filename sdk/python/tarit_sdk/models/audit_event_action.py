from typing import Literal

AuditEventAction = Literal[
    "attach_pty",
    "create",
    "create_branch",
    "create_share",
    "create_volume",
    "delete",
    "delete_branch",
    "delete_file",
    "delete_snapshot",
    "delete_volume",
    "exec",
    "fork",
    "hibernate",
    "issue_share_token",
    "pause",
    "read_file",
    "restore",
    "resume",
    "revoke_share",
    "set_balloon",
    "snapshot",
    "ssh_attempt",
    "suspend",
    "update_branch",
    "update_egress",
    "update_idle_policy",
    "update_share",
    "write_file",
]

AUDIT_EVENT_ACTION_VALUES: set[AuditEventAction] = {
    "attach_pty",
    "create",
    "create_branch",
    "create_share",
    "create_volume",
    "delete",
    "delete_branch",
    "delete_file",
    "delete_snapshot",
    "delete_volume",
    "exec",
    "fork",
    "hibernate",
    "issue_share_token",
    "pause",
    "read_file",
    "restore",
    "resume",
    "revoke_share",
    "set_balloon",
    "snapshot",
    "ssh_attempt",
    "suspend",
    "update_branch",
    "update_egress",
    "update_idle_policy",
    "update_share",
    "write_file",
}


def check_audit_event_action(value: str) -> AuditEventAction:
    if value in AUDIT_EVENT_ACTION_VALUES:
        return value
    raise TypeError(f"Unexpected value {value!r}. Expected one of {AUDIT_EVENT_ACTION_VALUES!r}")
