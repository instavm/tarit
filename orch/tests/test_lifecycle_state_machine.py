#!/usr/bin/env python3
"""Unit tests for the lifecycle state machine's busy-gate retry."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from unittest import mock


MODULE_PATH = Path(__file__).with_name("lifecycle_state_machine.py")
SPEC = importlib.util.spec_from_file_location("lifecycle_state_machine", MODULE_PATH)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

BUSY_TEXT = "conflict: VM 00000000-0000-0000-0000-000000000001 is busy with another operation"
BUSY = {"error": BUSY_TEXT, "code": "busy"}
# What servers older than the error `code` field return.
LEGACY_BUSY = {"error": BUSY_TEXT}


class ScriptedGate(MODULE.Gate):
    """A Gate whose HTTP answers are scripted (status, payload) pairs."""

    def __init__(self, answers) -> None:
        super().__init__("http://127.0.0.1:1", "key", ":memory:", "/bin/true",
                         300000, 4, 4, 8)
        self.answers = list(answers)
        self.sent: list[tuple[str, str, object]] = []

    def request(self, method, path, body=None, expected=200, timeout=180):
        self.sent.append((method, path, expected))
        status, payload = self.answers.pop(0)
        allowed = {expected} if isinstance(expected, int) else expected
        if status not in allowed:
            raise AssertionError(f"{method} {path}: got {status}: {payload}")
        return status, payload


@mock.patch.object(MODULE.time, "sleep", lambda _seconds: None)
class BusyRetryTests(unittest.TestCase):
    def test_busy_conflict_is_retried_until_the_operation_finishes(self) -> None:
        gate = ScriptedGate([(409, BUSY), (409, BUSY), (201, {"vm": {}})])
        status, payload, retries = gate.request_through_busy("POST", "/v1/vms/x/fork", {}, 201)
        self.assertEqual((status, payload, retries), (201, {"vm": {}}, 2))
        self.assertEqual(len(gate.sent), 3)
        self.assertTrue(all(409 in expected for _, _, expected in gate.sent))

    def test_busy_text_without_a_code_is_retried(self) -> None:
        gate = ScriptedGate([(409, LEGACY_BUSY), (204, None)])
        self.assertEqual(gate.request_through_busy("DELETE", "/v1/vms/x", None, 204),
                         (204, None, 1))

    def test_the_code_wins_over_the_text(self) -> None:
        self.assertTrue(MODULE.is_busy_conflict(409, {"error": "conflict", "code": "busy"}))
        self.assertFalse(MODULE.is_busy_conflict(409, {"error": BUSY_TEXT, "code": "other"}))
        self.assertFalse(MODULE.is_busy_conflict(429, BUSY))
        self.assertFalse(MODULE.is_busy_conflict(409, None))

    def test_first_attempt_success_reports_no_retries(self) -> None:
        gate = ScriptedGate([(204, None)])
        self.assertEqual(gate.request_through_busy("DELETE", "/v1/vms/x", None, 204),
                         (204, None, 0))

    def test_other_conflicts_still_fail(self) -> None:
        gate = ScriptedGate([(409, {"error": "conflict: cannot fork VM x in state paused"})])
        with self.assertRaisesRegex(AssertionError, "expected HTTP \\[201\\], got 409"):
            gate.request_through_busy("POST", "/v1/vms/x/fork", {}, 201)
        self.assertEqual(len(gate.sent), 1)

    def test_other_unexpected_statuses_still_fail(self) -> None:
        gate = ScriptedGate([(500, {"error": "internal error"})])
        with self.assertRaises(AssertionError):
            gate.request_through_busy("POST", "/v1/vms/x/fork", {}, 201)

    def test_a_gate_that_never_frees_fails_after_the_retry_bound(self) -> None:
        gate = ScriptedGate([(409, BUSY)] * 4)
        clock = iter([0.0, 1.0, 2.0, MODULE.BUSY_RETRY_SECONDS + 1.0])
        with mock.patch.object(MODULE.time, "monotonic", lambda: next(clock)):
            with self.assertRaisesRegex(AssertionError, "stayed busy"):
                gate.request_through_busy("POST", "/v1/vms/x/fork", {}, 201)
        self.assertEqual(len(gate.sent), 3)

    def test_callers_that_accept_409_cannot_retry_it(self) -> None:
        gate = ScriptedGate([])
        with self.assertRaises(AssertionError):
            gate.request_through_busy("POST", "/v1/vms/x/snapshot", {}, {200, 409})



class SnapshotResponseTest(unittest.TestCase):
    ID = "00000000-0000-0000-0000-00000000000a"
    PARENT = "00000000-0000-0000-0000-00000000000b"

    def test_first_snapshot_answers_only_its_id(self) -> None:
        MODULE.Gate.check_snapshot_response({"snapshot_id": self.ID})

    def test_later_snapshot_may_name_its_parent(self) -> None:
        MODULE.Gate.check_snapshot_response(
            {"snapshot_id": self.ID, "parent_snapshot_id": self.PARENT}
        )

    def test_anything_else_still_fails(self) -> None:
        for row in (
            {},
            {"parent_snapshot_id": self.PARENT},
            {"snapshot_id": self.ID, "name": "unexpected"},
            {"snapshot_id": self.ID, "parent_snapshot_id": self.PARENT, "path": "/x"},
            {"snapshot_id": self.ID, "parent_snapshot_id": "not-a-uuid"},
            {"snapshot_id": self.ID, "parent_snapshot_id": self.ID},
        ):
            with self.subTest(row=row), self.assertRaises((AssertionError, ValueError)):
                MODULE.Gate.check_snapshot_response(row)

if __name__ == "__main__":
    unittest.main()
