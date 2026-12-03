#!/usr/bin/env python3
"""Host-free tests for the pure helpers of the wake_fork_churn soak phase."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("wake_fork_churn", os.path.join(HERE, "wake_fork_churn.py"))
phase = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = phase  # dataclasses resolve annotations through sys.modules
SPEC.loader.exec_module(phase)


class PhaseInterface(unittest.TestCase):
    def test_exports_the_shared_phase_contract(self):
        self.assertEqual(phase.PHASE, "wake_fork_churn")
        self.assertEqual(phase.REQUIRES, set())
        for name in ("setup", "step", "check", "teardown", "main"):
            self.assertTrue(callable(getattr(phase, name)), name)

    def test_runner_help_parses(self):
        with self.assertRaises(SystemExit) as raised, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            phase.main(["--help"])
        self.assertEqual(raised.exception.code, 0)
        self.assertIn("--seeds", out.getvalue())

    def test_optional_actions_need_their_fixture(self):
        for name, (_, weight, needs) in phase.ACTIONS.items():
            self.assertGreater(weight, 0, name)
            fixes = tuple(f"fix{number}" for number in sorted(phase.PENDING_FIXES))
            self.assertIn(needs, (None,) + tuple(sorted(phase.OPTIONAL)) + fixes, name)

    def test_disconnected_wakes_need_219_declared(self):
        self.assertEqual(phase.ACTIONS["wake_disconnect"][2], "fix219")
        self.assertNotIn("fix219", phase.Fixtures().available())
        self.assertIn("fix219", phase.Fixtures(fixes=frozenset({219})).available())

    def test_pending_fixes_parse_and_skip_with_a_message(self):
        self.assertEqual(phase.parse_fixes(""), frozenset())
        self.assertEqual(phase.parse_fixes("216, #219"), frozenset({216, 219}))
        with self.assertRaises(ValueError):
            phase.parse_fixes("218")
        st = phase.PhaseState(fx=phase.Fixtures(fixes=frozenset({216})), run_tag="t")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertTrue(phase._has_fix(st, 216, "L", "replay"))
            self.assertFalse(phase._has_fix(st, 219, "L", "dropped failing wake"))
        self.assertIn("SKIP dropped failing wake: needs #219", out.getvalue())
        self.assertEqual(st.stats, {"skipped_needs_219": 1})


class Tokens(unittest.TestCase):
    def test_token_shape_and_extraction(self):
        token = phase.make_token("0a1b2c", 17)
        self.assertEqual(token, "wfc-0a1b2c-17")
        text = f"\x1b[?2004h# cat x\r\n{token}\r\nwfc-0a1b2c-170\r\n"
        self.assertEqual(phase.find_tokens(text), {token, "wfc-0a1b2c-170"})
        self.assertEqual(phase.find_tokens(None), set())
        with self.assertRaises(AssertionError):
            phase.make_token("xyz", 1)

    def test_markers_are_not_tokens_and_are_not_echoed_verbatim(self):
        self.assertEqual(phase.find_tokens(phase.NOPROOF + phase.UNREPAIRED), set())
        # A terminal echoing the typed command must not look like guest output.
        self.assertNotIn(phase.NOPROOF, phase.ATTACH_CMD)
        self.assertNotIn(phase.UNREPAIRED, phase.ATTACH_CMD)

    def test_judge_and_violations(self):
        mine, theirs = "wfc-aaaaaa-1", "wfc-aaaaaa-2"
        owners = {mine: "vm-a", theirs: "vm-b"}
        self.assertEqual(phase.judge_attach(f"{mine}\n", mine, owners),
                         {"hit": True, "foreign": {}, "noproof": False, "unrepaired": False})
        verdict = phase.judge_attach(f"{theirs}\n{phase.UNREPAIRED}\n", mine, owners)
        self.assertFalse(verdict["hit"])
        self.assertEqual(verdict["foreign"], {theirs: "vm-b"})
        self.assertTrue(verdict["unrepaired"])
        self.assertEqual(phase.bound_violations(f"{mine}\n", {mine}, owners), [])
        self.assertEqual(phase.bound_violations("HTTP 404: not found", set(), owners), [])
        problems = phase.bound_violations(f"{theirs} {phase.NOPROOF}", {mine}, owners)
        self.assertEqual(len(problems), 2)
        self.assertIn("vm-b", problems[0])


class GuestScripts(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="wfc-hook-")
        self.hook = os.path.join(self.dir, "post-fork")
        with open(self.hook, "w", encoding="utf-8") as handle:
            handle.write(phase.hook_script(state_dir=self.dir,
                                           chained=os.path.join(self.dir, "missing")))
        os.chmod(self.hook, 0o755)

    def tearDown(self):
        shutil.rmtree(self.dir)

    def run_hook(self, post_fork="1"):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "TARIT_CLONE_ID": "0" * 32}
        if post_fork is not None:
            env["TARIT_POST_FORK"] = post_fork
        return subprocess.run(["sh", self.hook], env=env, timeout=20).returncode

    def read(self, name):
        with open(os.path.join(self.dir, name), encoding="utf-8") as handle:
            return handle.read().strip()

    def touch(self, name, content=""):
        with open(os.path.join(self.dir, name), "w", encoding="utf-8") as handle:
            handle.write(content)

    def test_hook_counts_repairs_and_clears_the_sentinel(self):
        self.touch("unrepaired")
        self.assertEqual(self.run_hook(), 0)
        self.assertEqual(self.run_hook(), 0)
        self.assertEqual(self.read("repairs"), "2")
        self.assertFalse(os.path.exists(os.path.join(self.dir, "unrepaired")))

    def test_hook_fails_on_request_without_repairing(self):
        self.touch("unrepaired")
        self.touch("fail-repair")
        self.assertNotEqual(self.run_hook(), 0)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "repairs")))
        self.assertTrue(os.path.exists(os.path.join(self.dir, "unrepaired")))

    def test_hook_refuses_outside_the_agent(self):
        self.assertNotEqual(self.run_hook(post_fork=None), 0)

    def test_hook_ignores_a_malformed_delay_and_counter(self):
        self.touch("repair-delay", "soon")
        self.touch("repairs", "x")
        self.assertEqual(self.run_hook(), 0)
        self.assertEqual(self.read("repairs"), "1")

    def test_generated_guest_commands_are_valid_sh(self):
        commands = [
            phase.hook_script(),
            phase.prepare_guest_command("wfc-abcdef-1", share=True),
            phase.prepare_guest_command("wfc-abcdef-1", share=False),
            phase.token_command("wfc-abcdef-2"),
            phase.guest_control_command(delay=2, fail=True, net_probe="1.1.1.1:443",
                                        unrepaired=True, hook=False),
            phase.guest_control_command(fail=False, net_probe="", unrepaired=False, hook=True),
            phase.ATTACH_CMD,
            phase.REACH_FN + "\nreach 1.1.1.1 443",
        ]
        for command in commands:
            result = subprocess.run(["sh", "-n", "-c", command], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, (command, result.stderr))

    def test_prepare_embeds_the_exact_hook(self):
        command = phase.prepare_guest_command("wfc-abcdef-1", share=False)
        self.assertIn(phase.hook_script().rstrip("\n"), command)
        self.assertNotIn("httpd", command)
        self.assertIn(f"busybox httpd -p {phase.SHARE_PORT}",
                      phase.prepare_guest_command("wfc-abcdef-1", share=True))
        with self.assertRaises(AssertionError):
            phase.prepare_guest_command("not a token; rm -rf /", share=False)

    def test_attach_command_prints_token_or_markers(self):
        root = os.path.join(self.dir, "root")
        os.makedirs(os.path.join(root, ".tarit-soak"))
        command = (phase.ATTACH_CMD.replace(phase.PROOF_PATH, os.path.join(root, "proof"))
                   .replace(phase.STATE_DIR, os.path.join(root, ".tarit-soak")))
        out = subprocess.run(["sh", "-c", command], capture_output=True, text=True).stdout
        self.assertIn(phase.NOPROOF, out)
        with open(os.path.join(root, "proof"), "w", encoding="utf-8") as handle:
            handle.write("wfc-abcdef-9")
        open(os.path.join(root, ".tarit-soak", "unrepaired"), "w").close()
        out = subprocess.run(["sh", "-c", command], capture_output=True, text=True).stdout
        self.assertEqual(phase.find_tokens(out), {"wfc-abcdef-9"})
        self.assertIn(phase.UNREPAIRED, out)


class Http(unittest.TestCase):
    def test_request_building(self):
        raw = phase.build_http_request("POST", "/v1/execute", "127.0.0.1:8100",
                                       {"X-API-Key": "k"}, b'{"a":1}')
        head, _, body = raw.partition(b"\r\n\r\n")
        self.assertTrue(head.startswith(b"POST /v1/execute HTTP/1.1\r\nHost: 127.0.0.1:8100\r\n"))
        self.assertIn(b"Connection: close", head)
        self.assertIn(b"Content-Length: 7", head)
        self.assertEqual(body, b'{"a":1}')

    def test_response_parsing(self):
        self.assertIsNone(phase.parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2"))
        status, headers, body = phase.parse_http_response(
            b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n"
            b"Content-Length: 11\r\n\r\n{\"pty\": 1}\nEXTRA")
        self.assertEqual((status, headers["content-type"], body), (201, "application/json", b'{"pty": 1}\n'))
        status, _, body = phase.parse_http_response(
            b"HTTP/1.1 409 Conflict\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"4\r\nuse \r\n7;x=1\r\na new c\r\n0\r\n\r\n")
        self.assertEqual((status, body), (409, b"use a new c"))
        with self.assertRaises(ValueError):
            phase.dechunk(b"5\r\nab")
        with self.assertRaises(ValueError):
            phase.parse_http_response(b"garbage\r\n\r\n")

    def test_body_decoding_and_urls(self):
        self.assertEqual(phase.decode_body(b'{"x": 1}'), {"x": 1})
        self.assertEqual(phase.decode_body(b"plain"), "plain")
        self.assertIsNone(phase.decode_body(b""))
        self.assertEqual(phase.parse_base_url("http://127.0.0.1:8100/"), ("127.0.0.1", 8100))
        self.assertEqual(phase.parse_base_url("http://localhost"), ("localhost", 80))
        with self.assertRaises(ValueError):
            phase.parse_base_url("https://x")
        self.assertEqual(phase.split_host_port("1.1.1.1:443"), ("1.1.1.1", 443))
        for bad in ("1.1.1.1", "x:0", "a b:1", ":80"):
            with self.assertRaises(ValueError):
                phase.split_host_port(bad)

    def test_failed_fork_replay_classification(self):
        self.assertTrue(phase.fork_replay_says_new_id(
            409, {"error": "fork child X failed; use a new child id"}))
        self.assertTrue(phase.fork_replay_says_new_id(409, "VM X already exists; use a new child id"))
        self.assertFalse(phase.fork_replay_says_new_id(
            503, {"error": "fork child X is not available"}))
        self.assertFalse(phase.fork_replay_says_new_id(409, {"error": "bound to source"}))


class BusyRetry(unittest.TestCase):
    BUSY = {"error": "conflict: VM 1 is busy with another operation"}

    def test_only_the_busy_conflict_is_retryable(self):
        self.assertTrue(phase.is_busy_conflict(409, self.BUSY))
        self.assertTrue(phase.is_busy_conflict(409, self.BUSY["error"]))
        self.assertFalse(phase.is_busy_conflict(503, self.BUSY))
        self.assertFalse(phase.is_busy_conflict(409, {"error": "fork child X failed; use a new child id"}))
        # The code decides when present (#223).
        self.assertTrue(phase.is_busy_conflict(409, {"error": "conflict", "code": "busy"}))
        self.assertFalse(phase.is_busy_conflict(409, dict(self.BUSY, code="other")))

    def run_with(self, answers, budget_s=30.0, method="DELETE", path="/v1/vms/1"):
        calls = []

        def fake_once(ctx, method, path, body=None, timeout=180):
            calls.append((method, path))
            return answers[min(len(calls), len(answers)) - 1]

        class Ctx:
            pass

        original, sleep = phase._api_once, phase.time.sleep
        phase._api_once, phase.time.sleep = fake_once, lambda _: None
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                result = phase.request_through_busy(Ctx(), method, path, budget_s=budget_s)
        finally:
            phase._api_once, phase.time.sleep = original, sleep
        return result, calls

    def test_retries_busy_until_an_answer(self):
        result, calls = self.run_with([(409, self.BUSY), (409, self.BUSY), (204, None)])
        self.assertEqual((result, len(calls)), ((204, None), 3))

    def test_other_conflicts_are_returned_at_once(self):
        other = (409, {"error": "vm 1 already exists"})
        result, calls = self.run_with([other, (204, None)])
        self.assertEqual((result, len(calls)), (other, 1))

    def test_retries_are_bounded(self):
        result, calls = self.run_with([(409, self.BUSY)], budget_s=0.0)
        self.assertEqual((result[0], len(calls)), (409, 1))


class LifecyclePendingRetry(unittest.TestCase):
    VM = "/v1/vms/1d227ca4-a901-4fbb-aa1e-53df64f3a27b"
    PENDING = (503, {"error": "service unavailable"})
    run_with = BusyRetry.run_with

    def test_only_the_get_vm_503_is_pending(self):
        self.assertTrue(phase.is_lifecycle_pending("GET", self.VM, *self.PENDING))
        self.assertFalse(phase.is_lifecycle_pending("POST", self.VM + "/resume", *self.PENDING))
        self.assertFalse(phase.is_lifecycle_pending("GET", self.VM + "/status", *self.PENDING))
        self.assertFalse(phase.is_lifecycle_pending("DELETE", self.VM, *self.PENDING))
        self.assertFalse(phase.is_lifecycle_pending("GET", self.VM, 503, {"error": "other"}))
        self.assertFalse(phase.is_lifecycle_pending("GET", self.VM, 503, "service unavailable"))
        self.assertFalse(phase.is_lifecycle_pending("GET", self.VM, 500, self.PENDING[1]))

    def test_get_vm_retries_the_pending_503(self):
        result, calls = self.run_with([self.PENDING, self.PENDING, (200, {"status": "hibernated"})],
                                      method="GET", path=self.VM)
        self.assertEqual((result, len(calls)), ((200, {"status": "hibernated"}), 3))

    def test_other_503s_are_returned_at_once(self):
        result, calls = self.run_with([self.PENDING, (200, {})], method="POST",
                                      path=self.VM + "/fork")
        self.assertEqual((result, len(calls)), (self.PENDING, 1))
        other = (503, {"error": "fork child X is not available"})
        result, calls = self.run_with([other, (200, {})], method="GET", path=self.VM)
        self.assertEqual((result, len(calls)), (other, 1))

    def test_pending_retries_are_bounded(self):
        original = phase.LIFECYCLE_PENDING_RETRY_S
        phase.LIFECYCLE_PENDING_RETRY_S = 0.0
        try:
            result, calls = self.run_with([self.PENDING], method="GET", path=self.VM)
        finally:
            phase.LIFECYCLE_PENDING_RETRY_S = original
        self.assertEqual((result, len(calls)), (self.PENDING, 1))


class WebSocket(unittest.TestCase):
    def test_accept_key_matches_rfc6455_example(self):
        self.assertEqual(phase.ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
                         "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")

    def test_frames_round_trip_at_each_length_encoding(self):
        for size in (0, 5, 125, 126, 65535, 65536, 70000):
            payload = bytes(index % 251 for index in range(size))
            for mask in (None, b"\x01\x02\x03\x04"):
                frame = phase.ws_encode_frame(0x2, payload, mask)
                fin, opcode, decoded, used = phase.ws_decode_frame(frame + b"next")
                self.assertEqual((fin, opcode, decoded, used), (True, 0x2, payload, len(frame)))
                if size:
                    self.assertIsNone(phase.ws_decode_frame(frame[:-1]))
        self.assertIsNone(phase.ws_decode_frame(b"\x82"))

    def test_masked_client_frame_matches_rfc6455_example(self):
        frame = phase.ws_encode_frame(0x1, b"Hello", b"\x37\xfa\x21\x3d")
        self.assertEqual(frame, bytes.fromhex("818537fa213d7f9f4d5158"))


class FakePtyServer:
    """One-connection stand-in for taritd's PTY websocket route."""

    def __init__(self, mode):
        self.mode = mode
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.received = []
        self.request_line = None
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        conn, _ = self.listener.accept()
        with conn:
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(4096)
            head, _, rest = data.partition(b"\r\n\r\n")
            lines = head.decode().split("\r\n")
            self.request_line = lines[0]
            headers = {k.strip().lower(): v.strip() for k, _, v in
                       (line.partition(":") for line in lines[1:])}
            if self.mode == "refuse":
                conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                return
            accept = phase.ws_accept_key(headers["sec-websocket-key"])
            conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                          f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").encode())
            if self.mode == "close":
                conn.sendall(phase.ws_encode_frame(0x8, b"\x03\xf5", None))
                return
            # The guest prompt; the client types only after it.
            conn.sendall(phase.ws_encode_frame(0x2, b"root@guest:~# ", None))
            buf = rest
            while len(self.received) < 2:
                frame = phase.ws_decode_frame(buf)
                if frame is None:
                    buf += conn.recv(4096)
                    continue
                _, opcode, payload, used = frame
                buf = buf[used:]
                self.received.append((opcode, payload))
            conn.sendall(phase.ws_encode_frame(0x9, b"hi", None))
            conn.sendall(phase.ws_encode_frame(0x2, b"# cat ...\r\nwfc-abcdef-3\r\n", None))
            conn.sendall(phase.ws_encode_frame(0x1, json.dumps(
                {"type": "exit", "exit_code": 0}).encode(), None))
            # Drain the client's pong and close so its writes never hit a reset.
            conn.settimeout(5)
            try:
                while conn.recv(4096):
                    pass
            except OSError:
                pass

    def close(self):
        self.thread.join(timeout=10)
        self.listener.close()


class PtyClient(unittest.TestCase):
    def run_client(self, mode):
        server = FakePtyServer(mode)
        try:
            result = phase._ws_pty(f"http://127.0.0.1:{server.port}", "vm-1", "pty-1",
                                   "tok/en+", phase.ATTACH_CMD, timeout=10)
        finally:
            server.close()
        return server, result

    def test_attach_runs_the_command_and_reads_the_token(self):
        started = time.monotonic()
        server, (attached, out) = self.run_client("serve")
        self.assertLess(time.monotonic() - started, 1.5, "client waited out the prompt fallback")
        self.assertTrue(attached)
        self.assertIn("root@guest", out)
        self.assertEqual(phase.find_tokens(out), {"wfc-abcdef-3"})
        self.assertEqual(server.request_line,
                         "GET /v1/vms/vm-1/pty/pty-1/connect?token=tok%2Fen%2B HTTP/1.1")
        (resize_op, resize), (command_op, command) = server.received
        self.assertEqual((resize_op, json.loads(resize)["type"]), (0x1, "resize"))
        self.assertEqual(command_op, 0x2)
        self.assertEqual(command.decode(), phase.ATTACH_CMD + "; exit\n")

    def test_refused_upgrade_is_not_an_attach(self):
        _, (attached, out) = self.run_client("refuse")
        self.assertFalse(attached)
        self.assertIn("404", out)

    def test_upgrade_closed_without_terminal_traffic_is_not_an_attach(self):
        _, (attached, out) = self.run_client("close")
        self.assertFalse(attached)
        self.assertEqual(out, "")


class SshClient(unittest.TestCase):
    def test_ssh_runs_on_a_terminal_in_its_own_group(self):
        bin_dir = tempfile.mkdtemp(prefix="wfc-ssh-")
        try:
            fake = os.path.join(bin_dir, "ssh")
            with open(fake, "w", encoding="utf-8") as handle:
                handle.write('#!/bin/sh\n[ -t 0 ] && echo STDIN_IS_TTY\n'
                             'echo "pgid=$(ps -o pgid= -p $$ | tr -d " ") pid=$$"\n'
                             'for a in "$@"; do last=$a; done; echo "cmd=$last"\n')
            os.chmod(fake, 0o755)
            saved = os.environ["PATH"]
            os.environ["PATH"] = bin_dir + os.pathsep + saved
            try:
                fx = phase.Fixtures(ssh_port=2722, ssh_key="/k")
                proc, master = phase._spawn_ssh(fx, "vm-1", phase.ATTACH_CMD, capture=True)
                try:
                    out, _ = proc.communicate(timeout=20)
                finally:
                    os.close(master)
            finally:
                os.environ["PATH"] = saved
        finally:
            shutil.rmtree(bin_dir)
        text = out.decode()
        self.assertIn("STDIN_IS_TTY", text)
        self.assertIn(f"cmd={phase.ATTACH_CMD}", text)
        fields = dict(part.split("=", 1) for part in text.split("\n")[1].split())
        self.assertEqual(fields["pgid"], fields["pid"])
        argv = phase._ssh_argv(fx, "vm-1", "true")
        self.assertEqual(argv[-2:], ["vm-1@127.0.0.1", "true"])
        self.assertIn("-tt", argv)


class Choice(unittest.TestCase):
    def test_weighted_choice_is_seeded_and_respects_weights(self):
        weights = {"a": 3, "b": 1, "off": 0}
        first = [phase.weighted_choice(random.Random(7), weights) for _ in range(3)]
        second = [phase.weighted_choice(random.Random(7), weights) for _ in range(3)]
        self.assertEqual(first, second)
        rng = random.Random(1)
        picks = [phase.weighted_choice(rng, weights) for _ in range(4000)]
        self.assertNotIn("off", picks)
        self.assertAlmostEqual(picks.count("a") / len(picks), 0.75, delta=0.04)
        with self.assertRaises(ValueError):
            phase.weighted_choice(rng, {"off": 0})

    def test_fixtures_from_environment(self):
        saved = dict(os.environ)
        try:
            for key in list(os.environ):
                if key.startswith("TARIT_SOAK_"):
                    del os.environ[key]
            self.assertEqual(phase.Fixtures.from_env().available(), set())
            os.environ.update({
                "TARIT_SOAK_SSH_PORT": "2722", "TARIT_SOAK_SSH_KEY": "/k",
                "TARIT_SOAK_SHARE_URL": "http://127.0.0.1:2780",
                "TARIT_SOAK_SHARE_DOMAIN": "s.test", "TARIT_SOAK_NET": "1",
                "TARIT_SOAK_REQUIRED_HOOK": "1",
            })
            self.assertEqual(phase.Fixtures.from_env().available(),
                             {"ssh", "share", "net", "required_hook"})
            # Shares are proxied over the guest network: no net, no share.
            del os.environ["TARIT_SOAK_NET"]
            self.assertEqual(phase.Fixtures.from_env().available(),
                             {"ssh", "required_hook"})
        finally:
            os.environ.clear()
            os.environ.update(saved)


if __name__ == "__main__":
    unittest.main()
