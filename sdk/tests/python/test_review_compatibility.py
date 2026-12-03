import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4

import httpx
from tarit_sdk.api.default import exec_vm, get_health, list_snapshots
from tarit_sdk.client import Client
from tarit_sdk.errors import UnexpectedStatus
from tarit_sdk.high_level import TaritClient, TaritDeadlineExceeded
from tarit_sdk.models.exec_request import ExecRequest
from tarit_sdk.models.exec_result import ExecResult


class CompatibilityTests(unittest.TestCase):
    def test_public_methods_with_legacy_health_and_snapshot_outage(self):
        def handler(request):
            if request.url.path == "/health":
                return httpx.Response(200, json={"status": "ok"})
            return httpx.Response(503, json={"error": "fleet unavailable"})

        with httpx.Client(base_url="http://tarit.test", transport=httpx.MockTransport(handler)) as http:
            client = Client(base_url="http://tarit.test", raise_on_unexpected_status=True).set_httpx_client(http)
            self.assertEqual(get_health.sync_detailed(client=client).parsed.status, "ok")
            with self.assertRaises(UnexpectedStatus) as raised:
                list_snapshots.sync(client=client)
            self.assertEqual(raised.exception.status_code, 503)

    def test_generated_exec_reads_buffered_and_streamed_responses(self):
        events = (
            'event: start\ndata: {"pid":7}\n\nevent: exit\ndata: {"exit_code":0,"timed_out":false,"duration_ms":3}\n\n'
        )
        result = {
            "exit_code": 0,
            "stdout": "hi\n",
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
            "duration_ms": 3,
            "pid": 7,
            "timed_out": False,
        }

        def handler(request):
            if json.loads(request.content).get("stream"):
                return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, text=events)
            return httpx.Response(200, json=result)

        with httpx.Client(base_url="http://tarit.test", transport=httpx.MockTransport(handler)) as http:
            client = Client(base_url="http://tarit.test", raise_on_unexpected_status=True).set_httpx_client(http)
            buffered = exec_vm.sync_detailed(uuid4(), client=client, body=ExecRequest(command="echo hi"))
            self.assertIsInstance(buffered.parsed, ExecResult)
            self.assertEqual((buffered.parsed.stdout, buffered.parsed.pid), ("hi\n", 7))
            # The spec types the streamed body as a string; it used to be read as JSON and fail.
            streamed = exec_vm.sync_detailed(uuid4(), client=client, body=ExecRequest(command="echo hi", stream=True))
            self.assertEqual(streamed.parsed, events)

    def test_slow_response_body_cannot_extend_sync_cleanup_deadline(self):
        finished = threading.Event()

        class Handler(BaseHTTPRequestHandler):
            def do_DELETE(self):
                self.send_response(500)
                self.send_header("Content-Length", "100")
                self.end_headers()
                try:
                    for _ in range(100):
                        self.wfile.write(b"x")
                        if finished.wait(0.02):
                            return
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, *args):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with TaritClient(f"http://127.0.0.1:{server.server_port}", "key") as client:
                    client.raw.get_httpx_client()
                    start = time.monotonic()
                    with self.assertRaises(TaritDeadlineExceeded):
                        client.delete_pty_session(uuid4(), uuid4(), deadline_seconds=0.15)
                    self.assertLess(time.monotonic() - start, 0.8)
            finally:
                finished.set()
                server.shutdown()
                thread.join()
