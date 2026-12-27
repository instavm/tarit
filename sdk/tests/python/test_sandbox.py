from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
from collections.abc import Callable
from unittest.mock import patch
from uuid import UUID

import httpx
from tarit_sdk.api.default import create_vm
from tarit_sdk.high_level import AsyncTaritClient, TaritApiError, TaritClient
from tarit_sdk.models import CreateVmRequest
from tarit_sdk.sandbox import (
    AsyncSandbox,
    AsyncSecrets,
    AsyncVolumes,
    CommandFailed,
    EventsTruncated,
    Exited,
    Process,
    Sandbox,
    Secrets,
    Started,
    Stderr,
    Stdout,
    Volumes,
    follow_events,
)

VM_ID = UUID("11111111-1111-4111-8111-111111111111")
CHILD_A = UUID("22222222-2222-4222-8222-222222222222")
CHILD_B = UUID("33333333-3333-4333-8333-333333333333")
SNAPSHOT = UUID("44444444-4444-4444-8444-444444444444")
OLDER = UUID("55555555-5555-4555-8555-555555555555")
NOW = "2026-08-31T00:00:00Z"
VM = f"/v1/vms/{VM_ID}"

Handler = Callable[[httpx.Request], httpx.Response]


def vm(vm_id: UUID = VM_ID, status: str = "running") -> dict[str, object]:
    return {
        "id": str(vm_id),
        "status": status,
        "revision": 1,
        "memory_mib": 512,
        "vcpus": 1,
        "created_at": NOW,
        "updated_at": NOW,
    }


def exec_result(**fields: object) -> dict[str, object]:
    return {
        "exit_code": 0,
        "stdout": "",
        "stderr": "",
        "stdout_truncated": False,
        "stderr_truncated": False,
        "duration_ms": 3,
        "pid": 41,
        "timed_out": False,
        **fields,
    }


def sse(*events: tuple[str, dict[str, object]]) -> bytes:
    return "".join(f"event: {name}\ndata: {json.dumps(data)}\n\n" for name, data in events).encode()


class Server:
    """Records every request and answers from a table of `METHOD path` handlers."""

    def __init__(self, routes: dict[str, Handler]) -> None:
        self.routes = routes
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        request.read()
        self.requests.append(request)
        handler = self.routes.get(f"{request.method} {request.url.path}")
        if handler is None:
            return httpx.Response(404, json={"error": f"no route for {request.method} {request.url.path}"})
        return handler(request)

    def bodies(self, method: str, path: str) -> list[dict[str, object]]:
        return [
            json.loads(request.content) if request.content else {}
            for request in self.requests
            if request.method == method and request.url.path == path
        ]

    def client(self) -> TaritClient:
        return TaritClient("http://tarit.test", "key", transport=httpx.MockTransport(self))

    def async_client(self) -> AsyncTaritClient:
        return AsyncTaritClient("http://tarit.test", "key", transport=httpx.MockTransport(self))


def json_response(status: int, body: object) -> Handler:
    return lambda _request: httpx.Response(status, json=body)


def volume_server() -> Server:
    disk = {
        "id": str(CHILD_A),
        "name": "work",
        "size_bytes": 67108864,
        "provider": "local_block",
        "storage_class": "block",
        "status": "available",
        "generation": 1,
        "revision": 1,
        "created_at": NOW,
        "updated_at": NOW,
        "capabilities": {
            "read_only_many": True,
            "read_write_once": True,
            "read_write_many": False,
            "snapshots": False,
            "clones": True,
        },
    }
    return Server(
        {
            "POST /v1/volumes": json_response(200, disk),
            f"POST /v1/volumes/{CHILD_A}/rollback": json_response(200, {**disk, "revision": 3}),
            "GET /v1/volumes": json_response(200, [disk]),
            f"GET /v1/volumes/{CHILD_A}": json_response(200, disk),
            f"DELETE /v1/volumes/{CHILD_A}": json_response(409, {"error": "attached"}),
            "POST /v1/vms": json_response(201, vm()),
            f"DELETE {VM}": lambda _request: httpx.Response(204),
        }
    )


class VolumeTests(unittest.IsolatedAsyncioTestCase):
    async def test_root_checkpoint_and_revision_guarded_rollback(self) -> None:
        server = volume_server()
        with server.client() as client, Volumes(client=client) as disks:
            root = disks.create("root", source_image="@default")
            disks.create("saved", source_volume_id=root.id, source_vm_id=VM_ID, snapshot=True)
            restored = disks.rollback(root.id, source_volume_id=CHILD_B, expected_revision=root.revision)
            self.assertEqual(restored.revision, 3)
        seed, checkpoint = server.bodies("POST", "/v1/volumes")
        self.assertEqual(seed, {"name": "root", "provider": "local_block", "source_image": "@default"})
        self.assertEqual(checkpoint["source_vm_id"], str(VM_ID))
        self.assertTrue(checkpoint["snapshot"])
        self.assertNotIn("size_bytes", checkpoint)
        async with server.async_client() as client, AsyncVolumes(client=client) as disks:
            root = await disks.create("root", source_image="@default")
            restored = await disks.rollback(root.id, source_volume_id=CHILD_B, expected_revision=root.revision)
            self.assertEqual(restored.revision, 3)
        self.assertEqual(
            server.bodies("POST", f"/v1/volumes/{CHILD_A}/rollback"),
            [{"source_volume_id": str(CHILD_B), "expected_revision": 1}] * 2,
        )

    def test_clone_mount_and_busy_delete(self) -> None:
        server = volume_server()
        with server.client() as client, Volumes(client=client) as disks:
            disk = disks.create("work", size_bytes=67108864, id=CHILD_A, source_volume_id=CHILD_B)
            self.assertEqual(disks.list(), [disks.get(disk.id)])
            self.assertEqual(server.bodies("POST", "/v1/volumes")[0]["source_volume_id"], str(CHILD_B))
            with Sandbox.create(
                client=client, volumes=[{"volume_id": disk.id, "mode": "read_only", "mount_path": "/data"}]
            ):
                with self.assertRaises(TaritApiError) as error:
                    disks.delete(disk.id)
                self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(
            server.bodies("POST", "/v1/vms"),
            [{"volumes": [{"volume_id": str(CHILD_A), "mode": "read_only", "mount_path": "/data"}]}],
        )

    async def test_a_clone_of_itself_is_refused_before_sending(self) -> None:
        server = volume_server()
        same = str(CHILD_A).upper()
        with server.client() as client, Volumes(client=client) as disks, self.assertRaises(ValueError):
            disks.create("work", size_bytes=67108864, id=CHILD_A, source_volume_id=same)
        async with server.async_client() as client, AsyncVolumes(client=client) as disks:
            with self.assertRaises(ValueError):
                await disks.create("work", size_bytes=67108864, id=same, source_volume_id=CHILD_A)
        self.assertEqual(server.requests, [])

    async def test_async_mount_and_cleanup(self) -> None:
        server = volume_server()
        async with server.async_client() as client, AsyncVolumes(client=client) as disks:
            disk = await disks.create("work", size_bytes=67108864, id=CHILD_A)
            self.assertEqual(await disks.list(), [await disks.get(disk.id)])
            async with await AsyncSandbox.create(client=client, volumes=[{"volume_id": disk.id, "mode": "read_write"}]):
                self.assertEqual(
                    server.bodies("POST", "/v1/vms")[0]["volumes"], [{"volume_id": str(CHILD_A), "mode": "read_write"}]
                )
            await disks.delete(CHILD_B)  # already absent


class SandboxLifecycleTests(unittest.TestCase):
    def test_create_sends_only_what_was_asked_and_deletes_on_exit(self) -> None:
        server = Server(
            {
                "POST /v1/vms": json_response(201, vm()),
                f"DELETE {VM}": lambda _request: httpx.Response(204),
            }
        )
        with server.client() as client:
            with Sandbox.create(
                memory_mib=512, idle_timeout=300, egress=["pypi.org:443", "1.1.1.1:53/udp"], client=client
            ) as sandbox:
                self.assertEqual(sandbox.id, VM_ID)
            self.assertEqual(
                server.bodies("POST", "/v1/vms"),
                [
                    {
                        "memory_mib": 512,
                        "idle_timeout_secs": 300,
                        "egress": {"allowlist": ["pypi.org:443", "1.1.1.1:53/udp"]},
                    }
                ],
            )
            self.assertEqual(server.requests[-1].method, "DELETE")
            self.assertEqual(server.requests[0].headers["X-API-Key"], "key")
            # The caller's client is still usable: the sandbox did not close it.
            self.assertFalse(client.raw.get_httpx_client().is_closed)

    def test_a_sandbox_made_without_a_client_reads_the_environment(self) -> None:
        with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(ValueError, "TARIT_URL"):
            Sandbox.create()
        with (
            patch.dict(os.environ, {"TARIT_URL": "http://tarit.test"}, clear=True),
            self.assertRaisesRegex(ValueError, "TARIT_API_KEY"),
        ):
            Sandbox.create()

    def test_connect_checks_the_sandbox_exists_and_leaves_it_running_on_exit(self) -> None:
        server = Server({f"GET {VM}": json_response(200, vm(status="hibernated"))})
        with server.client() as client:
            with Sandbox.connect(str(VM_ID), client=client) as sandbox:
                self.assertEqual(sandbox.status, "hibernated")
            self.assertTrue(all(request.method == "GET" for request in server.requests))

            missing = Server({})
            with missing.client() as other:
                with self.assertRaises(TaritApiError) as raised:
                    Sandbox.connect(VM_ID, client=other)
                self.assertEqual(raised.exception.status_code, 404)

    def test_a_failed_create_reports_the_servers_reason(self) -> None:
        server = Server({"POST /v1/vms": json_response(429, {"error": "no capacity"})})
        with server.client() as client, self.assertRaises(TaritApiError) as raised:
            Sandbox.create(client=client)
        self.assertEqual((raised.exception.status_code, raised.exception.message), (429, "no capacity"))

    def test_hibernate_resume_and_idle_timeout(self) -> None:
        idle = {"vm_id": str(VM_ID), "idle_timeout_secs": 60, "in_use": False, "idle_secs": 4}
        server = Server(
            {
                f"POST {VM}/hibernate": json_response(200, vm(status="hibernated")),
                f"POST {VM}/resume": json_response(200, vm()),
                f"PUT {VM}/idle-policy": json_response(200, idle),
                f"GET {VM}/idle-policy": json_response(200, {**idle, "idle_timeout_secs": None, "idle_secs": None}),
            }
        )
        with server.client() as client:
            sandbox = Sandbox(VM_ID, client)
            self.assertEqual(sandbox.hibernate().status, "hibernated")
            self.assertEqual(sandbox.resume().status, "running")
            status = sandbox.set_idle_timeout(60)
            self.assertEqual((status.timeout, status.in_use, status.idle_for), (60, False, 4))
            self.assertIsNone(sandbox.idle().timeout)
            sandbox.set_idle_timeout(None)
        self.assertEqual(
            server.bodies("PUT", f"{VM}/idle-policy"), [{"idle_timeout_secs": 60}, {"idle_timeout_secs": None}]
        )


class SandboxCommandTests(unittest.TestCase):
    def test_run_maps_a_shell_string_and_an_argument_vector(self) -> None:
        server = Server({f"POST {VM}/exec": json_response(200, exec_result(stdout="hi\n"))})
        with server.client() as client:
            sandbox = Sandbox(VM_ID, client)
            result = sandbox.run("echo hi", env={"A": "1"}, cwd="/work", stdin="in", timeout=2.5)
            self.assertTrue(result.ok)
            self.assertEqual((result.stdout, result.exit_code, result.pid), ("hi\n", 0, 41))
            sandbox.run(["ls", "-l", "a b"], stdin=b"\x00\xff", uid=1000, gid=1000)
        self.assertEqual(
            server.bodies("POST", f"{VM}/exec"),
            [
                {"command": "echo hi", "env": {"A": "1"}, "cwd": "/work", "stdin": "in", "timeout_ms": 2500},
                {"argv": ["ls", "-l", "a b"], "stdin_base64": "AP8=", "uid": 1000, "gid": 1000},
            ],
        )

    def test_a_failing_command_returns_unless_check_is_set(self) -> None:
        failed = exec_result(exit_code=2, stderr="no such file\n")
        server = Server({f"POST {VM}/exec": json_response(200, failed)})
        with server.client() as client:
            sandbox = Sandbox(VM_ID, client)
            self.assertFalse(sandbox.run("cat missing").ok)
            with self.assertRaises(CommandFailed) as raised:
                sandbox.run("cat missing", check=True)
        self.assertEqual(raised.exception.result.exit_code, 2)
        self.assertIn("exited with status 2: no such file", str(raised.exception))

    def test_a_timed_out_command_is_not_ok(self) -> None:
        server = Server({f"POST {VM}/exec": json_response(200, exec_result(exit_code=None, timed_out=True))})
        with server.client() as client, self.assertRaisesRegex(CommandFailed, "timed out"):
            Sandbox(VM_ID, client).run("sleep 60", timeout=1, check=True)

    def test_stream_yields_events_in_order_and_skips_keep_alives(self) -> None:
        body = (
            b": keep-alive\n\n"
            + sse(("start", {"pid": 7}), ("stdout", {"data": "a\n"}), ("stderr", {"data": "warn"}))
            + b":\n\n"
            + sse(("stdout", {"data": "b"}), ("exit", {"exit_code": 3, "timed_out": False, "duration_ms": 12}))
        )
        server = Server(
            {
                f"POST {VM}/exec": lambda _request: httpx.Response(
                    200, content=body, headers={"Content-Type": "text/event-stream"}
                )
            }
        )
        with server.client() as client:
            events = list(Sandbox(VM_ID, client).stream("make"))
        self.assertEqual(
            events,
            [
                Started(7),
                Stdout("a\n"),
                Stderr("warn"),
                Stdout("b"),
                Exited(exit_code=3, timed_out=False, duration_ms=12),
            ],
        )
        request = server.requests[0]
        self.assertEqual(request.headers["Accept"], "text/event-stream")
        self.assertEqual(json.loads(request.content), {"command": "make", "stream": True})

    def test_stream_raises_on_an_error_event_a_cut_stream_and_a_refusal(self) -> None:
        cases: list[tuple[httpx.Response, str]] = [
            (httpx.Response(200, content=sse(("start", {"pid": 7}), ("error", {"error": "guest agent gone"}))), "gone"),
            (httpx.Response(200, content=sse(("start", {"pid": 7}), ("stdout", {"data": "x"}))), "before the command"),
            (httpx.Response(409, json={"error": "VM is not running"}), "not running"),
        ]
        for response, message in cases:
            server = Server({f"POST {VM}/exec": lambda _request, response=response: response})
            with server.client() as client, self.assertRaisesRegex(TaritApiError, message):
                list(Sandbox(VM_ID, client).stream("make"))

    def test_spawn_returns_the_process_id(self) -> None:
        server = Server({f"POST {VM}/exec": json_response(200, exec_result(exit_code=None, pid=99))})
        with server.client() as client:
            pid = Sandbox(VM_ID, client).spawn("python3 server.py", log_path="/tmp/server.log", cwd="/srv")
        self.assertEqual(pid, 99)
        self.assertEqual(
            server.bodies("POST", f"{VM}/exec"),
            [{"command": "python3 server.py", "cwd": "/srv", "background": True, "log_path": "/tmp/server.log"}],
        )


def process_info(**fields: object) -> dict[str, object]:
    return {
        "exec_id": "e1",
        "pid": 99,
        "status": "running",
        "exit_code": None,
        "started_at": NOW,
        "ended_at": None,
        "command": "make",
        "argv": None,
        "stdout_bytes": 0,
        "stderr_bytes": 0,
        **fields,
    }


def process_output(stdout: str, start: int, complete: bool, **info: object) -> dict[str, object]:
    end = start + len(stdout.encode())
    return {
        "exec": process_info(**info),
        "stdout": stdout,
        "stderr": "",
        "stdout_offset": start,
        "stdout_next_offset": end,
        "stderr_offset": 0,
        "stderr_next_offset": 0,
        "complete": complete,
    }


class SandboxProcessTests(unittest.TestCase):
    def test_a_process_id_that_could_leave_its_path_is_refused(self) -> None:
        server = Server({})
        with server.client() as client:
            sandbox = Sandbox(VM_ID, client)
            for bad in [f"../../{VM_ID}", "", "a/b", "x" * 65, "e1?x=1", "%2e%2e"]:
                with self.assertRaises(ValueError, msg=bad):
                    sandbox.process(bad)
            self.assertEqual(sandbox.process("e1-A_9").id, "e1-A_9")
        self.assertEqual(server.requests, [])

    def test_start_returns_a_handle_that_waits_reads_and_kills(self) -> None:
        polls = iter([process_info(), process_info(status="exited", exit_code=2, ended_at=NOW)])
        chunks = iter(
            [
                process_output("bui", 0, False),
                process_output("lt\n", 3, True, status="exited", exit_code=2),
            ]
        )
        server = Server(
            {
                f"POST {VM}/exec": json_response(200, exec_result(exit_code=None, pid=99, exec_id="e1")),
                f"GET {VM}/exec/e1": lambda _request: httpx.Response(200, json=next(polls)),
                f"GET {VM}/exec/e1/output": lambda _request: httpx.Response(200, json=next(chunks)),
                f"POST {VM}/exec/e1/kill": lambda _request: httpx.Response(204),
                f"DELETE {VM}/exec/e1": lambda _request: httpx.Response(204),
                f"GET {VM}/exec": json_response(200, {"commands": [process_info(argv=["make"], command=None)]}),
            }
        )
        with server.client() as client:
            sandbox = Sandbox(VM_ID, client)
            process = sandbox.start("make", log_path="/tmp/build.log")
            self.assertIsInstance(process, Process)
            self.assertEqual((process.id, process.pid), ("e1", 99))
            done = process.wait()
            self.assertEqual((done.status, done.exit_code, done.ok), ("exited", 2, False))
            self.assertEqual(list(process.logs()), [Stdout("bui"), Stdout("lt\n")])
            process.kill("TERM")
            process.remove()
            listed = sandbox.processes()
            self.assertEqual(listed[0].argv, ("make",))
            self.assertIsNone(listed[0].command)
        self.assertEqual(
            server.bodies("POST", f"{VM}/exec"),
            [{"command": "make", "background": True, "log_path": "/tmp/build.log"}],
        )
        self.assertEqual(server.bodies("POST", f"{VM}/exec/e1/kill"), [{"signal": "TERM"}])
        waits = [
            request.url.params["wait_ms"]
            for request in server.requests
            if request.method == "GET" and request.url.path == f"{VM}/exec/e1"
        ]
        self.assertEqual(waits, ["30000", "30000"])
        offsets = [
            request.url.params["stdout_offset"] for request in server.requests if request.url.path.endswith("/output")
        ]
        self.assertEqual(offsets, ["0", "3"])

    def test_wait_gives_up_after_its_timeout(self) -> None:
        server = Server({f"GET {VM}/exec/e1": json_response(200, process_info())})
        with server.client() as client, self.assertRaises(TimeoutError):
            Sandbox(VM_ID, client).process("e1").wait(timeout=0)

    def test_start_reports_an_agent_that_cannot_track_commands(self) -> None:
        server = Server({f"POST {VM}/exec": json_response(200, exec_result(exit_code=None, pid=5, exec_id=None))})
        with server.client() as client, self.assertRaisesRegex(TaritApiError, "pid 5"):
            Sandbox(VM_ID, client).start("sleep 9")


class SandboxLabelOverrideTests(unittest.TestCase):
    def test_an_empty_label_map_overrides_labels_in_options(self) -> None:
        server = Server({"POST /v1/vms": json_response(201, vm())})
        with server.client() as client:
            Sandbox.create(client=client, labels={}, options={"labels": {"user": "old"}})
        self.assertEqual(server.bodies("POST", "/v1/vms"), [{"labels": {}}])


class SandboxEnvOverrideTests(unittest.TestCase):
    def test_an_empty_env_overrides_env_in_options(self) -> None:
        server = Server({"POST /v1/vms": json_response(201, vm())})
        with server.client() as client:
            Sandbox.create(client=client, env={}, options={"env": {"OLD": "1"}})
        self.assertEqual(server.bodies("POST", "/v1/vms"), [{"env": {}}])


class GeneratedRecordingDownloadTests(unittest.TestCase):
    def test_a_recording_of_several_json_documents_comes_back_as_bytes(self) -> None:
        from tarit_sdk import AuthenticatedClient
        from tarit_sdk.api.default import download_vm_recording
        from tarit_sdk.types import File

        body = b'{"version":1,"kind":"exec"}\n{"t":0.1,"stdout":"hi\\n"}\n{"t":0.2,"exit_code":0}\n'
        client = AuthenticatedClient(base_url="http://tarit.test", token="key")
        parsed = download_vm_recording._parse_response(
            client=client,
            response=httpx.Response(200, content=body, headers={"content-type": "application/x-ndjson"}),
        )
        assert isinstance(parsed, File)
        self.assertEqual(parsed.payload.read(), body)


class SandboxFileTests(unittest.TestCase):
    def test_files_round_trip(self) -> None:
        entry = {"name": "a.txt", "type": "file", "size": 5, "mode": "0644", "uid": 0, "gid": 0, "modified_at": NOW}
        stored: dict[str, bytes] = {}

        def write(request: httpx.Request) -> httpx.Response:
            stored[request.url.params["path"]] = request.content
            return httpx.Response(200, json={"path": request.url.params["path"], "bytes_written": len(request.content)})

        def read(request: httpx.Request) -> httpx.Response:
            data = stored.get(request.url.params["path"])
            if data is None:
                return httpx.Response(404, json={"error": "no such file"})
            return httpx.Response(200, content=data)

        def stat(request: httpx.Request) -> httpx.Response:
            if request.url.params["path"] not in stored:
                return httpx.Response(404, json={"error": "no such file"})
            return httpx.Response(200, json={**entry, "name": ""})

        server = Server(
            {
                f"PUT {VM}/files": write,
                f"GET {VM}/files": read,
                f"DELETE {VM}/files": lambda _request: httpx.Response(204),
                f"GET {VM}/files/list": json_response(
                    200, {"path": "/work", "entries": [entry, {**entry, "name": "d", "type": "dir"}]}
                ),
                f"GET {VM}/files/stat": stat,
                f"POST {VM}/files/mkdir": lambda _request: httpx.Response(204),
                f"POST {VM}/files/move": lambda _request: httpx.Response(204),
            }
        )
        with server.client() as client, tempfile.TemporaryDirectory() as scratch:
            files = Sandbox(VM_ID, client).files
            self.assertEqual(files.write("/work/a.txt", "héllo", parents=True, mode="0600"), 6)
            self.assertEqual(files.read_text("/work/a.txt"), "héllo")
            self.assertEqual(files.write("/work/b.bin", b"\x00\x01"), 2)
            self.assertEqual(files.read("/work/b.bin", offset=1, length=1), b"\x00\x01")

            local = os.path.join(scratch, "up.bin")
            with open(local, "wb") as handle:
                handle.write(b"x" * 3_000_000)
            self.assertEqual(files.upload(local, "/work/up.bin"), 3_000_000)
            self.assertEqual(files.download("/work/up.bin", os.path.join(scratch, "down.bin")), 3_000_000)
            self.assertEqual(os.path.getsize(os.path.join(scratch, "down.bin")), 3_000_000)

            listing = files.list("/work")
            self.assertEqual(
                [(item.path, item.is_dir) for item in listing], [("/work/a.txt", False), ("/work/d", True)]
            )
            info = files.stat("/work/a.txt")
            self.assertEqual((info.path, info.name, info.size, info.mode), ("/work/a.txt", "a.txt", 5, "0644"))
            self.assertTrue(files.exists("/work/a.txt"))
            self.assertFalse(files.exists("/work/none"))
            files.mkdir("/work/deep/er")
            files.move("/work/a.txt", "/work/c.txt")
            files.remove("/work", recursive=True)
            with self.assertRaises(TaritApiError) as raised:
                files.read("/work/none")
            self.assertEqual(raised.exception.status_code, 404)

        first = server.requests[0]
        self.assertEqual(dict(first.url.params), {"path": "/work/a.txt", "mode": "0600", "parents": "true"})
        ranged = next(request for request in server.requests if request.url.params.get("offset"))
        self.assertEqual((ranged.url.params["offset"], ranged.url.params["length"]), ("1", "1"))
        self.assertEqual(server.bodies("POST", f"{VM}/files/mkdir"), [{"path": "/work/deep/er", "parents": True}])
        self.assertEqual(server.bodies("POST", f"{VM}/files/move"), [{"from": "/work/a.txt", "to": "/work/c.txt"}])
        removed = next(request for request in server.requests if request.method == "DELETE")
        self.assertEqual(dict(removed.url.params), {"path": "/work", "recursive": "true"})


class SandboxCheckpointTests(unittest.TestCase):
    def test_checkpoint_list_and_rollback(self) -> None:
        listing = {
            "vm_id": str(VM_ID),
            "head_snapshot_id": str(SNAPSHOT),
            "snapshots": [
                {
                    "snapshot_id": str(SNAPSHOT),
                    "source_vm_id": str(VM_ID),
                    "created_at": NOW,
                    "parent_snapshot_id": str(OLDER),
                    "name": "clean",
                    "size_bytes": 4096,
                    "allocated_bytes": 512,
                },
                {"snapshot_id": str(OLDER), "source_vm_id": str(VM_ID), "created_at": NOW},
            ],
        }
        server = Server(
            {
                f"POST {VM}/snapshot": json_response(
                    200, {"snapshot_id": str(SNAPSHOT), "parent_snapshot_id": str(OLDER), "name": "clean"}
                ),
                f"GET {VM}/snapshots": json_response(200, listing),
                f"POST {VM}/rollback": json_response(200, vm()),
                f"DELETE /v1/snapshots/{OLDER}": lambda _request: httpx.Response(204),
                f"DELETE /v1/snapshots/{SNAPSHOT}": json_response(409, {"error": "snapshot is still referenced"}),
            }
        )
        with server.client() as client:
            sandbox = Sandbox(VM_ID, client)
            sandbox.delete_checkpoint(OLDER)
            with self.assertRaisesRegex(TaritApiError, "HTTP 409: snapshot is still referenced"):
                sandbox.delete_checkpoint(SNAPSHOT)
            taken = sandbox.checkpoint("clean")
            self.assertEqual(
                (taken.id, taken.parent_id, taken.name, taken.source_vm_id), (SNAPSHOT, OLDER, "clean", VM_ID)
            )
            sandbox.checkpoint()
            items = sandbox.checkpoints()
            self.assertEqual(
                [(item.id, item.is_head, item.name) for item in items],
                [(SNAPSHOT, True, "clean"), (OLDER, False, None)],
            )
            head = sandbox.head()
            assert head is not None
            self.assertEqual((head.id, head.size_bytes, head.allocated_bytes), (SNAPSHOT, 4096, 512))
            self.assertIsNone(items[1].allocated_bytes)
            self.assertEqual(sandbox.rollback(taken).status, "running")
            sandbox.rollback(str(OLDER))
        self.assertEqual(server.bodies("POST", f"{VM}/snapshot"), [{"name": "clean"}, {}])
        self.assertEqual(
            server.bodies("POST", f"{VM}/rollback"), [{"snapshot_id": str(SNAPSHOT)}, {"snapshot_id": str(OLDER)}]
        )

    def test_fork_one_and_many(self) -> None:
        one = {"source_vm_id": str(VM_ID), "vm": vm(CHILD_A)}
        many = {
            "source_vm_id": str(VM_ID),
            "vm": vm(CHILD_A),
            "vms": [vm(CHILD_A), vm(CHILD_B)],
            "snapshot_id": str(SNAPSHOT),
        }
        replies = iter([one, many])
        server = Server({f"POST {VM}/fork": lambda _request: httpx.Response(200, json=next(replies))})
        with server.client() as client:
            sandbox = Sandbox(VM_ID, client)
            # An older server answers without `vms`.
            self.assertEqual(sandbox.fork().id, CHILD_A)
            children = sandbox.fork_many(2, keep_checkpoint=True)
            self.assertEqual([child.id for child in children], [CHILD_A, CHILD_B])
            self.assertIs(children[0].client, client)
            with self.assertRaises(ValueError):
                sandbox.fork_many(0)
        self.assertEqual(server.bodies("POST", f"{VM}/fork"), [{}, {"count": 2, "keep_snapshot": True}])

    def test_restore_starts_a_new_sandbox_from_a_checkpoint(self) -> None:
        server = Server({"POST /v1/restore": json_response(201, vm(CHILD_A))})
        with server.client() as client:
            self.assertEqual(Sandbox.restore(SNAPSHOT, client=client).id, CHILD_A)
        self.assertEqual(server.bodies("POST", "/v1/restore"), [{"snapshot_id": str(SNAPSHOT)}])


class SandboxEgressTests(unittest.TestCase):
    def test_set_egress_retries_a_lost_race_and_returns_the_resolved_view(self) -> None:
        resolved = {
            "vm_id": str(VM_ID),
            "revision": 4,
            "allow_existing": False,
            "rules": [
                {"rule": "pypi.org:443", "kind": "domain", "addresses": ["151.101.0.223"], "resolved_at": NOW},
                {"rule": "nope.invalid", "kind": "domain", "addresses": [], "error": "no such name"},
                {"rule": "10.0.0.0/8", "kind": "address"},
            ],
            "applied": ["151.101.0.223:443/tcp", "10.0.0.0/8"],
            "refresh_interval_secs": 30,
            "hold_secs": 3600,
        }
        revisions = iter([2, 3])
        puts = iter([httpx.Response(409, json={"error": "revision mismatch"}), httpx.Response(200, json={})])
        server = Server(
            {
                f"GET {VM}/egress-policy": lambda _request: httpx.Response(200, json={"revision": next(revisions)}),
                f"PUT {VM}/egress-policy": lambda _request: next(puts),
                f"GET {VM}/egress-policy/resolved": json_response(200, resolved),
            }
        )
        with server.client() as client:
            egress = Sandbox(VM_ID, client).set_egress(["pypi.org:443", "nope.invalid", "10.0.0.0/8"])
        self.assertEqual([body["expected_revision"] for body in server.bodies("PUT", f"{VM}/egress-policy")], [2, 3])
        self.assertEqual(egress.allowlist, ["pypi.org:443", "nope.invalid", "10.0.0.0/8"])
        self.assertEqual(egress.rules[0].addresses, ("151.101.0.223",))
        self.assertEqual(egress.rules[1].error, "no such name")
        self.assertEqual(egress.applied, ("151.101.0.223:443/tcp", "10.0.0.0/8"))
        self.assertEqual((egress.refresh_interval, egress.hold, egress.revision), (30, 3600, 4))

    def test_set_egress_reports_a_refused_policy(self) -> None:
        server = Server(
            {
                f"GET {VM}/egress-policy": json_response(200, {"revision": 1}),
                f"PUT {VM}/egress-policy": json_response(400, {"error": "wildcards are not supported"}),
            }
        )
        with server.client() as client, self.assertRaisesRegex(TaritApiError, "wildcards"):
            Sandbox(VM_ID, client).set_egress(["*.example.com"])
        self.assertEqual(len(server.bodies("PUT", f"{VM}/egress-policy")), 1)


SECRET: dict[str, object] = {
    "name": "openai",
    "version": 2,
    "hosts": ["api.openai.com"],
    "header": "authorization",
    "format": "Bearer {value}",
    "created_at": NOW,
    "updated_at": NOW,
}


class SecretTests(unittest.TestCase):
    def test_secrets_send_only_what_was_given_and_leave_defaults_to_the_server(self) -> None:
        server = Server(
            {
                "PUT /v1/secrets/openai": json_response(200, SECRET),
                "PUT /v1/secrets/gh": json_response(200, {**SECRET, "name": "gh"}),
                "GET /v1/secrets": json_response(200, {"secrets": [SECRET]}),
                "DELETE /v1/secrets/openai": lambda _request: httpx.Response(204),
                "DELETE /v1/secrets/gone": json_response(404, {"error": "secret not found"}),
            }
        )
        with server.client() as client:
            secrets = Secrets(client=client)
            info = secrets.put("openai", "sk-1", hosts=["api.openai.com"])
            secrets.put("gh", "ghp-1", hosts=["api.github.com"], format="token {value}")
            listed = secrets.list()
            secrets.delete("openai")
            secrets.delete("gone")
        self.assertEqual(server.bodies("PUT", "/v1/secrets/openai"), [{"value": "sk-1", "hosts": ["api.openai.com"]}])
        self.assertEqual(
            server.bodies("PUT", "/v1/secrets/gh"),
            [{"value": "ghp-1", "hosts": ["api.github.com"], "format": "token {value}"}],
        )
        self.assertEqual((info.version, info.hosts, info.format), (2, ("api.openai.com",), "Bearer {value}"))
        self.assertEqual([secret.name for secret in listed], ["openai"])

    def test_an_empty_secrets_list_overrides_options_and_bad_names_are_refused(self) -> None:
        server = Server({"POST /v1/vms": json_response(201, vm())})
        with server.client() as client:
            Sandbox.create(client=client, secrets=[], options={"secrets": ["inherited"]})
            secrets = Secrets(client=client)
            for bad in ["", "../vms", "a/b", ".hidden", "x" * 65, "a?b"]:
                with self.assertRaises(ValueError, msg=bad):
                    secrets.delete(bad)
        self.assertEqual(server.bodies("POST", "/v1/vms"), [{"secrets": []}])
        self.assertEqual([request.method for request in server.requests], ["POST"])

    def test_a_secret_request_does_not_show_its_value(self) -> None:
        from tarit_sdk.models.put_secret_request import PutSecretRequest

        request = PutSecretRequest(value="sk-very-secret", hosts=["api.openai.com"])
        self.assertNotIn("sk-very-secret", repr(request))
        self.assertEqual(request.to_dict()["value"], "sk-very-secret")

    def test_a_created_vm_does_not_show_its_handover(self) -> None:
        from tarit_sdk.models.vm_record import VmRecord

        created = VmRecord.from_dict({**vm(), "handover": "sk-very-secret"})
        self.assertNotIn("sk-very-secret", repr(created))
        self.assertEqual(created.handover, "sk-very-secret")

    def test_a_sandbox_is_created_with_its_secrets_and_can_change_them(self) -> None:
        server = Server(
            {
                "POST /v1/vms": json_response(201, vm()),
                f"PUT {VM}/secrets": lambda request: httpx.Response(200, json=json.loads(request.content)),
                f"GET {VM}/secrets": json_response(200, {"secrets": ["openai"]}),
            }
        )
        with server.client() as client:
            sandbox = Sandbox.create(secrets=["openai"], client=client)
            self.assertEqual(sandbox.secrets(), ["openai"])
            self.assertEqual(sandbox.set_secrets([]), [])
        # One create carries the binding; there is no separate call to undo.
        self.assertEqual(server.bodies("POST", "/v1/vms"), [{"secrets": ["openai"]}])
        self.assertEqual(server.bodies("PUT", f"{VM}/secrets"), [{"secrets": []}])


class SandboxEgressExitTests(unittest.TestCase):
    def test_an_exit_is_chosen_at_create_and_can_be_changed(self) -> None:
        server = Server(
            {
                "POST /v1/vms": json_response(201, vm()),
                f"GET {VM}/egress-exit": json_response(200, {"exit": "static-a"}),
                f"PUT {VM}/egress-exit": lambda request: httpx.Response(200, json=json.loads(request.content)),
            }
        )
        with server.client() as client:
            sandbox = Sandbox.create(egress_exit="static-a", client=client)
            self.assertEqual(sandbox.egress_exit(), "static-a")
            sandbox.set_egress_exit(None)
        self.assertEqual(server.bodies("POST", "/v1/vms"), [{"egress_exit": "static-a"}])
        self.assertEqual(server.bodies("PUT", f"{VM}/egress-exit"), [{"exit": None}])


def event(cursor: int, status: str, previous: str | None = None) -> dict[str, object]:
    body: dict[str, object] = {"cursor": cursor, "type": "vm.status", "vm_id": str(VM_ID), "status": status, "at": NOW}
    if previous is not None:
        body["previous_status"] = previous
    return body


class EventTests(unittest.TestCase):
    def test_follow_events_reads_on_from_each_page_cursor(self) -> None:
        pages = iter(
            [
                {
                    "events": [event(4, "creating"), event(5, "running", "creating")],
                    "cursor": 5,
                    "truncated": False,
                    "node": "n1",
                },
                {"events": [], "cursor": 5, "truncated": False, "node": "n1"},
                {"events": [event(9, "hibernated", "running")], "cursor": 9, "truncated": False, "node": "n1"},
            ]
        )
        server = Server({"GET /v1/events": lambda _request: httpx.Response(200, json=next(pages))})
        with server.client() as client:
            stream = Sandbox(VM_ID, client).events(after=3)
            seen = [next(stream) for _ in range(3)]
            stream.close()
            started = follow_events(client=client)
        self.assertEqual(
            [(item.cursor, item.status, item.previous_status) for item in seen],
            [(4, "creating", None), (5, "running", "creating"), (9, "hibernated", "running")],
        )
        afters = [request.url.params.get("after") for request in server.requests]
        self.assertEqual(afters, ["3", "5", "5"])
        # The node that served the first page is asked for on the rest.
        self.assertEqual([request.url.params.get("node") for request in server.requests], [None, "n1", "n1"])
        self.assertTrue(all(request.url.params["vm_id"] == str(VM_ID) for request in server.requests))
        self.assertTrue(all(request.url.params["wait_secs"] == "25" for request in server.requests))
        # Nothing is requested until the caller asks for an event.
        self.assertEqual(len(server.requests), 3)
        started.close()


class EventTruncationTests(unittest.TestCase):
    def test_a_gap_in_the_feed_is_raised_with_where_to_resume(self) -> None:
        page = {"events": [event(40, "running")], "cursor": 40, "truncated": True, "node": "n1"}
        server = Server({"GET /v1/events": json_response(200, page)})
        with server.client() as client, self.assertRaises(EventsTruncated) as raised:
            next(follow_events(after=3, client=client))
        self.assertEqual(raised.exception.after, 39)


class SandboxEnvTests(unittest.TestCase):
    def test_env_is_sent_at_create_and_can_be_replaced(self) -> None:
        server = Server(
            {
                "POST /v1/vms": json_response(201, vm()),
                f"PUT {VM}/env": lambda request: httpx.Response(200, json=json.loads(request.content)),
                f"GET {VM}/env": json_response(200, {"env": {"CI": "1"}}),
            }
        )
        with server.client() as client:
            sandbox = Sandbox.create(env={"CI": "1"}, client=client)
            self.assertEqual(sandbox.env(), {"CI": "1"})
            self.assertEqual(sandbox.set_env({}), {})
        self.assertEqual(server.bodies("POST", "/v1/vms"), [{"env": {"CI": "1"}}])
        self.assertEqual(server.bodies("PUT", f"{VM}/env"), [{"env": {}}])


class SandboxLabelTests(unittest.TestCase):
    def test_labels_find_sandboxes_and_delete_can_keep_a_checkpoint(self) -> None:
        server = Server(
            {
                "POST /v1/vms": json_response(201, vm()),
                "GET /v1/vms": json_response(200, [{**vm(), "labels": {"user": "u-1"}}]),
                f"PUT {VM}/labels": lambda request: httpx.Response(200, json=json.loads(request.content)),
                f"DELETE {VM}": json_response(
                    200, {"checkpoint": {"snapshot_id": str(SNAPSHOT), "name": "before delete"}}
                ),
            }
        )
        with server.client() as client:
            sandbox = Sandbox.create(labels={"user": "u-1"}, client=client)
            found = Sandbox.find({"user": "u-1", "tier": "free"}, client=client)
            self.assertEqual(sandbox.set_labels({}), {})
            checkpoint = sandbox.delete(checkpoint=True)
        self.assertEqual(server.bodies("POST", "/v1/vms"), [{"labels": {"user": "u-1"}}])
        listing = next(request for request in server.requests if request.method == "GET")
        self.assertEqual(listing.url.params.get_list("label"), ["user=u-1", "tier=free"])
        self.assertEqual([(item.id, dict(item.labels)) for item in found], [(VM_ID, {"user": "u-1"})])
        self.assertIsNotNone(checkpoint)
        assert checkpoint is not None
        self.assertEqual((checkpoint.id, checkpoint.name, checkpoint.source_vm_id), (SNAPSHOT, "before delete", VM_ID))
        delete = server.requests[-1]
        self.assertEqual(delete.url.params.get("checkpoint"), "true")


class SandboxRecordingTests(unittest.TestCase):
    def test_recording_is_asked_for_at_create_and_recordings_are_read(self) -> None:
        listed = {
            "recordings": [
                {
                    "id": str(SNAPSHOT),
                    "kind": "exec",
                    "summary": "echo hi",
                    "started_at": NOW,
                    "ended_at": NOW,
                    "bytes": 12,
                    "truncated": False,
                }
            ]
        }
        server = Server(
            {
                "POST /v1/vms": json_response(201, vm()),
                f"PUT {VM}/recording": lambda request: httpx.Response(200, json=json.loads(request.content)),
                f"GET {VM}/recordings": json_response(200, listed),
                f"GET {VM}/recordings/{SNAPSHOT}": lambda _request: httpx.Response(200, content=b'{"t":0}\n'),
            }
        )
        with server.client() as client:
            sandbox = Sandbox.create(record=True, client=client)
            items = sandbox.recordings(kind="exec")
            content = sandbox.recording(items[0])
            sandbox.set_recording(False)
        self.assertEqual(server.bodies("POST", "/v1/vms"), [{"record": True}])
        self.assertEqual((items[0].summary, items[0].bytes), ("echo hi", 12))
        self.assertEqual(content, b'{"t":0}\n')
        listing = next(request for request in server.requests if request.url.path == f"{VM}/recordings")
        self.assertEqual(listing.url.params.get("kind"), "exec")
        self.assertEqual(server.bodies("PUT", f"{VM}/recording"), [{"enabled": False, "pty_input": False}])

    def test_a_refused_warm_only_create_raises_at_once(self) -> None:
        refusal = {"error": "no warm VM: this node keeps no warm pool", "code": "no_warm_vm"}
        server = Server({"POST /v1/vms": json_response(429, refusal)})
        with server.client() as client, self.assertRaises(TaritApiError) as raised:
            Sandbox.create(warm_only=True, client=client)
        self.assertEqual((raised.exception.status_code, raised.exception.code), (429, "no_warm_vm"))
        self.assertIn("no warm VM", str(raised.exception))
        self.assertEqual(server.bodies("POST", "/v1/vms"), [{"warm_only": True}])

    def test_an_error_without_a_code_has_none(self) -> None:
        for answer in (json_response(429, {"error": "no capacity"}), lambda _: httpx.Response(502, content=b"<html>")):
            server = Server({"POST /v1/vms": answer})
            with server.client() as client, self.assertRaises(TaritApiError) as raised:
                Sandbox.create(client=client)
            self.assertIsNone(raised.exception.code)

    def test_the_generated_create_request_leaves_warm_only_out_unless_set(self) -> None:
        # Servers that do not know the field refuse a request that has it.
        self.assertNotIn("warm_only", create_vm._get_kwargs(body=CreateVmRequest())["json"])
        self.assertIs(create_vm._get_kwargs(body=CreateVmRequest(warm_only=True))["json"]["warm_only"], True)


class AsyncSandboxTests(unittest.IsolatedAsyncioTestCase):
    async def test_a_refused_warm_only_create_raises_at_once(self) -> None:
        server = Server({"POST /v1/vms": json_response(429, {"error": "no warm VM", "code": "no_warm_vm"})})
        async with server.async_client() as client:
            with self.assertRaises(TaritApiError) as raised:
                await AsyncSandbox.create(warm_only=True, client=client)
        self.assertEqual(raised.exception.code, "no_warm_vm")
        self.assertEqual(server.bodies("POST", "/v1/vms"), [{"warm_only": True}])

    async def test_async_secrets_match_the_sync_ones(self) -> None:
        server = Server(
            {
                "PUT /v1/secrets/openai": json_response(200, SECRET),
                "POST /v1/vms": json_response(201, vm()),
                f"GET {VM}/secrets": json_response(200, {"secrets": ["openai"]}),
            }
        )
        async with server.async_client() as client:
            info = await AsyncSecrets(client=client).put("openai", "sk-1", hosts=["api.openai.com"])
            sandbox = await AsyncSandbox.create(secrets=["openai"], client=client)
            self.assertEqual(await sandbox.secrets(), ["openai"])
        self.assertEqual(info.name, "openai")
        self.assertEqual(server.bodies("POST", "/v1/vms"), [{"secrets": ["openai"]}])

    async def test_the_async_sandbox_has_the_same_behaviour(self) -> None:
        body = sse(
            ("start", {"pid": 7}),
            ("stdout", {"data": "a"}),
            ("exit", {"exit_code": 0, "timed_out": False, "duration_ms": 1}),
        )
        replies = iter(
            [
                httpx.Response(200, json=exec_result(stdout="ok")),
                httpx.Response(200, content=body, headers={"Content-Type": "text/event-stream"}),
                httpx.Response(200, json=exec_result(exit_code=None, pid=5)),
            ]
        )
        server = Server(
            {
                "POST /v1/vms": json_response(201, vm()),
                f"DELETE {VM}": lambda _request: httpx.Response(204),
                f"POST {VM}/exec": lambda _request: next(replies),
                f"PUT {VM}/files": lambda request: httpx.Response(
                    200, json={"path": "/a", "bytes_written": len(request.content)}
                ),
                f"GET {VM}/files": lambda _request: httpx.Response(200, content=b"data"),
                f"POST {VM}/fork": json_response(
                    200, {"source_vm_id": str(VM_ID), "vm": vm(CHILD_A), "vms": [vm(CHILD_A), vm(CHILD_B)]}
                ),
                f"POST {VM}/snapshot": json_response(200, {"snapshot_id": str(SNAPSHOT)}),
                f"POST {VM}/rollback": json_response(200, vm()),
            }
        )
        async with (
            server.async_client() as client,
            await AsyncSandbox.create(idle_timeout=30, client=client) as sandbox,
        ):
            self.assertEqual((await sandbox.run("true", check=True)).stdout, "ok")
            events = [event async for event in sandbox.stream("true")]
            self.assertEqual(events, [Started(7), Stdout("a"), Exited(0, False, 1)])
            self.assertEqual(await sandbox.spawn("sleep 9"), 5)
            self.assertEqual(await sandbox.files.write("/a", b"data"), 4)
            self.assertEqual(await sandbox.files.read_text("/a"), "data")
            children = await sandbox.fork_many(2)
            self.assertEqual([child.id for child in children], [CHILD_A, CHILD_B])
            checkpoint = await sandbox.checkpoint()
            self.assertEqual((await sandbox.rollback(checkpoint)).status, "running")
        self.assertEqual(server.requests[-1].method, "DELETE")
        self.assertEqual(server.bodies("POST", "/v1/vms"), [{"idle_timeout_secs": 30}])

    async def test_gather_runs_commands_concurrently(self) -> None:
        server = Server(
            {
                f"POST {VM}/exec": lambda request: httpx.Response(
                    200, json=exec_result(stdout=json.loads(request.content)["command"])
                )
            }
        )
        async with server.async_client() as client:
            sandbox = AsyncSandbox(VM_ID, client)
            results = await asyncio.gather(*(sandbox.run(f"job {index}") for index in range(4)))
        self.assertEqual([result.stdout for result in results], [f"job {index}" for index in range(4)])


if __name__ == "__main__":
    unittest.main()
