#!/usr/bin/env python3
"""End-to-end check of the sandbox API against a running taritd, through the Python SDK.

It covers what unit tests cannot: commands and files in a real guest, background
commands tracked by the guest, a checkpoint tree with in-place rollback, forks of a
running VM, hibernate and wake, the idle timeout, and (with --net) egress by host name
and secrets added by the egress proxy.

Run it on a KVM host with taritd up and an image whose guest agent is from the
same build as taritd:

    TARIT_URL=http://127.0.0.1:8080 TARIT_API_KEY=... \\
        uv run --project sdk/python python orch/tests/sandbox_e2e.py

    ... sandbox_e2e.py --only exec,files      # some stages
    ... sandbox_e2e.py --net                  # also egress and secrets; needs TARIT_ENABLE_NET=1
                                              # and TARIT_SECRETS_KEY_FILE on the server, and
                                              # outbound access
    ... sandbox_e2e.py --keep                 # leave VMs and checkpoints for inspection

`orch/tests/e2e_sandbox.sh` starts a throwaway taritd and runs this against it.

Guest commands use only sh and coreutils. Every stage makes its own sandbox, so
stages can run alone. The process exits 0 only if every check in every selected
stage passed; everything it created is deleted unless --keep is given.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

import httpx

from tarit_sdk.high_level import PtyData, PtyExit, TaritApiError, TaritClient
from tarit_sdk.sandbox import (
    Checkpoint,
    Exited,
    Sandbox,
    Secrets,
    Started,
    Stderr,
    Stdout,
)


class CheckFailed(Exception):
    pass


class Run:
    """Shared state of one run: the client, what was created, what failed."""

    def __init__(self, client: TaritClient, args: argparse.Namespace) -> None:
        self.client = client
        self.args = args
        self.sandboxes: list[Sandbox] = []
        self.checkpoints: list[Checkpoint] = []
        self.secrets: list[str] = []
        self.volumes: list[str] = []
        self.failures: list[str] = []
        self.stage = ""
        self.checks = 0
        # Every answer of the server: (stage, method, path, status).
        self.answers: list[tuple[str, str, str, int]] = []
        http = client.raw.get_httpx_client()
        http.event_hooks = {"response": [self.saw]}

    def saw(self, response: httpx.Response) -> None:
        request = response.request
        self.answers.append((self.stage, request.method, request.url.path, response.status_code))

    def internal_errors(self) -> list[tuple[str, str, str, int]]:
        # 503 and 429 tell the caller to retry; any other 5xx is a fault of the server.
        return [answer for answer in self.answers if answer[3] >= 500 and answer[3] != 503]

    def sandbox(self, **options: Any) -> Sandbox:
        if self.args.memory_mib is not None:
            options.setdefault("memory_mib", self.args.memory_mib)
        if self.args.image is not None:
            options.setdefault("image", self.args.image)
        started = time.monotonic()
        sandbox = Sandbox.create(client=self.client, **options)
        self.sandboxes.append(sandbox)
        self.note(f"created {sandbox.id} in {time.monotonic() - started:.2f}s")
        return sandbox

    def adopt(self, *sandboxes: Sandbox) -> None:
        self.sandboxes.extend(sandboxes)

    def remember(self, checkpoint: Checkpoint) -> Checkpoint:
        self.checkpoints.append(checkpoint)
        return checkpoint

    def note(self, message: str) -> None:
        print(f"    {message}", flush=True)

    def check(self, condition: bool, what: str, detail: object = None) -> None:
        """Record one check. A failure is reported and the stage carries on."""
        self.checks += 1
        if condition:
            print(f"  ok   {what}", flush=True)
            return
        suffix = "" if detail is None else f": {detail!r}"
        print(f"  FAIL {what}{suffix}", flush=True)
        self.failures.append(f"{self.stage}: {what}{suffix}")

    def need(self, condition: bool, what: str, detail: object = None) -> None:
        """A check the rest of the stage depends on: a failure ends the stage."""
        self.check(condition, what, detail)
        if not condition:
            raise CheckFailed(what)

    def check_soon(self, condition: Callable[[], bool], seconds: float, what: str) -> bool:
        met = wait_for(condition, seconds)
        self.check(met, what)
        return met

    def vm_count(self) -> int:
        """How many VMs the tenant has. Only meaningful when nothing else uses the server."""
        response = self.client.raw.get_httpx_client().get("/v1/vms")
        response.raise_for_status()
        listed: list[object] = response.json()
        return len(listed)

    def refused(self, status: int, what: str, action: Callable[[], object]) -> None:
        try:
            result = action()
        except TaritApiError as error:
            self.check(error.status_code == status, f"{what} is refused with {status}", str(error))
        else:
            self.check(False, f"{what} is refused with {status}", result)


def alive(sandbox: Sandbox, pid: int) -> bool:
    return sandbox.run(f"kill -0 {pid}").ok


def wait_for(condition: Callable[[], bool], seconds: float, interval: float = 0.5) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(interval)
    return condition()


# --- stages ---


def stage_exec(run: Run) -> None:
    sbx = run.sandbox()

    result = sbx.run("echo hello; echo oops >&2; exit 7")
    run.check(result.stdout == "hello\n", "stdout is captured on its own", result.stdout)
    run.check(result.stderr == "oops\n", "stderr is captured on its own", result.stderr)
    run.check(result.exit_code == 7 and not result.ok, "a non-zero exit status is reported", result.exit_code)

    result = sbx.run(["printf", "%s|%s", "a b", "$HOME"])
    run.check(result.stdout == "a b|$HOME", "an argument vector runs without a shell", result.stdout)

    result = sbx.run("echo $GREETING; pwd; cat", env={"GREETING": "hi"}, cwd="/tmp", stdin="from stdin")
    run.check(result.stdout == "hi\n/tmp\nfrom stdin", "env, cwd and stdin reach the command", result.stdout)

    result = sbx.run("head -c 3 | od -An -tx1", stdin=b"\x00\xff\x10")
    run.check(result.stdout.split() == ["00", "ff", "10"], "binary stdin arrives unchanged", result.stdout)

    started = time.monotonic()
    result = sbx.run("echo before; sleep 30", timeout=1)
    elapsed = time.monotonic() - started
    run.check(result.timed_out and result.exit_code is None, "a command past its timeout is killed", result)
    run.check(result.stdout == "before\n", "output from before the timeout is kept", result.stdout)
    run.check(elapsed < 10, "the timeout returns promptly", f"{elapsed:.1f}s")

    run.refused(404, "a missing working directory", lambda: sbx.run("true", cwd="/no/such/dir"))

    outputs: dict[int, str] = {}

    def job(index: int) -> None:
        outputs[index] = sbx.run(f"sleep 2; echo job-{index}").stdout

    started = time.monotonic()
    threads = [threading.Thread(target=job, args=(index,)) for index in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    elapsed = time.monotonic() - started
    run.check(outputs == {index: f"job-{index}\n" for index in range(6)}, "six commands at once all finish", outputs)
    run.check(elapsed < 8, "they ran concurrently, not one after another", f"{elapsed:.1f}s for 6 x 2s")

    seen: list[tuple[float, object]] = []
    started = time.monotonic()
    for event in sbx.stream("echo one; sleep 2; echo two; echo err >&2; exit 3"):
        seen.append((time.monotonic() - started, event))
    events = [event for _, event in seen]
    run.check(isinstance(events[0], Started) and events[0].pid > 0, "a stream starts with the pid", events[:1])
    stdout = "".join(event.data for event in events if isinstance(event, Stdout))
    stderr = "".join(event.data for event in events if isinstance(event, Stderr))
    run.check(stdout == "one\ntwo\n" and stderr == "err\n", "a stream carries stdout and stderr", (stdout, stderr))
    last = events[-1]
    run.check(isinstance(last, Exited) and last.exit_code == 3, "a stream ends with the exit status", last)
    first_output = next((at for at, event in seen if isinstance(event, Stdout)), None)
    run.check(
        first_output is not None and seen[-1][0] - first_output > 1.0,
        "output arrives while the command is still running",
        [f"{at:.2f}" for at, _ in seen],
    )

    stream = sbx.stream("sleep 300")
    first = next(stream)
    stream.close()
    if isinstance(first, Started):
        gone = wait_for(lambda: not alive(sbx, first.pid), 10)
        run.check(gone, "closing a stream kills its command")
    else:
        run.check(False, "a stream starts with the pid", first)

    pid = sbx.spawn("while true; do date +%s; sleep 1; done", log_path="/tmp/ticker.log")
    time.sleep(3)
    run.check(alive(sbx, pid), "a spawned command keeps running after the request")
    lines = sbx.files.read_text("/tmp/ticker.log").split()
    run.check(len(lines) >= 2, "its output is appended to log_path", lines)
    sbx.run(f"kill {pid}")
    run.check(wait_for(lambda: not alive(sbx, pid), 5), "and it can be killed by pid")


def stage_processes(run: Run) -> None:
    sbx = run.sandbox()

    started = time.monotonic()
    build = sbx.start("echo begin; sleep 2; echo end; echo warn >&2; exit 4")
    run.check(time.monotonic() - started < 2, "start returns before the command ends")
    seen: list[tuple[float, Stdout | Stderr]] = []
    logs = build.logs()
    while True:
        try:
            seen.append((time.monotonic() - started, next(logs)))
        except StopIteration as stop:
            final = stop.value
            break
    stdout = "".join(chunk.data for _, chunk in seen if isinstance(chunk, Stdout))
    stderr = "".join(chunk.data for _, chunk in seen if isinstance(chunk, Stderr))
    run.check((stdout, stderr) == ("begin\nend\n", "warn\n"), "logs carry stdout and stderr", (stdout, stderr))
    run.check(
        bool(seen) and seen[0][0] < 1.5,
        "logs deliver output while the command still runs",
        [f"{at:.2f}" for at, _ in seen],
    )
    run.check(final.status == "exited" and final.exit_code == 4, "logs end with the command's record", final)
    done = build.wait(timeout=10)
    run.check(done.exit_code == 4 and done.ended_at is not None, "wait returns the exit code", done)
    listed = {info.id: info for info in sbx.processes()}
    run.check(build.id in listed and listed[build.id].command is not None, "the command is listed", listed)

    sleeper = sbx.start(["sleep", "1000"])
    run.check(sleeper.info().running and sleeper.info().argv == ("sleep", "1000"), "an argument vector is kept")
    sleeper.kill("TERM")
    ended = sleeper.wait(timeout=10)
    run.check(ended.exit_code == 128 + 15, "kill sends the signal it names", ended)
    run.refused(409, "killing a command that has ended", lambda: sleeper.kill())

    doomed = sbx.start("sleep 1000")
    pid = doomed.pid
    doomed.remove()
    run.check(pid is not None and not alive(sbx, pid), "remove kills a running command")
    run.refused(404, "a removed command", doomed.info)

    flood = sbx.start("head -c 3000000 /dev/zero | tr '\\000' x")
    info = flood.wait(timeout=30)
    run.check(info.stdout_bytes == 3_000_000, "every byte of a large output is counted", info.stdout_bytes)
    chunk = flood.output(max_bytes=10)
    run.check(
        chunk.stdout_offset >= 3_000_000 - 1_200_000 and chunk.stdout == "x" * 10,
        "a stream keeps only its newest bytes, at their own offsets",
        (chunk.stdout_offset, chunk.stdout),
    )

    ticker = sbx.start("for i in 1 2 3 4 5 6; do echo $i; sleep 1; done")
    sbx.hibernate()
    run.check(sbx.status == "hibernated", "the sandbox hibernates while a command runs")
    after = ticker.wait(timeout=60)
    run.check(after.status == "exited" and after.exit_code == 0, "the command finishes after the wake", after)
    text = ticker.output().stdout
    run.check(text == "1\n2\n3\n4\n5\n6\n", "with all of its output", text)

    forked = sbx.start("sleep 3; echo forked")
    child = sbx.fork()
    run.adopt(child)
    in_child = child.process(forked.id).wait(timeout=30)
    run.check(in_child.exit_code == 0, "a fork has its own copy of a running command", in_child)
    run.check(child.process(forked.id).output().stdout == "forked\n", "with its own output")
    run.check(forked.wait(timeout=30).exit_code == 0, "and the parent's copy finishes too")


def stage_files(run: Run) -> None:
    sbx = run.sandbox()
    files = sbx.files
    payload = os.urandom(5 * 1024 * 1024)
    path = "/work/data/blob.bin"

    run.refused(404, "a write under a missing directory", lambda: files.write(path, b"x"))
    run.check(files.write(path, payload, parents=True, mode="0600") == len(payload), "a 5 MiB write reports its size")
    digest = sbx.run(f"sha256sum {path}").stdout.split()
    run.check(digest[:1] == [hashlib.sha256(payload).hexdigest()], "the guest sees the same bytes", digest[:1])
    run.check(files.read(path) == payload, "the file reads back unchanged")
    run.check(files.read(path, offset=1000, length=16) == payload[1000:1016], "a byte range reads back")

    info = files.stat(path)
    run.check(
        (info.type, info.size, info.mode) == ("file", len(payload), "0600"), "stat reports type, size and mode", info
    )
    files.write(path, "short")
    run.check(files.stat(path).mode == "0600", "an overwrite keeps the file's mode", files.stat(path).mode)
    run.check(files.read_text(path) == "short", "an overwrite replaces the whole file")

    files.mkdir("/work/a/b/c")
    files.write("/work/a/note.txt", "héllo\n")
    listing = {item.name: item.type for item in files.list("/work/a")}
    run.check(listing == {"b": "dir", "note.txt": "file"}, "a listing has names and types", listing)
    files.move("/work/a/note.txt", "/work/a/b/moved.txt")
    run.check(not files.exists("/work/a/note.txt") and files.exists("/work/a/b/moved.txt"), "a move renames the file")
    run.check(files.read_text("/work/a/b/moved.txt") == "héllo\n", "text round-trips as UTF-8")

    sbx.run("ln -s b/moved.txt /work/a/link", check=True)
    files.write("/work/a/link", "via link\n")
    run.check(files.stat("/work/a/link").type == "symlink", "stat reports the symbolic link after a write")
    link_target = sbx.run("readlink /work/a/link").stdout.strip()
    run.check(link_target == "b/moved.txt", "a write to a symbolic link keeps the link", link_target)
    run.check(files.read_text("/work/a/b/moved.txt") == "via link\n", "and replaces the file it points at")

    sbx.run(
        'target=b/moved.txt; for i in $(seq 1 41); do ln -s "$target" "link$i" || exit 1; target=link$i; done',
        cwd="/work/a",
        check=True,
    )
    files.write("/work/a/link40", "forty hops")
    run.check(files.read_text("/work/a/b/moved.txt") == "forty hops", "a write follows 40 symbolic links")
    run.refused(400, "a write through 41 symbolic links", lambda: files.write("/work/a/link41", "too far"))
    run.check(files.read_text("/work/a/b/moved.txt") == "forty hops", "the refused write keeps the target intact")

    with tempfile.TemporaryDirectory() as scratch:
        local = os.path.join(scratch, "up.bin")
        with open(local, "wb") as handle:
            handle.write(payload)
        run.check(files.upload(local, "/work/up.bin") == len(payload), "a local file uploads")
        back = os.path.join(scratch, "down.bin")
        files.download("/work/up.bin", back)
        with open(back, "rb") as handle:
            run.check(handle.read() == payload, "and downloads unchanged")

    run.refused(404, "reading a missing file", lambda: files.read("/work/none"))
    run.refused(400, "reading a directory", lambda: files.read("/work/a"))
    run.refused(400, "a relative path", lambda: files.read("work/a"))
    run.refused(400, "removing /", lambda: files.remove("/", recursive=True))
    files.remove("/work", recursive=True)
    run.check(not files.exists("/work"), "a recursive remove takes the tree")


def stage_checkpoints(run: Run) -> None:
    sbx = run.sandbox()
    witness = sbx.spawn("sleep 100000")
    sbx.files.write("/work/a", "A", parents=True)

    one = run.remember(sbx.checkpoint("one"))
    run.check(one.name == "one", "a checkpoint keeps its name", one)
    sbx.files.write("/work/b", "B")
    two = run.remember(sbx.checkpoint("two"))
    run.check(two.parent_id == one.id, "the next checkpoint descends from the first", two)
    head = sbx.head()
    run.check(head is not None and head.id == two.id, "the newest checkpoint is the head", head)

    sbx.files.write("/work/c", "C")
    info = sbx.rollback(one)
    run.need(info.id == sbx.id and info.status == "running", "rollback keeps the id and leaves it running", info)
    present = [name for name in "abc" if sbx.files.exists(f"/work/{name}")]
    run.check(present == ["a"], "the disk is as it was at the checkpoint", present)
    run.check(alive(sbx, witness), "a process from before the checkpoint is still running")
    head = sbx.head()
    run.check(head is not None and head.id == one.id, "the head moves to the checkpoint rolled back to", head)

    three = run.remember(sbx.checkpoint("three"))
    run.check(three.parent_id == one.id, "a checkpoint after a rollback branches from it", three)
    listed = {item.id: item for item in sbx.checkpoints()}
    run.check({one.id, two.id, three.id} <= set(listed), "all three checkpoints are listed", list(listed))
    heads = [item.name for item in listed.values() if item.is_head]
    run.check(heads == ["three"], "exactly one of them is the head", heads)

    sbx.rollback(two)
    present = [name for name in "abc" if sbx.files.exists(f"/work/{name}")]
    run.check(present == ["a", "b"], "rolling forward to a sibling branch works", present)

    other = Sandbox.restore(two, client=run.client)
    run.adopt(other)
    run.check(other.id != sbx.id, "restore starts a separate sandbox")
    run.check(other.files.read_text("/work/b") == "B", "with the checkpoint's disk")
    run.check(alive(other, witness), "and its processes")

    run.refused(
        404, "a rollback to an unknown checkpoint", lambda: sbx.rollback("00000000-0000-4000-8000-000000000000")
    )
    run.refused(404, "a rollback to another sandbox's checkpoint", lambda: _foreign_rollback(run, sbx))

    sbx.delete_checkpoint(three)
    run.checkpoints.remove(three)
    remaining = {item.id for item in sbx.checkpoints()}
    run.check(three.id not in remaining and one.id in remaining, "a deleted checkpoint leaves the list", remaining)


def _foreign_rollback(run: Run, sbx: Sandbox) -> object:
    stranger = run.sandbox()
    foreign = run.remember(stranger.checkpoint("foreign"))
    return sbx.rollback(foreign)


def stage_fork(run: Run) -> None:
    sbx = run.sandbox(idle_timeout=900)
    witness = sbx.spawn("sleep 100000")
    sbx.files.write("/work/shared", "from parent", parents=True)

    started = time.monotonic()
    child = sbx.fork()
    run.adopt(child)
    run.note(f"fork took {time.monotonic() - started:.2f}s")
    run.need(child.id != sbx.id, "a fork is a separate sandbox")
    run.check(child.files.read_text("/work/shared") == "from parent", "with the parent's disk")
    run.check(alive(child, witness), "and the parent's running processes")
    child.files.write("/work/child-only", "x")
    sbx.files.write("/work/parent-only", "y")
    run.check(not sbx.files.exists("/work/child-only"), "a write in the child stays in the child")
    run.check(not child.files.exists("/work/parent-only"), "a write in the parent stays in the parent")
    run.check(child.idle().timeout == 900, "a fork inherits the idle timeout", child.idle())

    started = time.monotonic()
    children = sbx.fork_many(3, keep_checkpoint=True)
    run.adopt(*children)
    run.note(f"fork_many(3) took {time.monotonic() - started:.2f}s")
    run.need(len({kid.id for kid in children} | {sbx.id}) == 4, "fork_many(3) makes three distinct sandboxes")
    for kid in children:
        kid.files.write("/work/who", str(kid.id))
    seen = [(kid.files.read_text("/work/who"), kid.files.exists("/work/parent-only")) for kid in children]
    run.check(seen == [(str(kid.id), True) for kid in children], "each child has the source's disk and its own writes")
    run.check(all(alive(kid, witness) for kid in children), "each child has the source's processes")
    run.check(not sbx.files.exists("/work/who"), "the source is untouched")

    head = sbx.head()
    run.need(head is not None, "keep_checkpoint leaves the fork point as the source's head")
    assert head is not None
    run.remember(head)
    heads = [kid.head() for kid in children]
    run.check(all(item is not None and item.id == head.id for item in heads), "and as every child's head", heads)
    children[0].rollback(head)
    run.check(not children[0].files.exists("/work/who"), "a child can roll back to the fork point")
    run.check(children[1].files.exists("/work/who"), "without affecting its siblings")

    before = run.vm_count()
    run.refused(400, "a fork of more than 16", lambda: sbx.fork_many(17))
    run.check(run.vm_count() == before, "and it creates nothing")


def stage_hibernate(run: Run) -> None:
    sbx = run.sandbox()
    witness = sbx.spawn("sleep 100000")
    sbx.files.write("/work/f", "kept", parents=True)

    started = time.monotonic()
    info = sbx.hibernate()
    run.note(f"hibernate took {time.monotonic() - started:.2f}s")
    run.need(info.status == "hibernated" and sbx.status == "hibernated", "hibernate stops the sandbox", info)

    started = time.monotonic()
    result = sbx.run("cat /work/f")
    run.note(f"wake + command took {time.monotonic() - started:.2f}s")
    run.check(result.stdout == "kept", "a command wakes it, with its disk", result)
    run.check(sbx.status == "running", "and it is running again", sbx.status)
    run.check(alive(sbx, witness), "with the processes it had")

    sbx.hibernate()
    run.check(sbx.files.read_text("/work/f") == "kept", "a file read wakes it too")
    sbx.hibernate()
    run.check(sbx.resume().status == "running", "resume wakes it explicitly")
    run.refused(409, "hibernating a sandbox that is paused", lambda: _hibernate_paused(sbx))
    sbx.resume()


def _hibernate_paused(sbx: Sandbox) -> object:
    sbx.pause()
    return sbx.hibernate()


def stage_idle(run: Run) -> None:
    sbx = run.sandbox(idle_timeout=5)
    run.check(sbx.idle().timeout == 5, "the idle timeout given at create is in force", sbx.idle())

    sbx.run("sleep 9")
    run.check(sbx.status == "running", "a command longer than the timeout is not cut short", sbx.status)

    # Poll hard through the self-hibernation: every read of the sandbox and
    # its settings must answer while it hibernates, not only before and after.
    started = time.monotonic()
    seen: list[str] = []
    errors: list[str] = []
    while time.monotonic() - started < 60:
        try:
            status = sbx.status
            sbx.idle()
        except Exception as error:  # noqa: BLE001 - every failure is the finding
            errors.append(f"{time.monotonic() - started:.2f}s: {error}")
            time.sleep(0.05)
            continue
        if not seen or seen[-1] != status:
            seen.append(status)
        if status == "hibernated":
            break
        time.sleep(0.05)
    run.need(seen[-1:] == ["hibernated"], "an unused sandbox hibernates by itself", seen)
    run.note(f"hibernated {time.monotonic() - started:.1f}s after its last use (timeout 5s)")
    run.check(not errors, "reads keep answering while it hibernates", errors[:3])
    run.check(seen == ["running", "hibernated"], "and report running, then hibernated", seen)
    run.check(sbx.idle().timeout == 5, "the timeout survives hibernation", sbx.idle())

    run.check(sbx.run("echo up").stdout == "up\n", "the next command wakes it")
    status = sbx.set_idle_timeout(None)
    run.check(status.timeout is None, "the timeout can be turned off", status)
    time.sleep(10)
    run.check(sbx.status == "running", "and then it stays up", sbx.status)
    run.refused(400, "an idle timeout under five seconds", lambda: sbx.set_idle_timeout(1))


def tcp_probe(sbx: Sandbox) -> Callable[[str, int], bool] | None:
    """A way to try a TCP connection from inside the guest, or None if it has no tool for it."""
    if sbx.run("command -v bash && command -v timeout").ok:
        return lambda host, port: sbx.run(f"timeout 5 bash -c 'exec 3<>/dev/tcp/{host}/{port}'", timeout=15).ok
    if sbx.run("command -v nc").ok:
        return lambda host, port: sbx.run(f"nc -z -w 5 {host} {port}", timeout=15).ok
    return None


def stage_egress(run: Run) -> None:
    name = run.args.egress_host
    sbx = run.sandbox(egress=[f"{name}:443"])
    policy = sbx.egress()
    rule = policy.rules[0]
    run.need(rule.kind == "domain" and bool(rule.addresses), f"{name} resolves to addresses", rule)
    run.check(rule.error is None and rule.resolved_at is not None, "with a resolution time and no error", rule)
    run.need(policy.applied is not None, "the address rules are installed on the host", policy)
    assert policy.applied is not None
    address = rule.addresses[0]
    run.check(any(address in applied for applied in policy.applied), "and include the resolved address", policy.applied)

    connect = tcp_probe(sbx)
    if connect is None:
        run.note("the guest has neither bash+timeout nor nc: connection checks skipped")
    else:
        run.check(connect(address, 443), f"the guest reaches {name} on the allowed port")
        run.check(not connect(address, 80), "but not on another port")
        run.check(
            not connect(run.args.blocked_address, 443), f"and not {run.args.blocked_address}, which is not listed"
        )

        sbx.hibernate()
        run.check(connect(address, 443), "the policy is back in force after a wake")

        policy = sbx.set_egress([f"{run.args.blocked_address}:443"])
        # The server stores address rules in canonical form, so compare the shape, not the text.
        kinds = [item.kind for item in policy.rules]
        run.check(kinds == ["address"], "the policy can be replaced", policy.allowlist)
        run.check(connect(run.args.blocked_address, 443), "the newly listed address is reachable")
        run.check(not connect(address, 443), "and the old one no longer is")

        sbx.set_egress([])
        run.check(not connect(run.args.blocked_address, 443), "an empty policy closes everything")

    missing = sbx.set_egress(["no-such-host.invalid:443"])
    run.check(
        missing.rules[0].addresses == () and missing.rules[0].error is not None,
        "a name that does not resolve opens nothing and says why",
        missing.rules[0],
    )
    run.refused(400, "a wildcard host name", lambda: sbx.set_egress(["*.example.com:443"]))

    child = sbx.fork()
    run.adopt(child)
    run.check(
        child.egress().allowlist == sbx.egress().allowlist, "a fork inherits the policy", child.egress().allowlist
    )


def stage_pool_egress(run: Run) -> None:
    """A warm class whose waiting VMs have an egress list in force."""
    http = run.client.raw.get_httpx_client()
    lists = [entry["egress"] for entry in http.get("/v1/warm-pool").json()["classes"] if entry.get("egress")]
    if not lists:
        run.note("no warm class has an egress list: skipped")
        return
    listed = lists[0]
    target, _, port = listed[0].partition(":")
    address = target.partition("/")[0]
    run.need(len(listed) == 1 and port in ("443", "443/tcp"), "the class lists one address, on TCP port 443", listed)

    def warm(sandbox: Sandbox) -> bool:
        return http.get(f"/v1/vms/{sandbox.id}").json().get("startup_path") == "warm"

    same = run.sandbox(egress=listed)
    connect = tcp_probe(same)
    if connect is None:
        run.note("the guest has neither bash+timeout nor nc: skipped")
        return
    run.check(warm(same), "a create with the class's list is served from the pool")
    run.check(same.egress().allowlist == listed, "its policy is the list", same.egress().allowlist)
    run.check(connect(address, 443), "and in force")
    run.check(not connect(address, 80), "and nothing else is reachable")

    none = run.sandbox()
    run.check(warm(none), "a create without a policy is served from the pool")
    run.check(not none.egress().allowlist, "it has no policy", none.egress().allowlist)
    probe = tcp_probe(none)
    run.check(probe is not None and not probe(address, 443), "and reaches nothing, whatever its class lists")

    other = run.sandbox(egress=[f"{address}:80"])
    run.check(warm(other), "a create with another list is served from the pool")
    probe = tcp_probe(other)
    run.check(probe is not None and probe(address, 80), "it reaches what it asked for")
    run.check(probe is not None and not probe(address, 443), "and not what its class lists")

    same.hibernate()
    run.check(connect(address, 443), "the list is back in force after a wake")
    point = run.remember(same.checkpoint())
    same.rollback(point)
    run.check(connect(address, 443), "and after a rollback")
    child = same.fork()
    run.adopt(child)
    run.check(child.egress().allowlist == listed, "a fork inherits it", child.egress().allowlist)
    probe = tcp_probe(child)
    run.check(probe is not None and probe(address, 443), "and has it in force")


REDACTED = "[redacted by tarit]"


def stage_secrets(run: Run) -> None:
    url = run.args.echo_url
    host = urlsplit(url).hostname or ""
    secrets = Secrets(client=run.client)
    name = f"e2e-{uuid.uuid4().hex[:8]}"
    token = f"tarit-e2e-{uuid.uuid4().hex}"
    run.secrets.append(name)
    info = secrets.put(name, token, hosts=[host], header="X-Tarit-E2e", format="tok {value}")
    run.check(info.version == 1 and info.hosts == (host,), "a secret is stored", info)
    run.check(token not in repr(secrets.list()) + repr(secrets.get(name)), "no response carries its value")

    # The policy allows the host and no resolver: the guest finds the host
    # only through /etc/hosts, that is through the proxy.
    sbx = run.sandbox(secrets=[name], egress=[f"{host}:443"])
    run.check(sbx.secrets() == [name], "a sandbox is created with the secret bound", sbx.secrets())
    hosts = sbx.run("cat /etc/hosts").stdout
    line = next((entry for entry in hosts.splitlines() if entry.endswith(f" {host}")), "")
    run.need(bool(line), f"the guest resolves {host} to its proxy", hosts)
    proxy = line.split()[0]
    run.check(sbx.files.exists("/etc/tarit/egress-ca.pem"), "and has the egress CA")

    def fetch(sandbox: Sandbox, extra: str = "") -> Any:
        return sandbox.run(f"curl -sS --max-time 20 -H 'X-Tarit-E2e: from-guest' {extra} {url}", timeout=40)

    result = fetch(sbx)
    run.need(result.ok, "the guest reaches the host through the proxy, over verified TLS", result.stderr)
    run.check(
        f"tok {REDACTED}" in result.stdout,
        "the upstream got the secret in place of the guest's header",
        result.stdout[:400],
    )
    run.check(token not in result.stdout and "from-guest" not in result.stdout, "and the guest never saw the value")
    run.check(not sbx.run(f"grep -rqs {token} /etc /run /tmp /root").ok, "nor is it anywhere in the guest's files")

    status = sbx.run(f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 20 -H 'Host: example.com' {url}")
    run.check(status.stdout.strip() == "421", "a request naming another host is refused with 421", status.stdout)
    unbound = sbx.run(f"curl -sS --max-time 10 --resolve example.com:443:{proxy} https://example.com/")
    run.check(not unbound.ok, "the proxy offers no TLS for a host without a bound secret", unbound.stdout[:200])

    # A body the proxy cannot search for the secret never reaches the guest:
    # httpbin's /gzip is compressed whatever the request asks for.
    if run.args.gzip_url and urlsplit(run.args.gzip_url).hostname == host:
        gzip_status = sbx.run(
            f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 20 {run.args.gzip_url}"
        ).stdout.strip()
        run.check(gzip_status == "502", "an encoded response is refused with 502", gzip_status)

    # Another sandbox cannot use this one's proxy.
    other = run.sandbox(egress=[f"{host}:443"])
    foreign = other.run(f"curl -sS --max-time 10 --resolve {host}:443:{proxy} -k {url}")
    run.check(
        not foreign.ok and REDACTED not in foreign.stdout,
        "another sandbox cannot reach this one's proxy",
        foreign.stdout[:200] + foreign.stderr[:200],
    )
    other.delete()
    run.sandboxes.remove(other)

    # One secret per host on a VM, at binding and at a secret change; a
    # refused change leaves what is stored as it was.
    twin = f"e2e-twin-{uuid.uuid4().hex[:6]}"
    side = f"e2e-side-{uuid.uuid4().hex[:6]}"
    side_host = f"side-{uuid.uuid4().hex[:6]}.example.com"
    run.secrets.extend([twin, side])
    secrets.put(twin, "tarit-e2e-twin", hosts=[host])
    secrets.put(side, "tarit-e2e-side", hosts=[side_host])
    run.refused(400, "binding two secrets for one host", lambda: sbx.set_secrets([name, twin]))
    run.check(sbx.secrets() == [name], "and the binding stays as it was", sbx.secrets())

    # A binding the running VM cannot take is not stored: with the guest's
    # /etc/hosts read-only, setting it up fails.
    lock = sbx.run("mount --bind /etc/hosts /etc/hosts && mount -o remount,bind,ro /etc/hosts")
    run.need(lock.ok, "the guest's /etc/hosts can be made read-only for the test", lock.stderr)
    failed: str | None = None
    try:
        sbx.set_secrets([name, side])
    except TaritApiError as error:
        failed = str(error)
    run.check(failed is not None, "a binding the running VM cannot be set up for fails", failed)
    run.check(sbx.secrets() == [name], "the previous binding stays", sbx.secrets())
    served = sbx.run(f"curl -sS --max-time 10 --resolve {side_host}:443:{proxy} https://{side_host}/")
    run.check(not served.ok, "and the proxy does not serve the new host", served.stdout[:200])
    run.check(wait_for(lambda: f"tok {REDACTED}" in fetch(sbx).stdout, 15), "while the old binding still works")
    sbx.run("umount /etc/hosts")
    run.check(sbx.set_secrets([name, side]) == sorted([name, side]), "once setup can succeed the same change applies")
    run.check(f" {side_host}" in sbx.run("cat /etc/hosts").stdout, "with the new host's entry")

    # No new secret is served while its setup is still running: a FIFO where
    # the setup script writes its temporary hosts file holds setup open until
    # it times out, while the guest asks the proxy for the real host with the
    # secret not yet bound, as fast as it can.
    window = run.sandbox(secrets=[side], egress=[f"{host}:443"])
    window_proxy = next(
        (entry.split()[0] for entry in window.run("cat /etc/hosts").stdout.splitlines()
         if entry.endswith(f" {side_host}")),
        "",
    )
    run.need(bool(window_proxy), "a sandbox bound to another secret has its proxy", window_proxy)
    hold = window.run(
        "mkfifo /etc/hosts.tarit-tmp && setsid sh -c 'while [ ! -e /tmp/window.stop ]; do "
        f"curl -sk --max-time 2 --resolve {host}:443:{window_proxy} -H \"X-Tarit-E2e: from-guest\" {url}; "
        "echo; echo ===; done' > /tmp/window.log 2>&1 < /dev/null &"
    )
    run.need(hold.ok, "the guest holds setup open and asks the proxy in a loop", hold.stderr)
    started = time.monotonic()
    held: str | None = None
    try:
        window.set_secrets([side, name])
    except TaritApiError as error:
        held = str(error)
    held_for = time.monotonic() - started
    window.run("touch /tmp/window.stop; sleep 3; rm -f /etc/hosts.tarit-tmp")
    log = window.run("cat /tmp/window.log").stdout
    asks = log.count("===")
    run.check(held is not None and held_for >= 10, "the change fails once setup times out",
              f"{held!r} after {held_for:.1f}s")
    run.check(asks >= 20, "the guest asked the proxy throughout the setup", f"{asks} requests")
    run.check(f"tok {REDACTED}" not in log, "and never got the new secret before setup finished",
              log[:400])
    run.check(window.secrets() == [side], "the stored binding stays the previous one", window.secrets())
    run.check(window.set_secrets([side, name]) == sorted([side, name]), "the same change applies once setup can run")
    run.check(wait_for(lambda: f"tok {REDACTED}" in fetch(window).stdout, 15), "and then the secret is used")
    window.delete()
    run.sandboxes.remove(window)
    run.refused(
        409,
        "changing a bound secret to another bound secret's host",
        lambda: secrets.put(side, "tarit-e2e-side", hosts=[side_host, host]),
    )
    run.check(secrets.get(side).hosts == (side_host,), "and the secret keeps its hosts", secrets.get(side).hosts)
    sbx.set_secrets([name])

    sbx.set_egress([])
    denied = sbx.run(f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 20 {url}")
    run.check(denied.stdout.strip() == "403", "a host the egress policy no longer allows gets 403", denied.stdout)
    sbx.set_egress([f"{host}:443"])
    moved = f"other-{uuid.uuid4().hex[:6]}.example.com"
    secrets.put(name, token, hosts=[moved], header="X-Tarit-E2e", format="tok {value}")
    moved_status = sbx.run(f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 20 {url}").stdout.strip()
    run.check(moved_status in ("403", "000"), "a secret rotated away from the host is not sent to it", moved_status)
    rotated = f"tarit-e2e-{uuid.uuid4().hex}"
    secrets.put(name, rotated, hosts=[host], header="X-Tarit-E2e", format="tok {value}")
    # The host came back to the secret: the guest gets its hosts entry again
    # within a reconcile tick. Only the current value is redacted, so a
    # redacted echo means the new one was sent.
    run.check(
        wait_for(lambda: f"tok {REDACTED}" in fetch(sbx).stdout, 15),
        "a replaced secret is used once its host is back",
    )

    child = sbx.fork()
    run.adopt(child)
    run.check(child.secrets() == [name], "a fork inherits the binding", child.secrets())
    run.check(wait_for(lambda: f"tok {REDACTED}" in fetch(child).stdout, 20), "and uses it through its own proxy")

    sbx.hibernate()
    run.check(wait_for(lambda: f"tok {REDACTED}" in fetch(sbx).stdout, 20), "the binding works again after a wake")

    run.check(sbx.set_secrets([]) == [], "a binding can be removed")
    run.check(f" {host}" not in sbx.run("cat /etc/hosts").stdout, "which removes the guest's hosts entry")
    run.check(not fetch(sbx).ok, "after which the host is out of reach")

    secrets.delete(name)
    run.secrets.remove(name)
    run.check(wait_for(lambda: f"tok {REDACTED}" not in fetch(child).stdout, 15), "a deleted secret is no longer sent")

    run.refused(400, "binding an unknown secret", lambda: sbx.set_secrets(["no-such-secret"]))
    before = run.vm_count()
    run.refused(
        400,
        "creating a sandbox with an unknown secret",
        lambda: Sandbox.create(secrets=["no-such-secret"], client=run.client),
    )
    run.check(run.vm_count() == before, "leaves no sandbox behind")


def stage_exits(run: Run) -> None:
    http = run.client.raw.get_httpx_client()
    exits = http.get("/v1/egress-exits").json()["exits"]
    run.need(bool(exits), "the node lists its egress exits", exits)
    name, address = exits[0]["name"], exits[0]["address"]
    host = run.args.egress_host
    sbx = run.sandbox(egress=[f"{host}:443"], egress_exit=name)
    run.check(sbx.egress_exit() == name, "a sandbox is created on an exit", sbx.egress_exit())

    def nat_rule() -> str:
        listing = subprocess.run(
            ["nft", "list", "chain", "ip", "taritd_nat", "post"], capture_output=True, text=True, check=False
        ).stdout
        # The guest's address is in its own NAT rule only.
        guest = sbx.run("ip -4 -o addr show dev eth0 | awk '{split($4, a, \"/\"); print a[1]}'").stdout.strip()
        return next((line.strip() for line in listing.splitlines() if f"saddr {guest} " in line), "")

    can_read_nft = os.geteuid() == 0 and shutil.which("nft") is not None
    if can_read_nft:
        run.check(f"snat to {address}" in nat_rule(), "its traffic is SNATed to the exit's address", nat_rule())
    else:
        run.note("not root or no nft: NAT rule checks skipped")
    # The policy allows only the host on 443, not a resolver: use the
    # address taritd resolved for it.
    resolved = next(iter(sbx.egress().rules[0].addresses), "")
    reach = sbx.run(
        f"curl -sS -o /dev/null -w '%{{http_code}}' --max-time 20 --resolve {host}:443:{resolved} https://{host}/"
    )
    run.check(reach.stdout.strip().startswith(("2", "3")), f"it reaches {host} through the exit", reach.stdout)

    sbx.set_egress_exit(None)
    run.check(sbx.egress_exit() is None, "it can go back to the default")
    if can_read_nft:
        run.check(
            nat_rule().endswith("masquerade") or " masquerade " in nat_rule(),
            "with a masquerade rule again",
            nat_rule(),
        )
    sbx.set_egress_exit(name)
    child = sbx.fork()
    run.adopt(child)
    run.check(child.egress_exit() == name, "a fork leaves from its source's exit", child.egress_exit())
    sbx.hibernate()
    sbx.resume()
    run.check(sbx.egress_exit() == name, "and so does a sandbox after a wake")
    if can_read_nft:
        run.check(f"snat to {address}" in nat_rule(), "with the exit's rule on its new network", nat_rule())
    run.refused(400, "an exit the node does not have", lambda: sbx.set_egress_exit("no-such-exit"))
    wire_check_exit(run, exits)


def outgoing_syns(uplink: str, action: Callable[[], object]) -> list[tuple[str, str]]:
    """(source, destination) addresses of TCP SYNs to port 443 leaving the uplink during `action`."""
    capture = subprocess.Popen(
        ["tcpdump", "-n", "-l", "-i", uplink, "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn and dst port 443"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    time.sleep(1.5)
    try:
        action()
        time.sleep(1.5)
    finally:
        capture.terminate()
    output, _ = capture.communicate(timeout=10)
    syns = []
    for line in output.splitlines():
        # "12:00:00.000 IP 192.0.2.9.40000 > 1.2.3.4.443: Flags [S], ..."
        parts = line.split()
        if "IP" in parts and ">" in parts:
            at = parts.index(">")
            source, destination = parts[at - 1].rsplit(".", 1)[0], parts[at + 1].rstrip(":").rsplit(".", 1)[0]
            syns.append((source, destination))
    return syns


def wire_check_exit(run: Run, exits: list[dict[str, Any]]) -> None:
    """With an exit other than the host's address, look at the packets that leave the host."""
    default = os.environ.get("SANDBOX_E2E_DEFAULT_ADDRESS", "")
    uplink = os.environ.get("SANDBOX_E2E_UPLINK", "")
    second = next((item for item in exits if item["address"] != default), None)
    if second is None or not uplink or os.geteuid() != 0 or shutil.which("tcpdump") is None:
        run.note("no second exit address, not root, or no tcpdump: wire checks skipped")
        return
    name, address = second["name"], second["address"]
    host = urlsplit(run.args.echo_url).hostname or ""
    secrets = Secrets(client=run.client)
    secret = f"e2e-exit-{uuid.uuid4().hex[:8]}"
    run.secrets.append(secret)
    secrets.put(secret, "exit-token", hosts=[host], header="X-Tarit-E2e")
    sbx = run.sandbox(egress=[f"{host}:443"], egress_exit=name, secrets=[secret])
    resolved = next(iter(sbx.egress().rules[0].addresses), "")
    direct = f"curl -sS -o /dev/null --max-time 20 --resolve {host}:443:{resolved} https://{host}/"
    syns = outgoing_syns(uplink, lambda: sbx.run(direct, timeout=40))
    sources = {source for source, destination in syns if destination == resolved}
    run.check(sources == {address}, f"a direct call leaves the host from exit {name} ({address})", syns)
    through_proxy = f"curl -sS -o /dev/null --max-time 20 {run.args.echo_url}"
    syns = outgoing_syns(uplink, lambda: sbx.run(through_proxy, timeout=40))
    from_host = [source for source, _ in syns if source == default]
    run.check(any(source == address for source, _ in syns), "and so does a credentialed call through the proxy", syns)
    run.check(not from_host, "neither leaves from the host's default address", syns)

    # A fork whose child id is an existing VM's is refused, and that VM keeps
    # its network: its exit, its NAT rule and the address its packets leave
    # from. Preparing the child's exit must not touch it.
    bystander = run.sandbox(egress=[f"{host}:443"])
    guest = bystander.run("ip -4 -o addr show dev eth0 | awk '{split($4, a, \"/\"); print a[1]}'").stdout.strip()

    def bystander_rule() -> str:
        listing = subprocess.run(
            ["nft", "list", "chain", "ip", "taritd_nat", "post"], capture_output=True, text=True, check=False
        ).stdout
        return next((line.strip() for line in listing.splitlines() if f"saddr {guest} " in line), "")

    before = bystander_rule()
    http = run.client.raw.get_httpx_client()
    collision = http.post(f"/v1/vms/{sbx.id}/fork", json={"id": str(bystander.id)}, timeout=190.0)
    run.check(
        collision.status_code in (400, 409), "a fork naming an existing VM as its child is refused", collision.text
    )
    run.check(bystander.egress_exit() is None, "the existing VM keeps its exit", bystander.egress_exit())
    run.check(bystander_rule() == before and "masquerade" in before, "and its NAT rule", bystander_rule())
    bystander_resolved = next(iter(bystander.egress().rules[0].addresses), "")
    syns = outgoing_syns(
        uplink,
        lambda: bystander.run(
            f"curl -sS -o /dev/null --max-time 20 --resolve {host}:443:{bystander_resolved} https://{host}/", timeout=40
        ),
    )
    sources = {source for source, destination in syns if destination == bystander_resolved}
    run.check(sources == {default}, "and its packets still leave from the default address", syns)


def stage_events(run: Run) -> None:
    sbx = run.sandbox()
    sbx.hibernate()
    sbx.resume()
    sbx.delete()
    run.sandboxes.remove(sbx)
    http = run.client.raw.get_httpx_client()

    def page(after: int) -> list[dict[str, Any]]:
        response = http.get("/v1/events", params={"after": after, "vm_id": str(sbx.id), "limit": 100})
        response.raise_for_status()
        events: list[dict[str, Any]] = response.json()["events"]
        return events

    events: list[dict[str, Any]] = []
    deadline = time.monotonic() + 10
    # Status writes can land just after the calls return.
    while not (events and events[-1]["status"] == "stopped") and time.monotonic() < deadline:
        events.extend(page(int(events[-1]["cursor"]) if events else 0))
        time.sleep(0.2)
    statuses = [event["status"] for event in events]
    cursors = [int(event["cursor"]) for event in events]
    run.need(len(events) >= 4, "the sandbox's events are in the feed", events)
    run.check(all(event["vm_id"] == str(sbx.id) for event in events), "and name only it")
    run.check(statuses[0] in ("creating", "running"), "the feed starts with the new sandbox", statuses)
    wanted = ["running", "hibernated", "running", "stopped"]
    run.check(statuses[-4:] == wanted, "then hibernated, running again and stopped, in order", statuses)
    run.check(cursors == sorted(set(cursors)), "with cursors that only go up", cursors)
    # The SDK resumes from a cursor, exactly after it.
    rest = sbx.events(after=cursors[0])
    again = [next(rest).cursor for _ in range(len(cursors) - 1)]
    rest.close()
    run.check(again == cursors[1:], "a cursor resumes exactly after itself", again)


def stage_env(run: Run) -> None:
    sbx = run.sandbox(env={"TARIT_E2E": "from the vm", "QUOTED": "it's $HOME; `x`"})
    run.check(sbx.env() == {"TARIT_E2E": "from the vm", "QUOTED": "it's $HOME; `x`"}, "a sandbox starts with its env")
    shown = sbx.run('printf \'%s|%s\' "$TARIT_E2E" "$QUOTED"').stdout
    run.check(shown == "from the vm|it's $HOME; `x`", "a command gets it, exactly", shown)
    shown = sbx.run('printf %s "$TARIT_E2E"', env={"TARIT_E2E": "from the command"}).stdout
    run.check(shown == "from the command", "a command's own env wins", shown)

    pty = sbx.pty()
    try:
        pty.write("printf '<%s>' \"$TARIT_E2E\"; exit\n")
        output = b""
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            message = pty.read(timeout=10)
            if isinstance(message, PtyData):
                output += message.data
            elif isinstance(message, PtyExit):
                break
        run.check(b"<from the vm>" in output, "a PTY shell gets it too", output[-300:])
    finally:
        pty.close()

    child = sbx.fork()
    run.adopt(child)
    run.check(child.env() == sbx.env(), "a fork inherits it", child.env())
    sbx.hibernate()
    run.check(sbx.set_env({"OTHER": "1"}) == {"OTHER": "1"}, "it can be replaced while the sandbox sleeps")
    shown = sbx.run('printf \'%s|%s\' "${TARIT_E2E-unset}" "$OTHER"').stdout
    run.check(shown == "unset|1", "and the next command gets only the new one", shown)
    run.refused(400, "a variable name that is not an identifier", lambda: sbx.set_env({"1BAD": "x"}))


def stage_labels(run: Run) -> None:
    tag = uuid.uuid4().hex[:12]
    sbx = run.sandbox(labels={"e2e": tag, "role": "parent"})
    run.check(sbx.labels() == {"e2e": tag, "role": "parent"}, "a sandbox starts with its labels", sbx.labels())
    found = Sandbox.find({"e2e": tag}, client=run.client)
    run.check([item.id for item in found] == [sbx.id], "find returns it by label", found)
    run.check(dict(found[0].labels) == {"e2e": tag, "role": "parent"}, "with its labels", found)

    child = sbx.fork()
    run.adopt(child)
    run.check(child.labels() == sbx.labels(), "a fork inherits the labels", child.labels())
    child.set_labels({"e2e": tag, "role": "child"})
    by_role = Sandbox.find({"e2e": tag, "role": "child"}, client=run.client)
    run.check([item.id for item in by_role] == [child.id], "every given label must match", by_role)
    run.check(len(Sandbox.find({"e2e": tag}, client=run.client)) == 2, "a key alone matches both")
    run.refused(400, "a label key with upper-case letters", lambda: sbx.set_labels({"Bad": "x"}))

    child.run("echo kept > /root/kept")
    checkpoint = child.delete(checkpoint=True)
    run.sandboxes.remove(child)
    run.need(checkpoint is not None, "a delete can keep a checkpoint", checkpoint)
    assert checkpoint is not None
    run.remember(checkpoint)
    run.check(checkpoint.name == "before delete", "named for what it is", checkpoint)
    run.check(child.id not in [item.id for item in Sandbox.find({"e2e": tag}, client=run.client)], "the VM is gone")
    restored = Sandbox.restore(checkpoint, client=run.client)
    run.adopt(restored)
    shown = restored.run("cat /root/kept").stdout.strip()
    run.check(shown == "kept", "and a new sandbox starts from the checkpoint", shown)


def stage_usage(run: Run) -> None:
    sbx = run.sandbox()
    run.check(sbx.run("true").ok, "a sandbox runs a command")
    http = run.client.raw.get_httpx_client()

    def usage(**params: str) -> list[dict[str, Any]]:
        response = http.get("/v1/usage", params=params)
        response.raise_for_status()
        rows: list[dict[str, Any]] = response.json()
        return rows

    vm = str(sbx.id)
    # Usage is written as each metering window closes.
    run.check(
        # A node not started by e2e_sandbox.sh meters every 30 s by default, and a fleet
        # flushes within 10 s more.
        wait_for(lambda: any(row.get("vm_runtime_seconds", 0) > 0 for row in usage(vm_id=vm)), 60),
        "a running sandbox's runtime is metered per VM",
    )
    rows = usage(vm_id=vm)
    run.check(len(rows) == 1 and rows[0].get("vm_id") == vm, "one row, for that VM", rows)
    run.check(rows[0].get("exec_count", 0) >= 1, "with its command", rows)
    shape = sbx.info()
    seconds = rows[0]["vm_runtime_seconds"]
    run.check(
        abs(rows[0]["vcpu_seconds"] - seconds * shape.vcpus) < 1e-6
        and abs(rows[0]["memory_mib_seconds"] - seconds * shape.memory_mib) < 1e-3
        and rows[0]["unshaped_runtime_seconds"] == 0,
        "and with the VM's shape in vCPU and memory time",
        rows,
    )
    sbx.hibernate()
    sbx.resume()
    sbx.delete()
    run.sandboxes.remove(sbx)
    wait_for(lambda: usage(vm_id=vm)[0]["vm_runtime_seconds"] > seconds, 10)
    after = usage(vm_id=vm)
    run.check(
        after[0]["vm_runtime_seconds"] > seconds
        and abs(after[0]["vcpu_seconds"] - after[0]["vm_runtime_seconds"] * shape.vcpus) < 1e-6
        and abs(after[0]["memory_mib_seconds"] - after[0]["vm_runtime_seconds"] * shape.memory_mib) < 1e-3,
        "hibernate, resume and delete keep the shape in every window",
        after,
    )
    per_vm = usage(group_by="vm")
    run.check(any(row.get("vm_id") == vm for row in per_vm), "group_by=vm lists it among the tenant's VMs")
    by_key = usage()
    run.check(bool(by_key) and all("vm_id" not in row for row in by_key), "the default stays one row per key", by_key)
    response = http.get("/v1/usage", params={"group_by": "host"})
    run.check(response.status_code == 400, "an unknown grouping is refused with 400", response.status_code)


def stage_recordings(run: Run) -> None:
    sbx = run.sandbox(record=True)
    sbx.run("echo recorded-output; exit 3")
    sbx.files.write("/root/recorded.txt", "hello")
    pty = sbx.pty()
    try:
        pty.write("echo from-the-shell; exit\n")
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if isinstance(pty.read(timeout=10), PtyExit):
                break
    finally:
        pty.close()

    def by_kind() -> dict[str, list[Any]]:
        found: dict[str, list[Any]] = {}
        for item in sbx.recordings():
            found.setdefault(item.kind, []).append(item)
        return found

    # A shell's recording is closed when its relay ends, just after the session.
    run.check(
        wait_for(lambda: all(by_kind().get(kind) for kind in ("exec", "pty", "file")), 10),
        "a command, a shell and a file write are each recorded",
        by_kind(),
    )
    kinds = by_kind()
    command = next((item for item in kinds.get("exec", []) if "recorded-output" in item.summary), None)
    run.need(command is not None, "the command's recording names it", kinds.get("exec"))
    assert command is not None
    lines = [json.loads(line) for line in sbx.recording(command).decode().splitlines()]
    run.check(lines[0].get("kind") == "exec", "it starts with a header", lines[:1])
    run.check(any("recorded-output" in line.get("stdout", "") for line in lines), "holds the output", lines)
    run.check(lines[-1].get("exit_code") == 3, "and ends with the exit code", lines[-1:])

    shell = kinds["pty"][0]
    cast = sbx.recording(shell).decode().splitlines()
    header = json.loads(cast[0])
    events = [json.loads(line) for line in cast[1:]]
    run.check(header.get("version") == 2, "a shell is recorded as asciicast v2", header)
    run.check(any(event[1] == "o" and "from-the-shell" in event[2] for event in events), "with its output", events[:5])
    run.check(not any(event[1] == "i" for event in events), "but not its input unless asked for", events[:5])
    sbx.set_recording(True, pty_input=True)
    with_input = sbx.pty()
    try:
        with_input.write("echo typed-in; exit\n")
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if isinstance(with_input.read(timeout=10), PtyExit):
                break
    finally:
        with_input.close()

    def input_recorded() -> bool:
        newest = sbx.recordings(kind="pty")[0]
        return any(json.loads(line)[1] == "i" for line in sbx.recording(newest).decode().splitlines()[1:])

    run.check(wait_for(input_recorded, 10), "with pty_input on, the shell's input is recorded too")

    write = next((item for item in kinds["file"] if "/root/recorded.txt" in item.summary), None)
    run.need(write is not None, "the file write is recorded with its path", kinds["file"])
    assert write is not None
    document = json.loads(sbx.recording(write))
    run.check(document.get("operation") == "write" and document.get("bytes") == 5, "with its size", document)
    run.check("hello" not in json.dumps(document), "but not the file's content", document)

    # A VM's environment reaches its shells, but never a recording: not the
    # cast's header, not its summary, with PTY input recording off.
    value = f"synthetic-{uuid.uuid4().hex}"
    secretive = run.sandbox(record=True, env={"E2E_SENSITIVE": value})
    session = secretive.pty()
    try:
        session.write('printf "len=%s\\n" "${#E2E_SENSITIVE}"; exit\n')
        printed = ""
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            chunk = session.read(timeout=10)
            if isinstance(chunk, PtyExit):
                break
            if isinstance(chunk, PtyData):
                printed += chunk.data.decode(errors="replace")
    finally:
        session.close()
    run.check(f"len={len(value)}" in printed, "a recorded shell has the VM's environment", printed[-200:])
    run.check(wait_for(lambda: bool(secretive.recordings(kind="pty")), 10), "and is recorded")
    recorded = secretive.recordings(kind="pty")[0]
    cast = secretive.recording(recorded).decode()
    run.check(value not in cast, "the recording holds none of the environment's values", cast[:400])
    run.check(value not in recorded.summary, "nor does its summary", recorded.summary)
    secretive.delete()
    run.sandboxes.remove(secretive)

    sbx.set_recording(False)
    before = len(sbx.recordings())
    sbx.run("echo not-recorded")
    run.check(len(sbx.recordings()) == before, "nothing is recorded once it is off")


def stage_volumes(run: Run) -> None:
    http = run.client.raw.get_httpx_client()
    tag = uuid.uuid4().hex[:8]
    size = 64 * 1024 * 1024

    def create_volume(name: str, source: str | None = None, volume_id: str | None = None) -> Any:
        body: dict[str, Any] = {"name": name, "size_bytes": size}
        if source is not None:
            body["source_volume_id"] = source
        if volume_id is not None:
            body["id"] = volume_id
        return http.post("/v1/volumes", json=body, timeout=190.0)

    response = create_volume(f"e2e-{tag}")
    run.need(response.status_code == 201, "a volume is created", response.text)
    volume = response.json()["id"]
    run.volumes.append(volume)
    run.check(response.json()["capabilities"]["clones"] is True, "local volumes can be cloned", response.json())

    mount = {"volume_id": volume, "mode": "read_write", "mount_path": "/workspace", "format": "ext4"}
    sbx = run.sandbox(options={"volumes": [mount]})
    fstype = sbx.run("findmnt -n -o FSTYPE /workspace").stdout.strip()
    run.check(fstype == "ext4", "a new volume is formatted and mounted at its mount_path", fstype)
    payload = os.urandom(2 * 1024 * 1024)
    sbx.files.write("/workspace/input", payload)
    # Disconnect after the guest has acknowledged the write, before the
    # command exits. Its process must go away and the synced bytes must stay.
    stream = sbx.stream("cp /workspace/input /workspace/output && sync && echo synced && exec sleep 300")
    try:
        first = next(stream)
        run.need(isinstance(first, Started), "the writer starts", first)
        ack = next(stream)
        run.need(isinstance(ack, Stdout) and ack.data.strip() == "synced", "the guest synced its copy", ack)
    finally:
        stream.close()
    run.check(wait_for(lambda: not alive(sbx, first.pid), 10), "disconnecting stops the writer")
    run.check(sbx.files.read("/workspace/output") == payload, "the mounted file survives the disconnect")
    attached = create_volume(f"e2e-{tag}-early", volume)
    run.check(attached.status_code == 409, "a volume that a VM has attached is not copied", attached.text)

    sbx.delete()
    run.sandboxes.remove(sbx)
    reopened = run.sandbox(options={"volumes": [{k: v for k, v in mount.items() if k != "format"}]})
    digest = reopened.run("sha256sum /workspace/output").stdout.split()
    run.check(digest[:1] == [hashlib.sha256(payload).hexdigest()], "a fresh VM reads the synced bytes", digest)
    run.check(reopened.run("echo kept > /workspace/note && sync").ok, "the reattached volume is writable")
    reopened.delete()
    run.sandboxes.remove(reopened)
    # Retries of one copy, sent together, as a client that timed out would.
    copy = str(uuid.uuid4())
    run.volumes.append(copy)
    answers: list[Any] = []
    workers = [
        threading.Thread(target=lambda: answers.append(create_volume(f"e2e-{tag}-copy", volume, copy)))
        for _ in range(4)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    codes = sorted(answer.status_code for answer in answers)
    run.check(
        any(code in (200, 201) for code in codes) and all(code in (200, 201, 409) for code in codes),
        "concurrent retries of one copy succeed or are told to retry",
        codes,
    )
    response = create_volume(f"e2e-{tag}-copy", volume, copy)
    run.need(response.status_code in (200, 201), "once detached it is copied", response.text)
    state = http.get(f"/v1/volumes/{volume}").json()["status"]
    run.check(state == "available", "and the source is available again", state)
    reader = run.sandbox(options={"volumes": [{"volume_id": copy, "mode": "read_only", "mount_path": "/data"}]})
    shown = reader.run("cat /data/note").stdout.strip()
    run.check(reader.files.read("/data/output") == payload, "the clone retains the guest's binary file")
    run.check(shown == "kept", "the copy holds what was written, already formatted", shown)
    run.check(not reader.run("touch /data/new").ok, "a read-only attachment is mounted read-only")

    before = run.vm_count()
    run.refused(
        400,
        "a relative mount_path",
        lambda: Sandbox.create(
            options={"volumes": [{"volume_id": copy, "mode": "read_only", "mount_path": "data"}]},
            client=run.client,
        ),
    )
    run.check(run.vm_count() == before, "leaves no sandbox behind")


def guest_fetch(sandbox: Sandbox, url: str) -> Any:
    return sandbox.run(f"curl -sS --max-time 20 -H 'X-Tarit-E2e: from-guest' {url}", timeout=40)


def stage_rotation(run: Run) -> None:
    """Rotate a bound secret while the guest uses it, while the VM forks and while it hibernates.

    The proxy redacts only a secret's current value in what comes back. A
    request sent with an older value and answered after a rotation would show
    that value to the guest in clear, so every value is looked for in what
    the guest received.
    """
    url = run.args.echo_url
    host = urlsplit(url).hostname or ""
    secrets = Secrets(client=run.client)
    name = f"e2e-rot-{uuid.uuid4().hex[:8]}"
    prefix = f"tarit-rot-{uuid.uuid4().hex[:6]}-"
    values: list[str] = []
    lock = threading.Lock()

    def rotate(number: int) -> None:
        value = f"{prefix}{number:03d}"
        with lock:
            values.append(value)
        secrets.put(name, value, hosts=[host], header="X-Tarit-E2e", format="tok {value}")

    def rotate_many(first: int, count: int) -> None:
        for number in range(first, first + count):
            rotate(number)
            time.sleep(0.2)

    run.secrets.append(name)
    rotate(0)
    sbx = run.sandbox(secrets=[name], egress=[f"{host}:443"])
    run.need(
        wait_for(lambda: f"tok {REDACTED}" in guest_fetch(sbx, url).stdout, 20),
        "the guest uses the secret through the proxy",
    )
    loop = (
        "setsid sh -c 'while [ ! -e /tmp/rot.stop ]; do "
        f"curl -sS --max-time 10 -H \"X-Tarit-E2e: from-guest\" {url}; echo; echo ===; done' "
        "> /tmp/rot.log 2>&1 < /dev/null &"
    )
    run.need(sbx.run(loop).ok, "the guest calls the host in a loop")

    rotate_many(1, 15)
    rotations = threading.Thread(target=rotate_many, args=(100, 10))
    rotations.start()
    child = sbx.fork()
    rotations.join()
    run.adopt(child)
    rotations = threading.Thread(target=rotate_many, args=(200, 10))
    rotations.start()
    sbx.hibernate()
    rotations.join()
    rotate(300)
    run.check(sbx.run("true").ok, "the source wakes after rotating while it hibernated")
    time.sleep(5)

    for sandbox, label in ((sbx, "source"), (child, "fork")):
        sandbox.run("touch /tmp/rot.stop")
        time.sleep(1)
        log = sandbox.run("cat /tmp/rot.log").stdout
        asks = log.count("===")
        leaked = sorted(value for value in values if value in log)
        run.check(asks >= 10, f"the {label} kept calling the host through the rotations", asks)
        run.check(not leaked, f"the {label} never saw a value of the secret, old or new", leaked[:3])
        run.check(f"tok {REDACTED}" in log, f"and its requests carried the secret", log[:300])
        run.check(
            wait_for(lambda: f"tok {REDACTED}" in guest_fetch(sandbox, url).stdout, 20),
            f"the {label} sends the last value once the rotations stop",
        )
    run.check(child.secrets() == [name], "the fork kept the binding through the rotations", child.secrets())


def stage_tenants(run: Run) -> None:
    """Two tenants allow the same host and bind secrets of the same name for it.

    Each tenant's secret has its own header format, so a request carrying the
    other tenant's secret shows the other prefix even though the value itself
    is redacted.
    """
    keys = [key for key in os.environ.get("SANDBOX_E2E_TENANT_KEYS", "").split(",") if key]
    run.need(len(keys) == 2, "two tenant keys are configured in SANDBOX_E2E_TENANT_KEYS", len(keys))
    url = run.args.echo_url
    host = urlsplit(url).hostname or ""
    name = f"e2e-shared-{uuid.uuid4().hex[:8]}"
    prefixes = ("a-tok", "b-tok")
    clients = [TaritClient(run.args.url, key) for key in keys]
    vaults = [Secrets(client=client) for client in clients]
    sandboxes: list[Sandbox] = []
    try:
        for vault, prefix in zip(vaults, prefixes):
            vault.put(name, f"tarit-{prefix}-{uuid.uuid4().hex}", hosts=[host], header="X-Tarit-E2e",
                      format=prefix + " {value}")
        for client in clients:
            options: dict[str, Any] = {"secrets": [name], "egress": [f"{host}:443"]}
            if run.args.image is not None:
                options["image"] = run.args.image
            sandboxes.append(Sandbox.create(client=client, **options))
        for sandbox, own, other in ((sandboxes[0], *prefixes), (sandboxes[1], *reversed(prefixes))):
            body = guest_fetch(sandbox, url).stdout
            run.check(f"{own} {REDACTED}" in body, f"a {own[0]} sandbox sends its own tenant's secret", body[:300])
            run.check(other not in body, "and never the other tenant's", body[:300])
            run.check("tarit-" not in body.replace(REDACTED, ""), "and sees no value", body[:300])

        first, second = sandboxes
        foreign = clients[1].raw.get_httpx_client()
        run.check(foreign.get(f"/v1/vms/{first.id}").status_code in (403, 404),
                  "a tenant cannot read the other's sandbox")
        run.check(foreign.post(f"/v1/vms/{first.id}/exec", json={"command": "true"}).status_code in (403, 404),
                  "nor run a command in it")
        run.check(foreign.get(f"/v1/vms/{first.id}/secrets").status_code in (403, 404),
                  "nor read its secret binding")

        first.set_egress([])
        status = first.run(f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 20 {url}").stdout.strip()
        run.check(status in ("403", "000"), "one tenant closing the host shuts out only its sandbox", status)
        run.check(f"b-tok {REDACTED}" in guest_fetch(second, url).stdout,
                  "while the other tenant's sandbox still reaches it with its secret")
        vaults[0].delete(name)
        run.check(
            wait_for(lambda: f"b-tok {REDACTED}" in guest_fetch(second, url).stdout, 15),
            "and deleting one tenant's secret leaves the other's of the same name in use",
        )
    finally:
        for sandbox in sandboxes:
            try:
                sandbox.delete()
            except Exception as error:  # noqa: BLE001 - report and keep cleaning
                print(f"  warning: could not delete sandbox {sandbox.id}: {error}", flush=True)
        for client in clients:
            client.raw.get_httpx_client().delete(f"/v1/secrets/{name}")
            client.close()


def snat_rules() -> str:
    return subprocess.run(
        ["nft", "list", "chain", "ip", "taritd_nat", "post"], capture_output=True, text=True, check=False
    ).stdout


def guest_address(sandbox: Sandbox) -> str:
    return sandbox.run("ip -4 -o addr show dev eth0 | awk '{split($4, a, \"/\"); print a[1]}'").stdout.strip()


def stage_races(run: Run) -> None:
    """A fork of sixteen on a named exit, and wakes racing deletes."""
    http = run.client.raw.get_httpx_client()
    exits = http.get("/v1/egress-exits").json()["exits"]
    run.need(bool(exits), "the node lists its egress exits", exits)
    name, address = exits[-1]["name"], exits[-1]["address"]
    host = run.args.egress_host
    source = run.sandbox(egress=[f"{host}:443"], egress_exit=name)
    children = source.fork_many(16)
    run.adopt(*children)
    run.check(len(children) == 16, "a fork of sixteen starts sixteen children", len(children))
    run.check(all(child.egress_exit() == name for child in children), "every child is on the source's exit")
    can_read_nft = os.geteuid() == 0 and shutil.which("nft") is not None
    addresses = {child.id: guest_address(child) for child in children}
    run.check(len(set(addresses.values())) == 16, "each child has its own address", sorted(addresses.values()))
    if can_read_nft:
        rules = snat_rules()
        missing = [ip for ip in addresses.values() if not any(
            f"saddr {ip} " in line and f"snat to {address}" in line for line in rules.splitlines())]
        run.check(not missing, f"each child's traffic is SNATed to {address}", missing[:4])
    uplink = os.environ.get("SANDBOX_E2E_UPLINK", "")
    resolved = next(iter(source.egress().rules[0].addresses), "")
    if uplink and resolved and shutil.which("tcpdump"):
        def connect_all() -> None:
            for child in children:
                child.run(f"timeout 3 bash -c 'exec 3<>/dev/tcp/{resolved}/443' || true", timeout=15)
        sources = {syn[0] for syn in outgoing_syns(uplink, connect_all) if syn[1] == resolved}
        run.check(sources == {address}, f"and every child's packets leave from {address}", sorted(sources))
    for child in children:
        child.delete()
        run.sandboxes.remove(child)
    if can_read_nft:
        rules = snat_rules()
        # A pool VM may already have one of their addresses, with a default rule of its own: only the exit's count.
        left = [ip for ip in addresses.values() if any(
            f"saddr {ip} " in line and f"snat to {address}" in line for line in rules.splitlines())]
        run.check(not left, "deleting the children removes every one of their rules", left[:4])
        run.check(f"saddr {guest_address(source)} " in rules, "and keeps the source's")

    before = run.vm_count()
    for attempt in range(6):
        sbx = run.sandbox()
        sbx.hibernate()
        outcome: dict[str, object] = {}

        def wake() -> None:
            try:
                outcome["exec"] = sbx.run("echo up").stdout
            except TaritApiError as error:
                outcome["exec"] = error.status_code
                outcome["exec_error"] = str(error)

        def remove() -> None:
            time.sleep(0.05 * attempt)
            try:
                sbx.delete()
                outcome["delete"] = 204
            except TaritApiError as error:
                outcome["delete"] = error.status_code

        threads = [threading.Thread(target=wake), threading.Thread(target=remove)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=200)
        run.check(outcome.get("delete") == 204, f"race {attempt}: the delete succeeds", outcome)
        # Woken before the delete, or told the sandbox is gone: never a
        # retry hint for a sandbox that no longer exists.
        run.check(outcome.get("exec") in ("up\n", 404), f"race {attempt}: the wake ends cleanly", outcome)
        run.sandboxes.remove(sbx)
        gone = http.get(f"/v1/vms/{sbx.id}").status_code
        run.check(gone == 404, f"race {attempt}: the sandbox is gone", gone)
        leftover = subprocess.run(["pgrep", "-f", str(sbx.id)], capture_output=True, text=True).stdout.split()
        run.check(not leftover, f"race {attempt}: no VMM process of it is left", leftover)
    run.check(run.vm_count() == before, "the races leave no sandbox behind", run.vm_count())


def stage_churn(run: Run) -> None:
    """Every lifecycle operation against every other on the same sandbox, then a delete in the middle of it.

    Losing a race is fine. Being told so with an internal error, or ending up with a sandbox that answers
    wrongly, is not.
    """
    http = run.client.raw.get_httpx_client()
    before = run.vm_count()
    seconds = 6.0
    counts: dict[str, dict[int, int]] = {}
    lock = threading.Lock()

    def churn(number: int) -> None:
        sbx = run.sandbox()
        base = f"/v1/vms/{sbx.id}"
        http.put(f"{base}/files", params={"path": "/marker"}, content=str(number).encode()).raise_for_status()
        first = http.post(f"{base}/snapshot", json={}, timeout=190.0)
        run.check(first.status_code == 200, f"sandbox {number} is snapshotted", first.text)
        snapshot = first.json().get("snapshot_id", "")
        made = [snapshot]
        stop = threading.Event()

        def fork() -> httpx.Response:
            response = http.post(f"{base}/fork", json={}, timeout=190.0)
            if response.status_code == 201:
                child = response.json()["vm"]["id"]
                marker = http.get(f"/v1/vms/{child}/files", params={"path": "/marker"}, timeout=60.0)
                if marker.status_code == 200 and marker.content != str(number).encode():
                    run.check(False, f"a fork of sandbox {number} holds its files", marker.content[:40])
                http.delete(f"/v1/vms/{child}", timeout=190.0)
            return response

        def take_snapshot() -> httpx.Response:
            response = http.post(f"{base}/snapshot", json={"diff": random.random() < 0.5}, timeout=190.0)
            if response.status_code == 200:
                made.append(response.json()["snapshot_id"])
            return response

        actions: dict[str, Callable[[], httpx.Response]] = {
            "exec": lambda: http.post(f"{base}/exec", json={"command": "sleep 0.05; cat /marker"}, timeout=60.0),
            "execute": lambda: http.post(
                "/v1/execute", json={"vm_id": str(sbx.id), "command": "cat /marker", "timeout_ms": 20000}, timeout=60.0
            ),
            "read": lambda: http.get(f"{base}/files", params={"path": "/marker"}, timeout=60.0),
            "write": lambda: http.put(f"{base}/files", params={"path": "/scratch"}, content=b"x" * 65536, timeout=60.0),
            "list": lambda: http.get(f"{base}/files/list", params={"path": "/"}, timeout=60.0),
            "status": lambda: http.get(f"{base}/status"),
            "balloon": lambda: http.put(f"{base}/balloon", json={"target_mib": random.choice([0, 32])}),
            "labels": lambda: http.put(f"{base}/labels", json={"labels": {"n": str(random.randrange(9))}}),
            "pause": lambda: http.post(f"{base}/pause", timeout=60.0),
            "resume": lambda: http.post(f"{base}/resume", timeout=60.0),
            "suspend": lambda: http.post(f"{base}/suspend", timeout=60.0),
            "hibernate": lambda: http.post(f"{base}/hibernate", timeout=190.0),
            "snapshot": take_snapshot,
            "rollback": lambda: http.post(f"{base}/rollback", json={"snapshot_id": snapshot}, timeout=190.0),
            "fork": fork,
        }

        def work(names: list[str]) -> None:
            while not stop.is_set():
                name = random.choice(names)
                try:
                    status = actions[name]().status_code
                except httpx.HTTPError as error:
                    # A read whose sandbox goes away after the first byte is cut short.
                    status = 0
                    if name != "read":
                        run.check(False, f"{name} is answered", repr(error))
                with lock:
                    tally = counts.setdefault(name, {})
                    tally[status] = tally.get(status, 0) + 1

        light = ["exec", "execute", "read", "write", "list", "status", "balloon", "labels"]
        heavy = ["pause", "resume", "resume", "suspend", "hibernate", "snapshot", "rollback", "fork"]
        threads = [threading.Thread(target=work, args=(names,)) for names in (light, light, light, heavy, heavy)]
        for thread in threads:
            thread.start()
        time.sleep(seconds)
        if number % 2 == 0:
            # The first half settles, and must still work. The last operation may have been a pause, which
            # requests already under way would otherwise wait out.
            stop.set()
            while any(thread.is_alive() for thread in threads):
                http.post(f"{base}/resume", timeout=60.0)
                time.sleep(0.2)

            def answers() -> bool:
                http.post(f"{base}/resume", timeout=60.0)
                reply = http.get(f"{base}/files", params={"path": "/marker"}, timeout=60.0)
                return reply.status_code == 200 and reply.content == str(number).encode()

            run.check(wait_for(answers, 20), f"sandbox {number} works after it, with its own files")
            # Which races each operation wins is chance, so every one gets a turn without any.
            refused = {}
            for name in ("exec", "execute", "write", "list", "snapshot", "rollback", "fork", "hibernate", "read"):
                reply = actions[name]()
                if not 200 <= reply.status_code < 300:
                    refused[name] = (reply.status_code, reply.text[:120])
            run.check(not refused, f"every operation works on sandbox {number} again", refused)
        gone = wait_for(lambda: http.delete(base, timeout=190.0).status_code in (204, 404), 30)
        run.check(gone, f"sandbox {number} is deleted" + ("" if stop.is_set() else " while requests are using it"))
        if gone:
            run.sandboxes.remove(sbx)
        time.sleep(0.3)
        stop.set()
        for thread in threads:
            thread.join(timeout=200)
        for name in dict.fromkeys(made):
            http.delete(f"/v1/snapshots/{name}", timeout=190.0)

    workers = [threading.Thread(target=churn, args=(number,)) for number in range(4)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    for name, tally in sorted(counts.items()):
        run.note(f"{name}: " + " ".join(f"{status}x{count}" for status, count in sorted(tally.items())))
    faults = [answer for answer in run.internal_errors() if answer[0] == "churn"]
    run.check(not faults, "none was answered with an internal error", faults[:6])
    run.check(wait_for(lambda: run.vm_count() == before, 20), "nothing is left behind", run.vm_count())


def documented_operations(document: str) -> dict[str, tuple[str, re.Pattern[str]]]:
    """operationId -> (method, path pattern), from the served OpenAPI document."""
    operations: dict[str, tuple[str, re.Pattern[str]]] = {}
    path = method = ""
    for line in document.split("\npaths:", 1)[1].splitlines():
        if re.match(r"[a-z]", line):
            break
        if found := re.match(r"  (/\S+):$", line):
            path = found[1]
        elif found := re.match(r"    (get|post|put|patch|delete):$", line):
            method = found[1].upper()
        elif found := re.match(r"      operationId: (\S+)$", line):
            operations[found[1]] = (method, re.compile(re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(path)) + "$"))
    return operations


def stage_surface(run: Run) -> None:
    """Every documented operation is served, and succeeds when used as documented.

    Calls what no other stage does, then checks the whole run against the server's own OpenAPI document.
    """
    http = run.client.raw.get_httpx_client()

    def call(status: int, method: str, path: str, **options: Any) -> Any:
        options.setdefault("timeout", 190.0)
        response = http.request(method, path, **options)
        run.check(response.status_code == status, f"{method} {re.sub(r'[0-9a-f-]{36}', '{id}', path)}", response.text[:200])
        kind = response.headers.get("content-type", "")
        return response.json() if response.content and kind.startswith("application/json") else response.text

    document = call(200, "GET", "/openapi.yaml")
    for path in ("/docs", "/health", "/livez", "/startupz", "/readyz", "/metrics"):
        call(200, "GET", path)
    for path in ("/v1/cluster", "/v1/warm-pool", "/v1/audit", "/v1/usage", "/v1/volumes", "/v1/snapshots"):
        call(200, "GET", path)

    sbx = run.sandbox(env={"A": "1"}, labels={"stage": "surface"})
    vm = f"/v1/vms/{sbx.id}"
    for name in ("", "/status", "/balloon", "/idle-policy", "/env", "/labels", "/recording", "/recordings", "/snapshots"):
        call(200, "GET", vm + name)
    call(200, "PUT", f"{vm}/balloon", json={"target_mib": 32})
    call(200, "PUT", f"{vm}/balloon", json={"target_mib": 0})
    call(200, "PUT", f"{vm}/idle-policy", json={"idle_timeout_secs": 3600})
    call(200, "PUT", f"{vm}/idle-policy", json={"idle_timeout_secs": None})
    call(200, "PUT", f"{vm}/env", json={"env": {"B": "2"}})
    call(200, "PUT", f"{vm}/labels", json={"labels": {"stage": "surface"}})
    call(200, "PUT", f"{vm}/recording", json={"enabled": True})

    # Commands: buffered, asynchronous and tracked.
    done = call(200, "POST", "/v1/execute", json={"vm_id": str(sbx.id), "command": "echo $((6*7))", "timeout_ms": 20000})
    run.check(done["stdout"].strip() == "42" and done["exit_code"] == 0, "execute returns the output", done)
    queued = call(202, "POST", "/v1/execute_async", json={"vm_id": str(sbx.id), "command": "echo later", "timeout_ms": 20000})

    def finished() -> bool:
        return bool(http.get(f"/v1/executions/{queued['id']}").json()["status"] == "completed")

    run.check(wait_for(finished, 20, 0.05), "an asynchronous execution completes")
    started = call(200, "POST", f"{vm}/exec", json={"command": "echo out; sleep 60", "background": True})
    command = f"{vm}/exec/{started['exec_id']}"
    call(200, "GET", command)
    run.check(wait_for(lambda: "out" in http.get(f"{command}/output").text, 10), "a tracked command's output is read")
    call(204, "POST", f"{command}/kill", json={"signal": "TERM"})
    run.check(wait_for(lambda: http.get(command, params={"wait_ms": 1000}).json()["status"] != "running", 10), "and it is killed")
    call(204, "DELETE", command)
    call(200, "GET", f"{vm}/exec")

    # Files.
    call(200, "PUT", f"{vm}/files", params={"path": "/data/a", "parents": True}, content=b"bytes")
    run.check(call(200, "GET", f"{vm}/files", params={"path": "/data/a"}) == "bytes", "a file reads back")
    call(200, "GET", f"{vm}/files/stat", params={"path": "/data/a"})
    call(204, "POST", f"{vm}/files/mkdir", json={"path": "/data/d"})
    call(204, "POST", f"{vm}/files/move", json={"from": "/data/a", "to": "/data/d/b"})
    call(200, "GET", f"{vm}/files/list", params={"path": "/data/d"})
    call(204, "DELETE", f"{vm}/files", params={"path": "/data", "recursive": True})

    # Terminals.
    with sbx.pty() as terminal:
        attached = [item["pty_id"] for item in call(200, "GET", f"{vm}/pty/sessions")["sessions"]]
        run.check(bool(attached), "an open terminal is listed", attached)
        run.answers.append((run.stage, "GET", f"{vm}/pty/{terminal.pty_id}/connect", 101))
    lease = call(201, "POST", f"{vm}/pty/sessions", json={"cols": 80, "rows": 24})["pty_id"]
    call(200, "GET", f"{vm}/pty/sessions/{lease}")
    call(200, "POST", f"{vm}/pty/sessions/{lease}/resize", json={"cols": 100, "rows": 30})
    call(204, "DELETE", f"{vm}/pty/sessions/{lease}")

    def recorded() -> list[Any]:
        return list(http.get(f"{vm}/recordings").json()["recordings"])

    if run.check_soon(lambda: bool(recorded()), 10, "what ran was recorded"):
        entry = recorded()[0]["id"]
        call(200, "GET", f"{vm}/recordings/{entry}")
        call(204, "DELETE", f"{vm}/recordings/{entry}")

    # State: pause, suspend, hibernate, snapshot, restore, rollback, fork, branches.
    call(204, "POST", f"{vm}/files/mkdir", json={"path": "/kept"})
    for name in ("pause", "resume", "suspend", "resume", "hibernate"):
        call(200, "POST", f"{vm}/{name}")
    run.check(sbx.run("test -d /kept").ok, "the sandbox kept its files through all of them")
    snapshot = call(200, "POST", f"{vm}/snapshot", json={"name": "surface"})["snapshot_id"]
    restored = call(201, "POST", "/v1/restore", json={"snapshot_id": snapshot})["id"]
    call(200, "POST", f"{vm}/rollback", json={"snapshot_id": snapshot})
    run.check(sbx.run("test -d /kept").ok, "and through a rollback")
    forked = call(201, "POST", f"{vm}/fork", json={})
    made = [restored, forked["vm"]["id"]]
    for child in made:
        body = http.get(f"/v1/vms/{child}/files/stat", params={"path": "/kept"}, timeout=60.0)
        run.check(body.status_code == 200, "a sandbox made from the snapshot has its files", body.text)
        call(204, "DELETE", f"/v1/vms/{child}")

    # A branch points at an artifact, which only a sandbox made from an image leaves.
    call(404, "POST", "/v1/branches", json={"name": "surface", "head_artifact_id": snapshot})
    call(204, "DELETE", f"/v1/snapshots/{snapshot}")
    image = os.environ.get("SANDBOX_E2E_IMAGE")
    if image:
        source = run.sandbox(image=image)
        call(204, "POST", f"/v1/vms/{source.id}/files/mkdir", json={"path": "/kept"})
        heads = [call(200, "POST", f"/v1/vms/{source.id}/snapshot", json={})["snapshot_id"] for _ in range(2)]
        branch = call(201, "POST", "/v1/branches", json={"name": "surface", "head_artifact_id": heads[0]})
        at = f"/v1/branches/{branch['branch_id']}"
        call(200, "GET", "/v1/branches")
        call(200, "GET", at)
        call(200, "PUT", at, json={"expected_revision": branch["revision"], "head_artifact_id": heads[1]})
        for name in ("restore", "fork"):
            child = call(201, "POST", f"{at}/{name}", json={})["id"]
            body = http.get(f"/v1/vms/{child}/files/stat", params={"path": "/kept"}, timeout=60.0)
            run.check(body.status_code == 200, f"a branch {name} has the files of its head", body.text)
            call(204, "DELETE", f"/v1/vms/{child}")
        call(204, "DELETE", at)
        for head in reversed(heads):
            call(204, "DELETE", f"/v1/snapshots/{head}")

    # Volumes: a copy, a write to the original, and back.
    size = 16 * 1024 * 1024
    volume = call(201, "POST", "/v1/volumes", json={"name": f"s-{uuid.uuid4().hex[:8]}", "size_bytes": size})
    run.volumes.append(volume["id"])
    copy = call(201, "POST", "/v1/volumes", json={"name": f"s-{uuid.uuid4().hex[:8]}", "source_volume_id": volume["id"]})
    run.volumes.append(copy["id"])
    revision = call(200, "GET", f"/v1/volumes/{volume['id']}")["revision"]
    call(200, "POST", f"/v1/volumes/{volume['id']}/rollback", json={"source_volume_id": copy["id"], "expected_revision": revision})

    # Egress policy and exits are kept, and answered, with networking off too.
    for name in ("egress-policy", "egress-policy/resolved", "egress-exit", "secrets"):
        call(200, "GET", f"{vm}/{name}")
    call(200, "GET", "/v1/egress-exits")
    call(200, "GET", "/v1/events", params={"limit": 5})
    if run.args.net:
        current = call(200, "GET", f"{vm}/egress-policy")["revision"]
        call(200, "PUT", f"{vm}/egress-policy", json={"expected_revision": current, "allowlist": ["192.0.2.0/24:443"]})
        call(200, "PATCH", f"/v1/egress/vm/{sbx.id}", json={"allowlist": []})

    key = os.environ.get("SANDBOX_E2E_SSH_PUBLIC_KEY")
    if key:
        stored = call(201, "POST", "/v1/ssh-keys", json={"public_key": key})
        call(200, "GET", "/v1/ssh-keys")
        call(204, "DELETE", f"/v1/ssh-keys/{stored['id']}")

    share = call(201, "POST", "/v1/shares", json={"vm_id": str(sbx.id), "guest_port": 8080, "visibility": "private"})
    at = f"/v1/shares/{share['id']}"
    call(200, "GET", "/v1/shares")
    call(200, "GET", at)
    call(200, "PATCH", at, json={"guest_port": 8081})
    call(200, "POST", f"{at}/tokens")
    call(204, "DELETE", at)

    unused = sorted(
        name
        for name, (method, path) in documented_operations(document).items()
        if not any(seen == method and status < 300 and path.match(at) for _, seen, at, status in run.answers)
    )
    if not image:
        unused = [name for name in unused if "ranch" not in name]
    whole_run = run.args.only is None and run.args.net
    if whole_run:
        run.check(not unused, "every documented operation succeeded at least once in this run", unused)
    else:
        run.note(f"documented operations that no selected stage used successfully: {', '.join(unused) or 'none'}")


STAGES: dict[str, Callable[[Run], None]] = {
    "exec": stage_exec,
    "processes": stage_processes,
    "files": stage_files,
    "checkpoints": stage_checkpoints,
    "fork": stage_fork,
    "hibernate": stage_hibernate,
    "idle": stage_idle,
    "events": stage_events,
    "env": stage_env,
    "labels": stage_labels,
    "usage": stage_usage,
    "recordings": stage_recordings,
    "volumes": stage_volumes,
    "egress": stage_egress,
    "secrets": stage_secrets,
    "pool-egress": stage_pool_egress,
    "exits": stage_exits,
    "rotation": stage_rotation,
    "tenants": stage_tenants,
    "races": stage_races,
    "churn": stage_churn,
    # Last: it checks what the stages before it have used.
    "surface": stage_surface,
}
NET_STAGES = ("egress", "pool-egress", "secrets", "exits", "rotation", "tenants", "races")


def cleanup(run: Run) -> None:
    """Delete what the run has created so far, so that no stage takes the room of a later one."""
    for sandbox in reversed(run.sandboxes):
        try:
            sandbox.delete()
        except Exception as error:  # noqa: BLE001 - report and keep cleaning
            print(f"  warning: could not delete sandbox {sandbox.id}: {error}", flush=True)
    http = run.client.raw.get_httpx_client()
    for volume in reversed(run.volumes):
        response = http.delete(f"/v1/volumes/{volume}", timeout=190.0)
        if response.status_code not in (204, 404):
            print(f"  warning: could not delete volume {volume}: HTTP {response.status_code}", flush=True)
    for checkpoint in reversed(run.checkpoints):
        response = http.delete(f"/v1/snapshots/{checkpoint.id}", timeout=190.0)
        if response.status_code not in (204, 404):
            print(f"  warning: could not delete checkpoint {checkpoint.id}: HTTP {response.status_code}", flush=True)
    for name in run.secrets:
        response = http.delete(f"/v1/secrets/{name}")
        if response.status_code not in (204, 404):
            print(f"  warning: could not delete secret {name}: HTTP {response.status_code}", flush=True)
    for created in (run.sandboxes, run.volumes, run.checkpoints, run.secrets):
        created.clear()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", default=os.environ.get("TARIT_URL"), help="server address (TARIT_URL)")
    parser.add_argument("--api-key", default=os.environ.get("TARIT_API_KEY"), help="tenant API key (TARIT_API_KEY)")
    parser.add_argument("--only", help="comma-separated stages: " + ",".join(STAGES))
    parser.add_argument("--net", action="store_true", help="also run the egress, secrets and exits stages")
    parser.add_argument("--keep", action="store_true", help="do not delete what the run created")
    parser.add_argument("--memory-mib", type=int, help="memory of the sandboxes; the server default when omitted")
    parser.add_argument("--image", help="image of the sandboxes; the server default when omitted")
    parser.add_argument("--egress-host", default="example.com", help="a public HTTPS host for the egress stage")
    parser.add_argument("--blocked-address", default="1.1.1.1", help="a public address serving 443, not --egress-host")
    parser.add_argument(
        "--echo-url",
        default="https://httpbin.org/headers",
        help="an HTTPS URL that answers with the request's headers, for the secrets stage",
    )
    parser.add_argument(
        "--gzip-url",
        default="https://httpbin.org/gzip",
        help="an HTTPS URL on the --echo-url host that always answers gzip-encoded; empty to skip",
    )
    args = parser.parse_args()
    if not args.url or not args.api_key:
        parser.error("set TARIT_URL and TARIT_API_KEY, or pass --url and --api-key")

    selected = args.only.split(",") if args.only else [name for name in STAGES if name not in NET_STAGES or args.net]
    unknown = [name for name in selected if name not in STAGES]
    if unknown:
        parser.error(f"unknown stage {unknown[0]!r}; choose from {', '.join(STAGES)}")

    with TaritClient(args.url, args.api_key) as client:
        run = Run(client, args)
        try:
            for name in selected:
                run.stage = name
                print(f"== {name}", flush=True)
                started = time.monotonic()
                try:
                    STAGES[name](run)
                except CheckFailed:
                    print("  stage stopped: the rest depends on the failed check", flush=True)
                except Exception as error:  # noqa: BLE001 - one broken stage must not hide the others
                    print(f"  FAIL stage raised {type(error).__name__}: {error}", flush=True)
                    run.failures.append(f"{name}: raised {type(error).__name__}: {error}")
                print(f"   {name} took {time.monotonic() - started:.1f}s", flush=True)
                if not args.keep:
                    cleanup(run)
        finally:
            if args.keep:
                print("== kept: " + " ".join(str(sandbox.id) for sandbox in run.sandboxes), flush=True)
            else:
                print("== cleanup", flush=True)
                cleanup(run)

    run.stage = "all"
    faults = run.internal_errors()
    run.check(not faults, f"none of {len(run.answers)} requests was answered with an internal error", faults[:6])
    if run.failures:
        print(f"SANDBOX_E2E_FAIL {len(run.failures)} of {run.checks} checks failed", flush=True)
        for failure in run.failures:
            print(f"  {failure}", flush=True)
        return 1
    print(f"SANDBOX_E2E_PASS stages={','.join(selected)} checks={run.checks}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
