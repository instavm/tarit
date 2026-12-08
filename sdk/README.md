# Tarit SDKs

`orch/openapi.yaml` is the public contract for both checked-in clients. The
generated surface covers every documented HTTP operation; the small handwritten
layers add API-key configuration, typed failures, deadline-bounded execution
polling, stable-child-id retry for live forks, and bounded PTY/WebSocket sessions.
On top of those, `Sandbox` is one object per VM for the common path: run
commands, move files, checkpoint, fork, hibernate.

## Regeneration

Run `./sdk/generate.sh` from the repository root. Generator versions are pinned
in that script. CI regenerates both clients and rejects any diff.

## Versioning and publication

The SDKs and server use one release version. `python sdk/verify_release.py`
rejects disagreement between the protocol, VMM, orchestrator, Python generator,
Python package, TypeScript package, and npm lock. Use `vMAJOR.MINOR.PATCH`
for a stable release or append `-rc.1`, `-rc.2`, etc. to tag a candidate.

Manual runs of the Release workflow build, inspect, install, checksum, attest,
and retain both SDK packages without publishing them. After both build jobs
succeed, a candidate tag publishes the Linux binaries, SBOM, and checksums as
a GitHub prerelease. Its SDK packages keep the coordinated version and are
available as workflow artifacts. Only stable tags can publish to PyPI and npm.
Registry publication also requires the repository variable `PUBLISH_SDKS=true`
and uses trusted OIDC publishers. [Release workflow](../.github/workflows/release.yml)

Before the first package release, configure these trusted publishers and protect
both environments with required reviewers:

- PyPI project `tarit-sdk`: repository `instavm/tarit`, workflow `release.yml`,
  environment `pypi`.
- npm package `@tarit/sdk`: repository `instavm/tarit`, workflow `release.yml`,
  environment `npm`, allowed action `npm publish`.

The npm organization must own the `@tarit` scope. Protect release tags so only
the release owners can create them.

## Sandbox

`Sandbox` wraps one VM. The server address and API key come from the arguments
or from `TARIT_URL` and `TARIT_API_KEY`.

```python
from tarit_sdk.sandbox import Sandbox, Stdout

with Sandbox.create(memory_mib=512, idle_timeout=300, egress=["pypi.org:443"]) as sbx:
    sbx.files.write("/work/app.py", "print('hello')", parents=True)
    result = sbx.run("python3 /work/app.py", check=True)   # CommandResult
    print(result.stdout, result.exit_code, result.duration_ms)

    for event in sbx.stream("pip install requests", timeout=300):
        if isinstance(event, Stdout):
            print(event.data, end="")

    pid = sbx.spawn("python3 -m http.server 8000", log_path="/tmp/http.log")

    clean = sbx.checkpoint("clean")          # snapshot; becomes the head
    sbx.run("rm -rf /work")
    sbx.rollback(clean)                      # same VM, state as of "clean"

    children = sbx.fork_many(4)              # four copies of the running VM
    results = [child.run("hostname") for child in children]
    for child in children:
        child.delete()

    sbx.hibernate()                          # frees host memory and CPU
    sbx.run("true")                          # any call wakes it
```

```typescript
import { Sandbox } from "@tarit/sdk";

const sbx = await Sandbox.create({ memoryMib: 512, idleTimeoutSecs: 300, egress: ["registry.npmjs.org:443"] });
try {
  await sbx.files.write("/work/app.js", "console.log('hello')", { parents: true });
  const result = await sbx.run("node /work/app.js", { check: true });
  for await (const event of sbx.stream("npm install", { timeoutMs: 300_000 })) {
    if (event.type === "stdout") process.stdout.write(event.data);
  }
  const clean = await sbx.checkpoint("clean");
  await sbx.rollback(clean);
  const children = await sbx.forkMany(4);
  await Promise.all(children.map((child) => child.delete()));
} finally {
  await sbx.delete();
}
```

| Python | TypeScript | Does |
|---|---|---|
| `Sandbox.create(...)` | `Sandbox.create({...})` | Start a VM. `idle_timeout` / `idleTimeoutSecs` hibernates it when unused; `egress` is what it may reach; `secrets` are added to its HTTPS requests. |
| `Sandbox.connect(id)` | `Sandbox.connect(id)` | Attach to an existing VM. |
| `Sandbox.restore(checkpoint)` | `Sandbox.restore(checkpoint)` | Start a new VM from a checkpoint. |
| `run(cmd, env=, cwd=, stdin=, timeout=, check=)` | `run(cmd, {env, cwd, stdin, timeoutMs, check})` | Run and wait. A string runs under `sh -c`; a list is an exact argument vector. |
| `stream(cmd, ...)` | `stream(cmd, {...})` | Run and iterate over output as it is produced. Leaving the loop kills the command. |
| `start(cmd, log_path=)` | `start(cmd, {logPath})` | Start a command in the background and return a `Process`: `wait()`, `logs()`, `output()`, `kill(signal)`, `remove()`. The guest keeps its exit code and the newest 1 MiB of each output stream, through hibernation and into forks. |
| `processes()`, `process(id)` | same | Background commands the guest keeps records of, and a handle to one by id. |
| `spawn(cmd, log_path=)` | `spawn(cmd, {logPath})` | Start a long-lived process, return its pid. Its output goes only to `log_path`. |
| `files.read / read_text / write / list / stat / exists / mkdir / remove / move` | `files.read / readText / write / list / stat / exists / mkdir / remove / move` | Guest files by absolute path. Python also has `upload` and `download` for local files; TypeScript has `readStream`. |
| `checkpoint(name)`, `checkpoints()`, `head()`, `rollback(cp)`, `delete_checkpoint(cp)` | same, `deleteCheckpoint(cp)` | Snapshot tree of this VM, and in-place rollback. Checkpoints are kept until deleted. |
| `fork()`, `fork_many(n, keep_checkpoint=)` | `fork()`, `forkMany(n, {keepCheckpoint})` | Copies of the running VM from one capture. |
| `hibernate()`, `resume()`, `pause()`, `info()` | same | Lifecycle. |
| `idle()`, `set_idle_timeout(secs)` | `idle()`, `setIdleTimeout(secs)` | Idle hibernation policy. |
| `egress()`, `set_egress([...])` | `egress()`, `setEgress([...])` | Egress policy, with what each host name resolves to. |
| `secrets()`, `set_secrets([...])` | `secrets()`, `setSecrets([...])` | Secrets the egress proxy adds to the VM's HTTPS requests; the VM is never given them. |
| `Secrets().put / get / list / delete` | `new Secrets().put / get / list / delete` | The tenant's secrets: a value, the hosts it may go to, and the header that carries it. Values are write-only. |
| `egress_exit()`, `set_egress_exit(name)` | `egressExit()`, `setEgressExit(name)` | The node's named exit (a source address) its traffic leaves from. |
| `events(after=)`, `follow_events(after=, vm_id=)` | `events({after})`, `followEvents({after, vmId})` | Statuses as sandboxes take them, in order, resumable from a cursor. |
| `env()`, `set_env({...})` | `env()`, `setEnv({...})` | Variables for every command and shell; a command's own `env` wins. |
| `set_recording(on)`, `recordings(kind=)`, `recording(r)` | `setRecording(on)`, `recordings({kind})`, `recording(r)` | Recordings of commands, shells and file operations, when on (`record=True` at create). |
| `pty(...)` | `pty({...})` | Interactive terminal. |
| `labels()`, `set_labels({...})`, `Sandbox.find(labels)` | `labels()`, `setLabels({...})`, `Sandbox.find(labels)` | Labels to find sandboxes by; forks inherit them. |
| `delete(checkpoint=)` | `delete({checkpoint})` | Stop and remove the VM; with `checkpoint`, keep a checkpoint and return it. |

Behaviour worth knowing:

- A command that exits non-zero or times out is a result, not an error: read
  `ok`, `exit_code` and `timed_out`. `check=True` raises `CommandFailed`, which
  carries the result. A request the server refuses raises `TaritApiError` with
  the HTTP status.
- `run` waits for the command's `timeout` (30 seconds by default) plus 30
  seconds for wake-up and transfer. The server refuses a buffered `run` longer
  than its request deadline (`TARIT_API_REQUEST_TIMEOUT_MS`, 180 seconds by
  default); use `stream` or `start` for longer commands.
- Python: leaving a `with` block deletes a sandbox that `create`, `restore` or
  a fork made, and leaves one from `connect` running. Outside `with`, call
  `delete()`. A sandbox made without `client=` opens its own HTTP connection,
  and so does each of its forks; pass `client=TaritClient(...)` to share one
  across many sandboxes.
- `AsyncSandbox` has the same methods as coroutines; `stream` is an async
  iterator.
- Rollback discards everything since the checkpoint, running commands
  included. It is not available for VMs with data volumes or on fleet nodes.
- Requests from `Sandbox` are not retried. Exec, files, idle policy,
  checkpoints, rollback, multi-fork and the resolved egress view are served by
  the node that runs the VM and are refused with 409 elsewhere.

## Python

The package in `sdk/python` supports Python 3.11 and later.

```python
from uuid import UUID

from tarit_sdk.high_level import PtyExit, TaritClient

with TaritClient("https://tarit.example", "tenant-api-key") as tarit:
    result = tarit.execute(UUID(vm_id), "uname -a")
    child = tarit.fork(UUID(vm_id))
    with tarit.open_pty(UUID(vm_id), shell="/bin/sh") as pty:
        pty.resize(cols=120, rows=40)
        pty.write("uname -a; exit 0\n")
        while not isinstance(pty.read(timeout=30), PtyExit):
            pass
```

`AsyncTaritClient` provides the same execution, fork, and PTY helpers for asyncio.
Generated models and operation modules remain available under `tarit_sdk.models`
and `tarit_sdk.api`.

The generated `exec_vm` call waits for the whole response. With `stream=True` it
returns the server-sent events as one string once the command has ended; use
`Sandbox.stream` to read events as they arrive.

Execution deadlines stop waiting without cancelling the guest command. Python
`TaritDeadlineExceeded.execution_id` contains the server-returned UUID once
submission is decoded, or the ID passed to `wait_execution`. The error message
also includes it. Call `wait_execution(error.execution_id)` to resume polling
without submitting the command again. If submission times out before a usable
response arrives, `execution_id` is `None`: the command may still have been
accepted, and the SDK cannot recover its server-generated ID from that response.

A fork deadline stops waiting; it does not cancel creation on the server. Catch
`TaritDeadlineExceeded` and use its `child_id` to query or delete the child VM,
or retry the fork with that same `child_id`. The error exposes the stable ID
whether you supplied it or the SDK generated it. If the server has already
returned a definitive response when the deadline expires, Python returns the
child or reports the server's error. Pass `accept_late_response=False` to
enforce the deadline through response decoding. An undecodable fork response
exposes the same `child_id` on its decoding exception.

## TypeScript

The package in `sdk/typescript` supports Node.js 20 and later and browser fetch
runtimes.

```typescript
import { TaritClient } from "@tarit/sdk";

const tarit = new TaritClient({
  baseUrl: "https://tarit.example",
  apiKey: "tenant-api-key",
});
const result = await tarit.execute(vmId, "uname -a");
const child = await tarit.fork(vmId);
const pty = await tarit.openPty(vmId, { shell: "/bin/sh", deadlineMs: 30_000 });
try {
  pty.resize(120, 40);
  pty.write("uname -a; exit 0\n");
  while ((await pty.read({ deadlineMs: 30_000 })).type !== "exit") {}
} finally {
  await pty.close();
}
```

The generated `paths`, `operations`, and `components` types are exported for
callers that need an operation outside the ergonomic layer.

Creating a PTY activates a hibernated VM through the normal lifecycle gate. The
API key remains in the authenticated HTTP request; the WebSocket URL contains
only the short-lived, single-session connection token. Failed connections and
normal close both attempt to delete the server-side PTY lease. Explicit
Python `delete_pty_session(vm_id, pty_id, deadline_seconds=5)` and TypeScript
`deletePtySession(vmId, ptyId, { deadlineMs: 5_000 })` treat an already
deleted lease (404) as success. Both Python clients bound the time the caller waits for cleanup.
