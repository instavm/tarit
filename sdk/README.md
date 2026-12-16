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
from tarit_sdk.sandbox import Sandbox

with Sandbox.create(memory_mib=256, vcpus=1) as vm:
    vm.files.write("/work/note", "original", parents=True)
    print(vm.run("cat /work/note", check=True).stdout)
    saved = vm.checkpoint("before-edit")
    try:
        vm.files.write("/work/note", "edited")
        vm.rollback(saved)
        with vm.fork() as child:
            child.files.write("/work/note", "child")
        vm.hibernate()
        assert vm.files.read_text("/work/note") == "original"
    finally:
        vm.delete_checkpoint(saved)
```

```typescript
import { Sandbox } from "@tarit/sdk";

const vm = await Sandbox.create({ memoryMib: 256, vcpus: 1 });
try {
  await vm.files.write("/work/note", "original", { parents: true });
  console.log((await vm.run("cat /work/note", { check: true })).stdout);
  const saved = await vm.checkpoint("before-edit");
  try {
    await vm.files.write("/work/note", "edited");
    await vm.rollback(saved);
    const child = await vm.fork();
    try {
      await child.files.write("/work/note", "child");
    } finally {
      await child.delete();
    }
    await vm.hibernate();
    console.log(await vm.files.readText("/work/note")); // original
  } finally {
    await vm.deleteCheckpoint(saved);
  }
} finally {
  await vm.delete();
}
```

### Persistent disks

Create a volume once. Deleting a VM detaches the disk. Another VM can mount it
using the same volume ID. These examples delete the disk after checking the
contents. Omit that last deletion to keep the data.

```python
from uuid import uuid4

from tarit_sdk.sandbox import Sandbox, Volumes

with Volumes() as disks:
    disk = disks.create(f"work-{uuid4().hex[:8]}", size_bytes=64 * 1024**2)
    try:
        with Sandbox.create(memory_mib=256, volumes=[{
            "volume_id": disk.id, "mode": "read_write", "mount_path": "/data", "format": "ext4"
        }]) as writer:
            writer.run("echo saved > /data/note && sync", check=True)
        with Sandbox.create(memory_mib=256, volumes=[{
            "volume_id": disk.id, "mode": "read_only", "mount_path": "/data"
        }]) as reader:
            print(reader.files.read_text("/data/note"))
    finally:
        disks.delete(disk.id)
```

```typescript
import { Sandbox, Volumes } from "@tarit/sdk";

const disks = new Volumes();
const disk = await disks.create(`work-${crypto.randomUUID().slice(0, 8)}`, { sizeBytes: 64 * 1024 ** 2 });
const mount = { volumeId: disk.id, mountPath: "/data" };
try {
  const writer = await Sandbox.create({
    memoryMib: 256, volumes: [{ ...mount, mode: "read_write", format: "ext4" }],
  });
  try {
    await writer.run("echo saved > /data/note && sync", { check: true });
  } finally {
    await writer.delete();
  }
  const reader = await Sandbox.create({
    memoryMib: 256, volumes: [{ ...mount, mode: "read_only" }],
  });
  try {
    console.log(await reader.files.readText("/data/note"));
  } finally {
    await reader.delete();
  }
} finally {
  await disks.delete(disk.id);
}
```

Use `format` only with a writable mount. It initializes a disk with no detected
filesystem. For a raw block device omit the mount path and format. The guest
needs the appropriate mount and filesystem tools. Deleting an attached disk
returns HTTP 409. To clone a detached volume, pass its ID as
`source_volume_id` or `sourceVolumeId`. The copy inherits its size. Supply a
stable `id` when retrying a create or clone. Use `AsyncVolumes` with
`AsyncSandbox` in Python asyncio applications.

### Persistent root disks

A volume at `/` keeps files across VM deletion. Quiesce applications, sync
the guest and pause it for a disk snapshot. A writable clone boots with a
fresh kernel. Use a live fork to keep processes on a VM without volumes.

These examples delete their disks when finished. Keep the root ID to boot it
again later. Choose unique names for each run.

```python
from tarit_sdk.sandbox import Sandbox, Volumes

def boot(disk):
    return Sandbox.create(memory_mib=256, volumes=[
        {"volume_id": disk.id, "mode": "read_write", "mount_path": "/"}
    ])

with Volumes() as disks:
    cleanup = []
    try:
        root = disks.create("root", source_image="@default")
        cleanup.append(root.id)
        with boot(root) as vm:
            vm.files.write("/etc/example", "saved")
            vm.run("sync", check=True)
            vm.pause()
            try:
                saved = disks.create("saved", source_volume_id=root.id,
                                     source_vm_id=vm.id, snapshot=True)
                cleanup.append(saved.id)
            finally:
                vm.resume()
            vm.run("echo changed >/etc/example && sync", check=True)
            with Sandbox.connect(vm.id) as again:
                assert again.files.read_text("/etc/example").strip() == "changed"

        branch = disks.create("branch", source_volume_id=saved.id)
        cleanup.append(branch.id)
        disks.rollback(root.id, source_volume_id=saved.id,
                       expected_revision=disks.get(root.id).revision)
        for disk in (branch, root):
            with boot(disk) as child:
                assert child.files.read_text("/etc/example") == "saved"
    finally:
        for disk_id in reversed(cleanup):
            disks.delete(disk_id)
```

```typescript
import { Sandbox, Volumes } from "@tarit/sdk";

const disks = new Volumes();
const cleanup: string[] = [];
const boot = (id: string) => Sandbox.create({
  memoryMib: 256, volumes: [{ volumeId: id, mode: "read_write", mountPath: "/" }],
});
try {
  const root = await disks.create("root", { sourceImage: "@default" });
  cleanup.push(root.id);
  const vm = await boot(root.id);
  let saved;
  try {
    await vm.files.write("/etc/example", "saved");
    await vm.run("sync", { check: true });
    await vm.pause();
    try {
      saved = await disks.create("saved", {
        sourceVolumeId: root.id, sourceVmId: vm.id, snapshot: true,
      });
      cleanup.push(saved.id);
    } finally {
      await vm.resume();
    }
    await vm.run("echo changed >/etc/example && sync", { check: true });
    const again = await Sandbox.connect(vm.id);
    if ((await again.files.readText("/etc/example")).trim() !== "changed") throw Error("write failed");
  } finally {
    await vm.delete();
  }
  const branch = await disks.create("branch", { sourceVolumeId: saved.id });
  cleanup.push(branch.id);
  await disks.rollback(root.id, {
    sourceVolumeId: saved.id, expectedRevision: (await disks.get(root.id)).revision,
  });
  for (const id of [branch.id, root.id]) {
    const child = await boot(id);
    try {
      if (await child.files.readText("/etc/example") !== "saved") throw Error("restore failed");
    } finally {
      await child.delete();
    }
  }
} finally {
  for (const id of cleanup.reverse()) await disks.delete(id);
}
```

For shared disks specify `provider="nfs_v4_1_block"` in Python or
`provider: "nfs_v4_1_block"` in TypeScript on each volume create. See the
[storage requirements](../orch/docs/API.md#persistent-root-and-disk-checkpoints).

### Sandbox methods

| Python | TypeScript | Does |
|---|---|---|
| `Sandbox.create(...)` | `Sandbox.create({...})` | Start a VM. `idle_timeout` / `idleTimeoutSecs` hibernates it when unused; `egress` is what it may reach; `secrets` are added to its HTTPS requests. |
| `Volumes().create / get / list / rollback / delete` | `new Volumes().create / get / list / rollback / delete` | Manage persistent disks and snapshots. |
| `Sandbox.connect(id)` | `Sandbox.connect(id)` | Attach to an existing VM. |
| `Sandbox.restore(checkpoint)` | `Sandbox.restore(checkpoint)` | Start a new VM from a checkpoint. |
| `run(cmd, env=, cwd=, stdin=, timeout=, check=)` | `run(cmd, {env, cwd, stdin, timeoutMs, check})` | Run and wait. A string runs under `sh -c`; a list is an exact argument vector. |
| `stream(cmd, ...)` | `stream(cmd, {...})` | Run and iterate over output as it is produced. Close the stream to stop the command. In Python use `contextlib.closing` if you may break early. |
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

### Deadlines and cleanup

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

### Running the live sandbox tests

On a disposable node with the current guest agent and a filesystem that supports
reflinks, set `TARIT_URL` and `TARIT_API_KEY`. Run these from the repository root
after installing the SDK dependencies.

```sh
uv run --project sdk/python python sdk/tests/python/sandbox_e2e.py
sdk/typescript/node_modules/.bin/tsx sdk/tests/typescript/sandbox-e2e.ts
```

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
