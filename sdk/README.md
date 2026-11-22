# Tarit SDKs

`orch/openapi.yaml` is the public contract for both checked-in clients. The
generated surface covers every documented HTTP operation; the small handwritten
layers add API-key configuration, typed failures, deadline-bounded execution
polling, stable-child-id retry for live forks, and bounded PTY/WebSocket sessions.

## Regeneration

Run `./sdk/generate.sh` from the repository root. Generator versions are pinned
in that script. CI regenerates both clients and rejects any diff.

## Versioning and publication

The SDKs and server use one release version. `python sdk/verify_release.py`
rejects disagreement between the protocol, VMM, orchestrator, Python generator,
Python package, TypeScript package, and npm lock. A release tag must be exactly
`vMAJOR.MINOR.PATCH` for that version.

Manual runs of the Release workflow build, inspect, install, checksum, attest,
and retain both SDK packages without publishing them. A matching release tag publishes the GitHub Release after both build jobs
succeed. The PyPI and npm jobs also require the repository variable
`PUBLISH_SDKS=true` and use their trusted OIDC publishers. [Release workflow](../.github/workflows/release.yml)

Before the first package release, configure these trusted publishers and protect
both environments with required reviewers:

- PyPI project `tarit-sdk`: repository `instavm/tarit`, workflow `release.yml`,
  environment `pypi`.
- npm package `@tarit/sdk`: repository `instavm/tarit`, workflow `release.yml`,
  environment `npm`, allowed action `npm publish`.

The npm organization must own the `@tarit` scope. Protect release tags so only
the release owners can create them.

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
