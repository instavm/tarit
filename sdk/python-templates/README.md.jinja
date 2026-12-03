# `tarit-sdk`

Typed synchronous and asynchronous Python client for the Tarit orchestrator API.

```python
from tarit_sdk.sandbox import Sandbox

with Sandbox.create(idle_timeout=300, egress=["pypi.org:443"]) as sbx:  # TARIT_URL, TARIT_API_KEY
    sbx.files.write("/work/app.py", "print('hello')", parents=True)
    print(sbx.run("python3 /work/app.py", check=True).stdout)
    clean = sbx.checkpoint("clean")
    sbx.rollback(clean)
    children = sbx.fork_many(4)
```

`Sandbox` is one object per VM: commands (`run`, `stream`, `start`, `spawn`), `files`,
checkpoints and rollback, forks, hibernation and egress. `AsyncSandbox` is the
asyncio variant. The lower-level client remains available:

```python
from uuid import UUID

from tarit_sdk.high_level import TaritClient

with TaritClient("https://tarit.example", "tenant-api-key") as tarit:
    result = tarit.execute(UUID(vm_id), "uname -a")
    child = tarit.fork(UUID(vm_id))
    with tarit.open_pty(UUID(vm_id), shell="/bin/sh") as pty:
        pty.write("uname -a; exit 0\n")
```

`AsyncTaritClient` provides asynchronous execution, fork, and PTY helpers. The
package version matches the compatible Tarit server release. See the
[SDK guide](https://github.com/instavm/tarit/tree/main/sdk) for lifecycle,
deadline, and cleanup behavior.
