# Sandboxes for agents

A walk through the part of the API an agent harness uses: run commands, move
files, checkpoint and roll back, fork a running VM, let idle VMs sleep, and
limit what a VM can reach. Each step is shown with the Python SDK and with
`curl`. [API.md](API.md) is the reference for every field and status code.

## Before you start

You need a node running as in [QUICKSTART.md](QUICKSTART.md), with a rootfs
whose guest agent comes from the same build as the VMM. An older agent answers
the exec and file endpoints with `422`.

```sh
export TARIT_URL=http://127.0.0.1:8080
export TARIT_API_KEY=...            # the key taritd was started with
```

The Python SDK runs from the checkout:

```sh
uv run --project sdk/python python        # or: pip install ./sdk/python
```

```python
from tarit_sdk.sandbox import Sandbox

sbx = Sandbox.create(memory_mib=512)       # reads TARIT_URL and TARIT_API_KEY
```

The `curl` examples use:

```sh
api() { curl -sS -H "X-API-Key: $TARIT_API_KEY" -H 'Content-Type: application/json' "$@"; }
VM=$(api -d '{"memory_mib":512}' "$TARIT_URL/v1/vms" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
```

The TypeScript SDK has the same object with camelCase names; see
[sdk/README.md](../../sdk/README.md).

## Commands

```python
result = sbx.run("echo hello; echo oops >&2; exit 3")
result.stdout, result.stderr, result.exit_code, result.ok     # 'hello\n', 'oops\n', 3, False

sbx.run(["git", "clone", url, "/work/repo"], timeout=120, check=True)   # no shell; raises on failure
sbx.run("pytest -q", cwd="/work/repo", env={"CI": "1"})
sbx.run("python3 -", stdin="print(6 * 7)")
```

```sh
api -d '{"command":"echo hello; exit 3"}' "$TARIT_URL/v1/vms/$VM/exec"
api -d '{"argv":["ls","-l","/"],"cwd":"/","env":{"LC_ALL":"C"},"timeout_ms":5000}' "$TARIT_URL/v1/vms/$VM/exec"
```

A command that exits non-zero or times out is still a `200`; read `exit_code`
and `timed_out`. Any number of commands run in one VM at once, up to
`TARIT_AGENT_SESSIONS_PER_VM` (32).

Output as it is produced:

```python
from tarit_sdk.sandbox import Exited, Stderr, Stdout

for event in sbx.stream("pip install -r requirements.txt", timeout=600):
    if isinstance(event, (Stdout, Stderr)):
        print(event.data, end="")
    elif isinstance(event, Exited):
        print("exit", event.exit_code)
```

```sh
api -N -H 'Accept: text/event-stream' -d '{"command":"for i in 1 2 3; do echo $i; sleep 1; done"}' \
  "$TARIT_URL/v1/vms/$VM/exec"
```

Leaving the loop, or closing the connection, kills the command.

A command that should outlive the request runs in the background. The guest
keeps its exit code and the newest 1 MiB of each output stream, so you can come
back to it later, from another program, after the sandbox hibernated and woke,
or in a fork:

```python
build = sbx.start("make -j4", cwd="/work")
for chunk in build.logs():                 # until it ends and all output is read
    print(chunk.data, end="")
print(build.wait().exit_code)

server = sbx.start("python3 -m http.server 8000", cwd="/work")
same = sbx.process(server.id)              # a handle from the id alone
same.kill("TERM")
[(p.id, p.status, p.exit_code) for p in sbx.processes()]
```

```sh
EXEC=$(api -d '{"command":"sleep 5; echo done","background":true}' "$TARIT_URL/v1/vms/$VM/exec" | jq -r .exec_id)
api "$TARIT_URL/v1/vms/$VM/exec/$EXEC?wait_ms=30000"
api "$TARIT_URL/v1/vms/$VM/exec/$EXEC/output"
```

`spawn` starts a command the same way and returns only its pid.

## Files

```python
sbx.files.write("/work/app.py", "print('hi')\n", parents=True, mode="0644")
sbx.files.read_text("/work/app.py")
sbx.files.upload("model.bin", "/work/model.bin")        # streamed from disk
sbx.files.download("/work/out.tar", "out.tar")
[(f.name, f.type, f.size) for f in sbx.files.list("/work")]
sbx.files.stat("/work/app.py").mode
sbx.files.mkdir("/work/a/b")
sbx.files.move("/work/app.py", "/work/a/app.py")
sbx.files.remove("/work/a", recursive=True)
```

```sh
curl -sS -H "X-API-Key: $TARIT_API_KEY" -T ./app.py "$TARIT_URL/v1/vms/$VM/files?path=/work/app.py&parents=true"
curl -sS -H "X-API-Key: $TARIT_API_KEY" "$TARIT_URL/v1/vms/$VM/files?path=/work/app.py"
api "$TARIT_URL/v1/vms/$VM/files/list?path=/work"
```

Paths are absolute. Reads and writes are streamed, so size is bounded by
`TARIT_FILE_MAX_BYTES` (512 MiB), not by memory. A write replaces the file
atomically.

## Checkpoints and rollback

A checkpoint is a snapshot of memory, devices and disk. Checkpoints of a VM
form a tree: each one records the checkpoint the VM descended from.

```python
sbx.run("pip install -q flask", timeout=300, check=True)
clean = sbx.checkpoint("deps-installed")

sbx.run("rm -rf /usr/lib/python3*")          # the agent breaks something
sbx.rollback(clean)                          # same VM, same id, state as of the checkpoint
sbx.run("python3 -c 'import flask'", check=True)

attempt = sbx.checkpoint("attempt-2")        # its parent is "deps-installed"
for cp in sbx.checkpoints():                 # newest first
    print(cp.name, cp.id, cp.parent_id, "<- head" if cp.is_head else "")

other = Sandbox.restore(clean)               # a second VM from the same checkpoint
sbx.delete_checkpoint(attempt)               # checkpoints are kept until deleted
```

```sh
SNAP=$(api -d '{"name":"deps-installed"}' "$TARIT_URL/v1/vms/$VM/snapshot" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot_id"])')
api "$TARIT_URL/v1/vms/$VM/snapshots"
api -d "{\"snapshot_id\":\"$SNAP\"}" "$TARIT_URL/v1/vms/$VM/rollback"
```

Rollback restores processes as well as files: a server that was running at the
checkpoint is running again afterwards, and commands started since are gone.
A VM can be rolled back to its own checkpoints and to the ones it descends
from. Rollback is refused for a VM with data volumes and on a fleet node.

## Forks

A fork is a copy of a running VM: same memory, same processes, same disk,
separate from then on.

```python
sbx.run("cd /work/repo && make deps", timeout=600, check=True)

children = sbx.fork_many(4, keep_checkpoint=True)     # one capture, four copies
patches = ["a.diff", "b.diff", "c.diff", "d.diff"]
for child, patch in zip(children, patches):
    child.files.upload(patch, "/tmp/patch.diff")
    child.spawn("cd /work/repo && git apply /tmp/patch.diff && make test", log_path="/tmp/test.log")

base = sbx.head()                    # the capture, kept because of keep_checkpoint
children[0].rollback(base)           # any child can go back to the fork point
for child in children:
    child.delete()
```

```sh
api -d '{"count":4,"keep_snapshot":true}' "$TARIT_URL/v1/vms/$VM/fork"
```

`fork_many` creates all the children or none. Up to 16 per request. A child
inherits the source's egress policy and idle timeout. Live fork requires a VM
without attached volumes.

## Persistent root disks

For a filesystem that outlives the VM, create a volume from an image and
attach it first at `/`. Run `sync` and pause the VM before making a disk
snapshot. A writable clone boots with a fresh kernel and processes. Rollback
can replace the contents of a detached disk while keeping its volume ID.
See [disk checkpoints](API.md#persistent-root-and-disk-checkpoints) and the
[SDK examples](../../sdk/README.md#persistent-root-disks).

## Sleep when idle

```python
sbx = Sandbox.create(idle_timeout=300)     # hibernate after 5 minutes without use
sbx.idle()                                 # IdleStatus(timeout=300, in_use=False, idle_for=12)
sbx.set_idle_timeout(None)                 # never

sbx.hibernate()                            # or do it now
sbx.run("uptime")                          # any command or file call wakes it
```

```sh
api -X PUT -d '{"idle_timeout_secs":300}' "$TARIT_URL/v1/vms/$VM/idle-policy"
api -X POST "$TARIT_URL/v1/vms/$VM/hibernate"
```

A hibernated VM holds no memory or CPU on the host; its state is on disk. It
wakes on the next command, file call, PTY, SSH session or share request, with
its processes where they were. "Use" means one of those being open: a process
working inside the guest with none of them open does not keep the VM awake. It
is frozen with the VM and continues on wake.

## Egress

A networked VM (`TARIT_ENABLE_NET=1`) can reach nothing until it is given a
policy. Entries are IPv4 addresses or CIDRs, or host names, with an optional
port and protocol.

```python
sbx = Sandbox.create(egress=["pypi.org:443", "files.pythonhosted.org:443", "10.0.0.53:53/udp"])

for rule in sbx.egress().rules:
    print(rule.rule, rule.kind, rule.addresses, rule.error)

sbx.set_egress(["api.github.com:443"])     # replace the policy
sbx.set_egress([])                         # close it off
```

```sh
api -X PATCH -d '{"allowlist":["pypi.org:443","10.0.0.53:53/udp"]}' "$TARIT_URL/v1/egress/vm/$VM"
api "$TARIT_URL/v1/vms/$VM/egress-policy/resolved"
```

taritd resolves each host name, allows the public IPv4 addresses it gets, and
resolves again every `TARIT_EGRESS_DNS_REFRESH_SECS` (30). What that means in
practice:

- The guest still needs a resolver it is allowed to reach
  (`TARIT_GUEST_DNS`, plus an entry such as `10.0.0.53:53/udp`).
- The rule is on addresses. Another site served from the same address is
  reachable too.
- A name whose addresses change between lookups can be refused for up to one
  refresh interval. Addresses stay allowed for `TARIT_EGRESS_DNS_HOLD_SECS`
  (3600) after they were last seen.
- No wildcards, at most 16 names per policy, and a name never opens a private,
  loopback or link-local address.
- There is no per-connection log.

## Secrets

A sandbox can call an API with a key it is never given. Store the key as a secret
for its hosts and bind it; the node's egress proxy adds it to the sandbox's
HTTPS requests to those hosts. The node needs `TARIT_SECRETS_KEY_FILE` (a
32-byte key file, mode 600).

```python
from tarit_sdk.sandbox import Sandbox, Secrets

Secrets().put("openai", os.environ["OPENAI_API_KEY"], hosts=["api.openai.com"])
Secrets().put("anthropic", os.environ["ANTHROPIC_API_KEY"], hosts=["api.anthropic.com"], header="x-api-key")

with Sandbox.create(secrets=["openai"], egress=["api.openai.com:443"]) as sbx:
    sbx.run("curl -s https://api.openai.com/v1/models")   # no key in the sandbox
    sbx.set_secrets(["openai", "anthropic"])
```

```sh
api -X PUT -d '{"value":"sk-...","hosts":["api.openai.com"]}' "$TARIT_URL/v1/secrets/openai"
api -X PUT -d '{"secrets":["openai"]}' "$TARIT_URL/v1/vms/$VM/secrets"
```

Without `header` the secret is sent as `Authorization: Bearer <value>`. The
guest's curl, Python's `ssl` and Go trust the proxy's CA through the system
bundle; Node.js needs `NODE_EXTRA_CA_CERTS=/etc/tarit/egress-ca.pem`, and
`httpx` or `requests` need `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`.
The details are in [API.md](API.md#secrets-v1secrets-and-v1vmsidsecrets).

## Events

`follow_events()` yields every status the tenant's sandboxes take, in order:
started, hibernated, woken, stopped. Keep the last cursor to resume.

```python
from tarit_sdk.sandbox import follow_events

for event in follow_events():                 # from now; after=<cursor> resumes
    print(event.cursor, event.vm_id, event.previous_status, "->", event.status)
```

`sbx.events()` does the same for one sandbox. The HTTP form is
`GET /v1/events`, as JSON with a wait or as a server-sent event stream; see
[API.md](API.md#events-get-v1events).

## Environment

Variables set on a sandbox reach every command and shell in it; a command's
own `env` wins.

```python
sbx = Sandbox.create(env={"CI": "1"})
sbx.run("echo $CI")                         # 1
sbx.run("echo $CI", env={"CI": "0"})        # 0
sbx.set_env({"CI": "1", "TZ": "UTC"})       # for what starts next
```

They are visible to the guest and returned by the API; they are not for
credentials.

## Labels and keeping a checkpoint on delete

```python
sbx = Sandbox.create(labels={"user": "u-123"})
Sandbox.find({"user": "u-123"})             # the user's sandboxes; forks inherit labels

checkpoint = sbx.delete(checkpoint=True)    # stop it, keep where it was
later = Sandbox.restore(checkpoint)
```

## Recordings

```python
sbx = Sandbox.create(record=True)
sbx.run("pytest -q")
for item in sbx.recordings():                 # newest first
    print(item.kind, item.summary, item.bytes)
cast = sbx.recording(sbx.recordings(kind="pty")[0])   # asciicast v2
```

Commands, PTY and SSH sessions, and file operations through the API are
recorded; what the guest does on its own is not.

## Check a machine end to end

`orch/tests/e2e_sandbox.sh` starts a throwaway taritd on a free port, with its
own database and socket directory under `/tmp`, runs every step above against
real guests, and removes what it made:

```sh
make build && sudo make guest         # build as your own user, never under sudo

sudo TARIT_KERNEL=$PWD/guest-assets/vmlinux TARIT_ROOTFS=$PWD/guest-assets/rootfs.ext4 \
  orch/tests/e2e_sandbox.sh

# with networking and the egress and secrets stages (needs ip, nft and outbound access)
sudo TARIT_TEST_ENABLE_NET=1 TARIT_KERNEL=... TARIT_ROOTFS=... orch/tests/e2e_sandbox.sh

# some stages only, keeping the taritd log
sudo TARIT_TEST_KEEP_DIR=1 TARIT_KERNEL=... TARIT_ROOTFS=... orch/tests/e2e_sandbox.sh --only checkpoints,fork
```

It prints one line per check and ends with `SANDBOX_E2E_PASS` or
`SANDBOX_E2E_FAIL` and the failed checks. The stages are `exec`, `processes`,
`files`, `checkpoints`, `fork`, `hibernate`, `idle`, `events`, `env`, `labels`,
`usage`, `recordings`, `volumes`, `egress`, `secrets` and `exits`.

To run the same checks against a node that is already up:

```sh
TARIT_URL=... TARIT_API_KEY=... uv run --project sdk/python python orch/tests/sandbox_e2e.py
```

## Limits

- A fleet peer forwards exec, files, terminals, idle policy, checkpoint
  listing and multi-fork to the owner. Request the resolved egress view
  directly from the owner.
- The checkpoint tree is kept per node, and so are secrets and their bindings.
- In-place RAM rollback requires a single node and a VM without attached volumes.
- An idle timeout is not inherited by a fork made on another node, or by a VM
  restored from a snapshot or branch.
- A buffered `exec` cannot run longer than `TARIT_API_REQUEST_TIMEOUT_MS`
  (180 s). Stream it or start it in the background.
- A background command does not by itself count as use of the sandbox: one
  whose only activity is a background command hibernates when its idle timeout
  passes, and the command carries on after the wake. Reading its status or
  output counts as use.
