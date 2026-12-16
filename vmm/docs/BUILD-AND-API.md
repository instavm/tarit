# VMM Build & API/CLI Documentation

## Building the Binary

### Prerequisites

- **Rust 1.95+** (stable)
- **Linux x86_64 host with KVM** (`/dev/kvm`) for running VMs
- For OCI image pulling: `skopeo`, `umoci`, `e2fsprogs` (`sudo apt install skopeo umoci e2fsprogs`)

From the repository root, `sudo make guest` downloads Tarit's pinned,
checksum-verified ELF `vmlinux` and creates an agent-enabled rootfs under
`guest-assets/`. If the release artifact is unavailable, it builds the same
kernel from checksum-pinned source. The loader also supports user-supplied
`bzImage` kernels, but the release artifact is `vmlinux`.

### Build Commands

```sh
cd vmm  # from the repository root

# Development build (debug)
cargo build --workspace

# Production build with KVM boot support
cargo build --release --features boot

# Cross-compile check from macOS (type-check KVM code without running)
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=true \
  cargo check --workspace --target x86_64-unknown-linux-gnu \
  --features vmm-core/kvm
```

### Feature Flags

| Feature | Purpose |
|---|---|
| `boot` | Enable the `vmm` binary full boot path. This forwards to the KVM-enabled core/API path. |
| `vmm-core/kvm` | Enable KVM ioctl wrappers for workspace cross-checks and core tests. |

### Running Tests

```sh
# Unit tests (no KVM needed, runs on macOS too)
cargo test --workspace

# KVM smoke tests (Linux+KVM only)
sudo cargo test -p vmm-memory-backend --features kvm -- --include-ignored

# E2E integration tests (Linux+KVM, run from vmm/)
sudo VMM_TEST_KERNEL=../guest-assets/vmlinux \
  VMM_TEST_ROOTFS=../guest-assets/rootfs.ext4 \
  cargo test -p vmm-integration --features kvm -- --include-ignored

# Comprehensive test (44 feature checks)
sudo VMM_TEST_KERNEL=../guest-assets/vmlinux \
  VMM_TEST_ROOTFS=../guest-assets/rootfs.ext4 \
  cargo test -p vmm-integration --features kvm --test comprehensive_e2e -- --include-ignored --nocapture

# Virtio-blk E2E (5 tests: read/write/flush/RO/OOB)
sudo cargo test -p vmm-integration --test virtio_blk_e2e -- --include-ignored

# Clippy + fmt
cargo clippy --workspace --all-targets --features vmm-core/kvm -- -D warnings
cargo fmt --all -- --check
```

---

## CLI Reference

### `vmm run` (`start`): Boot a fresh VM

```text
vmm run [--kernel <PATH>] [OPTIONS]
```

| Flag | Default | Description |
|---|---|---|
| `--kernel <PATH>` | installed pinned kernel | Path to a user-supplied bzImage or vmlinux |
| `--cmdline <CMDLINE>` | loader default | Kernel command line |
| `--initramfs <PATH>` | none | Path to initramfs image |
| `--mem <MIB>` | 256 | Guest memory size in MiB |
| `--vcpus <N>` | 1 | Number of vCPUs |
| `--rootfs <PATH>` | none | Attach a boot rootfs as `/dev/vda` read-write |
| `--volume <PATH[:ro\|rw]>` | none | Attach a storage volume (repeatable) |
| `--overlay <PATH>` | none | Attach a private CoW overlay for each `--volume` |
| `--net <SPEC>` | none | Attach virtio-net to a pre-created TAP (`tap=<name>[,mac=...]`) |
| `--full-boot` | off | Enable IRQCHIP + PIT (needed to reach userspace init) |
| `--jail <DIR>` | none | Run inside a jail rooted at `DIR` |
| `--uid <UID>` | 1000 | UID to drop to when jailed |
| `--gid <GID>` | 1000 | GID to drop to when jailed |

**Examples:**
```sh
# Fast boot for a purpose-built HLT benchmark kernel
vmm run --kernel /path/to/hlt-test-kernel --mem 256

# Full boot with rootfs
vmm run --kernel ../guest-assets/vmlinux --rootfs ../guest-assets/rootfs.ext4 --full-boot \
  --cmdline "root=/dev/vda console=ttyS0 reboot=k panic=1 nokaslr"

# With initramfs
vmm run --kernel ../guest-assets/vmlinux --initramfs guest/initramfs.cpio.gz \
  --mem 512 --full-boot
```

### `vmm create`: Boot a VM inside `vmm serve` (via API)

```text
vmm create [--kernel <PATH>] [OPTIONS] [--socket <PATH>]
```

This sends an API `create` request to an existing `vmm serve` socket.

| Flag | Default | Description |
|---|---|---|
| `--kernel <PATH>` | installed pinned kernel | Path to a user-supplied bzImage or vmlinux |
| `--cmdline <CMDLINE>` | loader default, with `root=/dev/vda rw` prepended when `--rootfs` is set | Kernel command line |
| `--initramfs <PATH>` | none | Path to initramfs image |
| `--mem <MIB>` | 256 | Guest memory size in MiB |
| `--vcpus <N>` | 1 | Number of vCPUs |
| `--rootfs <PATH>` | none | Attach a boot rootfs as `/dev/vda` read-write |
| `--volume <PATH[:ro\|rw]>` | none | Attach a storage volume (repeatable) |
| `--overlay <PATH>` | none | Attach a private CoW overlay for each `--volume` |

When `--kernel` is omitted, interactive `run` and `create` commands verify the
installed pinned kernel and offer a `[y/N]` download if it is missing.
Non-interactive commands fail with an install command instead of prompting.

### `vmm kernel install`: Install the pinned kernel

```text
vmm kernel install [--output <PATH>] [--force]
```

The command downloads the version and URL embedded at build time, requires
HTTPS, verifies the embedded SHA-256, and installs with an atomic rename.
The default cache stores each build under `kernels/<linux-version>/<sha256>/vmlinux`.
A matching installation at the previous version-only path is still usable offline.
After upgrading, run `vmm kernel install` as the account that starts the VMM to
install a changed pin before starting guests non-interactively. An older binary
can continue using its installed kernel. `TARIT_KERNEL` overrides the default path. `--force` replaces a regular file
whose checksum is wrong; symlinks and non-regular files are rejected.

### `vmm serve` (`server`): Start the API server

```text
vmm serve [OPTIONS] [--socket <PATH>]
```

| Flag | Default | Description |
|---|---|---|
| `--socket <PATH>` | `/run/vmm.sock` | Unix socket path |
| `--jail <DIR>` | none | Run the served VM path inside a jail |
| `--uid <UID>` | 1000 | UID to drop to when jailed |
| `--gid <GID>` | 1000 | GID to drop to when jailed |
| `--netns <PATH>` | none | Enter a network namespace when jailed |
| `--isolate-network` | off | Create an empty VMM process network namespace while using inherited TAP descriptors |
| `--pid-namespace` | off | Run the VMM child as PID 1 in a dedicated PID namespace |
| `--seccomp` | automatic with `--jail` | Compatibility flag for the mandatory built-in profile; jail mode cannot disable seccomp |
| `--cgroup <PATH>` | none | Apply cgroup v2 limits under this cgroup path |
| `--cgroup-memory-max <BYTES>` | none | Set `memory.max` |
| `--cgroup-cpu-max <QUOTA/PERIOD\|MILLICPU>` | none | Set `cpu.max` |
| `--cgroup-pids-max <N>` | none | Set `pids.max` |
| `--cpuset <CPUS>` | none | Set `cpuset.cpus` |

**Example:**
```sh
vmm serve --socket /tmp/vmm.sock
```

`--cgroup-memory-max`, `--cgroup-cpu-max`, `--cgroup-pids-max`, and `--cpuset`
require `--cgroup`. `--cgroup-memory-max` accepts bytes or K/M/G/T suffixes.
`--cgroup-cpu-max` accepts `max`, `1000m`, `QUOTA/PERIOD`, or `QUOTA PERIOD`.

### `vmm restore` (`load`): Restore from snapshot

```text
vmm restore --snapshot <PATH> [OPTIONS]
```

| Flag | Default | Description |
|---|---|---|
| `--snapshot <PATH>` | (required) | Path to the snapshot file |
| `--jail <DIR>` | none | Run inside a jail rooted at `DIR` |
| `--uid <UID>` | 1000 | UID to drop to when jailed |
| `--gid <GID>` | 1000 | GID to drop to when jailed |

### `vmm snapshot` (`snap`): Snapshot a running VM (via API)

```text
vmm snapshot [--diff] [--socket <PATH>]
```

| Flag | Default | Description |
|---|---|---|
| `--diff` | off | Capture changed RAM against a usable parent, or a full snapshot on the first capture. |

### `vmm snapshot-verify`: Check a full snapshot file offline

```text
vmm snapshot-verify [--record] <PATH>
```

| Flag | Default | Description |
|---|---|---|
| `<PATH>` | (required) | Full (`VMSN`) snapshot file |
| `--record` | off | Mark this version of the file verified for restores |

Checks the header, state CRC and RAM CRC as a restore does, reading only the
RAM image's data extents (holes count as zeros without being read), and prints
one JSON line:

```json
{"verified":true,"mem_len":9233760256,"data_bytes":157286400,"recorded":true,"elapsed_ms":101}
```

A mapped restore checks the RAM CRC the first time it maps a file and records
the result in the `user.tarit.ram-verified` xattr, keyed by the file's device,
inode, size, mtime, layout and CRC, so later restores of the same unmodified
file skip the check. A VMM that cannot write the file, such as a jailed one
with the snapshot bind-mounted read-only, cannot record it and checks again on
every restore. `--record` records it beforehand; run it as a user that can
write the file, on the file the jail mounts (a copy has its own identity). Any
failed check exits non-zero and records nothing.

### `vmm status` (`info`): Show VM status

```text
vmm status [--socket <PATH>]
```

### `vmm exec` (`run-in`): Execute a command in a guest

```text
vmm exec <COMMAND> [--timeout <MS>] [--socket <PATH>]
```

| Flag | Default | Description |
|---|---|---|
| `<COMMAND>` | (required) | Command to execute |
| `--timeout <MS>` | 5000 | Timeout in milliseconds. `0` selects the built-in 30 second timeout |

### `vmm attach-pty`: Attach an interactive PTY

```text
vmm attach-pty [--shell <SHELL>] [--socket <PATH>]
```

| Flag | Default | Description |
|---|---|---|
| `--shell <SHELL>` | guest default | Shell path to exec in the guest |

### `vmm stop` (`kill`): Stop a VM

```text
vmm stop [--socket <PATH>]
```

### `vmm gc`: Remove orphaned VMM scratch files

```text
vmm gc [--dir /tmp] [--max-age <SECS>]
```

| Flag | Default | Description |
|---|---|---|
| `--dir <DIR>` | `/tmp` | Directory to sweep |
| `--max-age <SECS>` | 3600 | Minimum scratch-file age before removal |

Removes only old VMM scratch names (`vmm-live.snap`,
`.vmm-suspend-<pid>-<ts>.snap`, `vmm-ov-<pid>-<ts>-*.cow`) that are not open by
any process on Linux. User-requested snapshot files and caller-owned overlays
are preserved.

### `vmm pause` / `vmm resume`: Pause/resume a VM

```text
vmm pause [--socket <PATH>]
vmm resume [--socket <PATH>]
```

### `vmm suspend`: Pause and release resident guest RAM

```text
vmm suspend [--socket <PATH>]
vmm resume [--socket <PATH>]
```

### `vmm update-egress` (`egress`): Validate egress rules for a live VM

The VMM reports `"enforced": false`. Apply the rules on the host or through taritd.

```text
vmm update-egress --allow <RULE>... [--allow-existing] [--socket <PATH>]
```

| Flag | Default | Description |
|---|---|---|
| `--allow <RULE>` | none | Allowlist rule. Repeatable |
| `--allow-existing` | off | Allow existing connections to persist |

**Rule format:** `cidr:port/proto` (e.g., `10.0.0.0/8:443/tcp`) or bare `cidr`.

```sh
vmm update-egress --allow 10.0.0.0/8:443/tcp --allow 8.8.8.8/32:53/udp
```

### `vmm pull` (`oci-pull`): Pull an OCI image and convert to ext4

```text
vmm pull <IMAGE_REF> --output <PATH> [--size <MIB>] [--auth <PATH>] [--agent <PATH>]
```

```sh
sudo vmm pull docker://ubuntu:22.04 --output ubuntu.ext4 --size 1024
sudo vmm pull ghcr.io/owner/repo:tag --output app.ext4 --auth ~/.docker/auth.json \
  --agent guest/agent/vmm-agent
```

Registry pulls need permission to restore file ownership with `umoci`. For rootless conversion, use a local `docker-daemon:` or `podman:` source with `debugfs` available.

With `--agent`, the pull path installs the guest exec agent at
`/usr/sbin/vmm-agent` and atomically points `/sbin/init` at it. This intentionally
replaces an OCI image's init because Tarit boots the injected agent as PID 1;
the image's container entrypoint and init system are not started automatically.

| Flag | Default | Description |
|---|---|---|
| `<IMAGE_REF>` | (required) | OCI image reference |
| `--output <PATH>` | (required) | Output disk image path |
| `--size <MIB>` | 1024 | Disk image size in MiB and basis for OCI unpack limits |
| `--auth <PATH>` | none | Auth file path for private registries |
| `--agent <PATH>` | none | Compiled guest exec agent to inject |

Before unpack, Tarit verifies every manifest, config, and layer descriptor
against the referenced regular file and SHA-256 digest. It rejects manifests or
configs over 8 MiB, more than 128 layers, compressed or expanded layer streams
over twice the requested disk size, a single file larger than the requested
disk, paths over 4096 bytes, or more than `max(16384, 256 * MIB)` layer entries.
Rejection exits non-zero, publishes no output image, and removes the private
build workspace. Increase `--size` only when the intended filesystem genuinely
requires a larger image and corresponding unpack budget.

### Global Flags

| Flag | Description |
|---|---|
| `-v` | Verbose logging (info level) |
| `-vv` | Debug logging |
| `--socket <PATH>` | Default API socket for API commands (default: `/run/vmm.sock`) |

---

## API Reference

### Protocol

The API server listens on a Unix domain socket and accepts **length-prefixed JSON**:
```
[4-byte big-endian length][JSON body]
```

Each connection handles one request → one response, except `attach_pty` and
`attach_agent`, which switch the connection to stream framing. During a guest exec, `status` can
read the current VM state and uptime. The VMM serializes other framed commands,
with room for one waiting command. If that queue fills, the next command
receives an error before it starts.

The maximum accepted frame body is 16 MiB. The server creates a missing socket
parent directory with mode `0700`, sets the socket node to mode `0600`, and
removes a stale socket node only when that path is a socket. On Linux, API peers
must be root or the same effective UID as the server.

### Requests

All requests are JSON objects with an `op` field (snake_case):

#### `create`: Boot a new VM

```json
{
  "op": "create",
  "config": {
    "kernel": {
      "path": "../guest-assets/vmlinux",
      "cmdline": "console=ttyS0 quiet loglevel=0 reboot=k panic=-1 nomodule pci=off root=/dev/vda rw init=/usr/sbin/vmm-agent",
      "initramfs": null
    },
    "memory": { "size_mib": 256 },
    "vcpus": { "count": 1 },
    "volumes": [
      { "path": "build/ubuntu-agent.ext4", "read_only": false }
    ],
    "net": []
  }
}
```

The rootfs in this example is produced by `vmm pull --agent`, which installs the
exec agent at `/usr/sbin/vmm-agent` so the VM can service `exec` requests.

`create` has one field, `config`. `config` contains:

| Field | Required | Description |
|---|---:|---|
| `kernel.path` | yes | Kernel image path |
| `kernel.cmdline` | yes | Kernel command line |
| `kernel.initramfs` | no | Initramfs path, or `null` |
| `memory.size_mib` | yes | Guest memory in MiB |
| `vcpus.count` | yes | Number of vCPUs |
| `volumes` | no | Volume list. Defaults to `[]` |
| `volumes[].path` | yes | Disk image path |
| `volumes[].read_only` | yes | Open the disk read-only when no overlay is set |
| `volumes[].overlay` | no | CoW overlay path, or `null` |
| `net` | no | Network device list. Defaults to `[]` |
| `net[].tap` | yes | Host TAP name |
| `net[].guest_mac` | no | Guest MAC, or `null` |
| `net[].guest_ip` | no | Guest IPv4 address (no prefix), or `null`. Unless the kernel command line already has `ip=`, the VMM configures the guest's eth0 at boot with this address, using the TAP's host address and netmask as gateway and netmask |
| `net[].port_forwards` | no | Port forward list. Defaults to `[]`. Recorded for the orchestrator, which installs the DNAT rules; a VMM run on its own does not forward ports |
| `net[].port_forwards[].host_port` | yes | Host port |
| `net[].port_forwards[].guest_port` | yes | Guest port |
| `net[].port_forwards[].proto` | no | Protocol. Defaults to `tcp` |

Optional fields may be `null` or omitted when using the shared wire types.

#### `stop`: Stop a VM
```json
{ "op": "stop" }
```

#### `pause`: Pause a VM
```json
{ "op": "pause" }
```

#### `resume`: Resume a paused VM
```json
{ "op": "resume" }
```

#### `suspend`: Pause and release resident guest RAM
```json
{ "op": "suspend" }
```

#### `snapshot`: Create a snapshot
```json
{ "op": "snapshot", "diff": false }
```
Set `diff` to `true` to request a diff against a usable parent. A first diff request without a parent produces a full snapshot.

#### `restore`: Restore from a snapshot file
```json
{ "op": "restore", "snapshot_path": "/tmp/vmm-vm-1.snap", "overlay": null }
```
`overlay` is optional. Use it for a private CoW overlay on restore.

#### `exec`: Execute a command in the guest
```json
{ "op": "exec", "command": "echo hello", "timeout_ms": 5000 }
```
`timeout_ms` defaults to `0` in the wire type. The controller treats `0` as
the built-in 30 second timeout.

#### `repair_guest_network`: Reapply guest IPv4 configuration
```json
{
  "op": "repair_guest_network",
  "network": {
    "addr": "172.16.0.2",
    "prefix": 30,
    "gateway": "172.16.0.1",
    "dns_servers": []
  }
}
```
The address and gateway must be IPv4 addresses, the prefix must be `0..=32`,
and each DNS entry must be an IP address. The guest agent applies and verifies
the address, netmask, link state, and single default route directly through the
Linux network API. Restore does not require `iproute2` in the guest image.

#### `attach_pty`: Attach an interactive PTY stream
```json
{ "op": "attach_pty", "cols": 120, "rows": 40, "shell": "/bin/sh" }
```
`cols` and `rows` are required. `shell` is optional.

#### `attach_agent`: Open a guest agent session
```json
{ "op": "attach_agent" }
```
The connection becomes a relay to the guest agent for one command or file
operation. Sessions run concurrently and do not queue behind `exec`. The frame
protocol is described under "Agent sessions" in `docs/INTEGRATION.md`.

#### `update_egress`: Update egress policy on a live VM
```json
{
  "op": "update_egress",
  "allowlist": ["10.0.0.0/8:443/tcp", "8.8.8.8/32:53/udp"],
  "allow_existing": true
}
```
Rules are `cidr:port/proto`, `cidr:port`, or bare `cidr`. The default protocol
for `cidr:port` is `tcp`. Bare `cidr` allows any protocol and port.
`allow_existing` defaults to `false`. The handler validates the rules and
reports the rule count without applying them. When `vmm serve` entered a
network namespace with `--netns`, it returns an error instead, because the
VMM's seccomp filters do not let it run `nft`. Apply egress policy through
`taritd`, which enforces it on the host.

#### `status`: Return VM health and configuration
```json
{ "op": "status" }
```

#### `memory_hotplug_status` / `set_memory_hotplug`: Live virtio-mem resize

Only for VMs created with `memory.boot_size_mib` (virtio-mem). Sizes are MiB
and exclude boot RAM. `requested_size_mib` grows or shrinks (`0` unplugs all)
and must be a multiple of `block_size_mib`, at most `total_size_mib`.
`wait_timeout_ms` (optional, at most 60000) waits until plugged equals
requested. See `docs/memory-growth.md` at the repository root.
```jsonl
{ "op": "memory_hotplug_status" }
{ "op": "set_memory_hotplug", "requested_size_mib": 2048, "wait_timeout_ms": 30000 }
```

### Responses

All responses are JSON objects with a `status` field:

| Status | Fields | Used by |
|---|---|---|
| `ok` | none | `create`, `pause`, `suspend`, `resume`, `stop` |
| `snapshot` | `path` | `snapshot` |
| `restored` | none | `restore` |
| `exec` | `exit_code`, `stdout`, `stderr`, `duration_ms` | `exec` |
| `guest_network_repaired` | none | `repair_guest_network` |
| `egress_updated` | `rules_applied`, `enforced` | `update_egress` |
| `vm_status` | `state`, `uptime_ms`, `vcpus`, `mem_mib`, `volumes`, `nets`, `kernel`, `vcpu_alive` | `status` |
| `memory_hotplug` | `total_size_mib`, `block_size_mib`, `plugged_size_mib`, `requested_size_mib`, `boot_memory_mib` | `memory_hotplug_status`, `set_memory_hotplug` |
| `err` | `msg` | Any non-PTY request |

```jsonl
{ "status": "ok" }
{ "status": "snapshot", "path": "/tmp/vmm-vm-1.snap" }
{ "status": "restored" }
{ "status": "exec", "exit_code": 0, "stdout": "hello\n", "stderr": "", "duration_ms": 15 }
{ "status": "egress_updated", "rules_applied": 2, "enforced": true }
{ "status": "vm_status", "state": "running", "uptime_ms": 1234, "vcpus": 1, "mem_mib": 256, "volumes": 1, "nets": 1, "kernel": "../guest-assets/vmlinux", "vcpu_alive": true }
{ "status": "err", "msg": "VM not found" }
```

The guest agent merges stderr into stdout, so `exec` responses carry the
combined output in `stdout` and the `stderr` field is currently always an
empty string.

`state` is one of `created`, `running`, `paused`, `suspended`, or `stopped`.
Bad JSON returns `{"status":"err","msg":"bad request: ..."}`. A handler panic
is caught and returned as `{"status":"err","msg":"internal error: ..."}`.

`attach_pty` returns no JSON response. After the request, the connection uses
the PTY frame protocol described in `docs/ssh-pty.md`. `attach_agent` returns
no JSON response either; a failure to open the session arrives as one session
`ERROR` frame.

### Client Example (Python)

```python
import socket, struct, json

def recv_exact(sock, n):
    chunks = []
    while n:
        chunk = sock.recv(n)
        if not chunk:
            raise RuntimeError("socket closed")
        chunks.append(chunk)
        n -= len(chunk)
    return b"".join(chunks)

def vmm_request(socket_path, request):
    body = json.dumps(request).encode()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(socket_path)
    s.sendall(struct.pack(">I", len(body)) + body)
    resp_len = struct.unpack(">I", recv_exact(s, 4))[0]
    resp = json.loads(recv_exact(s, resp_len))
    s.close()
    return resp

# Boot a VM from an agent-baked rootfs created with `vmm pull --agent`.
print(vmm_request("build/run/vmm.sock", {
    "op": "create",
    "config": {
        "kernel": {
            "path": "../guest-assets/vmlinux",
            "cmdline": "console=ttyS0 quiet loglevel=0 reboot=k panic=-1 nomodule pci=off root=/dev/vda rw init=/usr/sbin/vmm-agent",
            "initramfs": None,
        },
        "memory": {"size_mib": 256},
        "vcpus": {"count": 1},
        "volumes": [{"path": "build/ubuntu-agent.ext4", "read_only": False}],
        "net": []
    }
}))

# Execute a command through the guest agent.
print(vmm_request("build/run/vmm.sock", {"op": "exec", "command": "uname -r", "timeout_ms": 5000}))

# VM status
print(vmm_request("build/run/vmm.sock", {"op": "status"}))

# Snapshot
print(vmm_request("build/run/vmm.sock", {"op": "snapshot", "diff": False}))

# Stop
print(vmm_request("build/run/vmm.sock", {"op": "stop"}))
```

### Client Example (curl)

The API uses a Unix socket, not HTTP. Use `socat` or `nc`:
```sh
echo -ne '\x00\x00\x00\x0f{"op":"status"}' | socat - UNIX-CONNECT:/tmp/vmm.sock
```

---

## Architecture

```
crates/
  vmm-core/           KVM VM/vCPU, run loop, CPU templates, controller,
                      live snapshot, security, clone, OCI, UFFD, guest channel
  vmm-memory-backend/ Guest memory (mmap), dirty bitmap, KVM registration,
                      dirty-log ioctl, UFFD lazy restore
  vmm-loader/         Kernel load (bzImage/ELF), E820 map, zero page, cmdline
  vmm-devices/        MMIO bus, virtio-mmio transport, isolated virtio-blk
                      queue workers, virtio-net, virtio-rng, serial
  vmm-snapshot/       CRC state file, diff snapshots, clone plans, live
                      snapshot convergence, snapshot format
  vmm-net/            TAP creation, nftables egress compiler, DNS-aware
                      allowlists, port forwarding, live egress update, rate limiter
  vmm-jailer/         Jailer config, seccomp profiles, cgroup limits, real
                      execution (chroot + namespaces + privilege drop)
  vmm-migration/      Migration state machine, negotiation, transport config
  vmm-api/            Length-prefixed JSON over UDS, request/response types,
                      dispatch
  vmm-integration/    E2E tests (boot, snapshot, egress, virtio-blk, comprehensive)
src/                  The vmm binary (CLI + wiring)
docs/                 Build and API reference, design choices, integration, benchmarks
ci/                   CI scripts (check.sh, kvm-runner-bootstrap.sh, perf-gates.sh)
guest/                Guest kernel configs, release tooling, and agent
```

## Security Model

- **Seccomp confinement**: each queue worker has a purpose-specific syscall
  profile. Block workers can poll and use pre-opened storage descriptors but
  cannot open paths, create sockets, use network syscalls, or issue ioctls.
- **VM-to-VM isolation**: each VM gets its own netns, no bridge between VMs
- **Host-enforced egress**: nftables default-deny + allowlist, guest cannot alter
- **Jailer**: chroot + mount namespace + privilege drop + seccomp + cgroup v2 limits
- **KVM isolation**: guest "physical" memory is host userspace pages, guest can't read host memory
