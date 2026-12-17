# Standalone operation

This guide runs Tarit VMM with no `taritd` and no external control plane. The model is still one VMM process per microVM. There is no VM id flag.

See [BUILD-AND-API.md](BUILD-AND-API.md) for the full CLI reference.

## Prerequisites

- x86_64 Linux with KVM available at `/dev/kvm`.
- Rust 1.95 or newer to build the VMM.
- The release ELF `vmlinux`, prepared with `sudo make guest` from the
  repository root. The loader also accepts user-supplied bzImage kernels.
- An ext4 rootfs image for userspace boot.
- Root or the needed capabilities for KVM, TAP devices, network namespaces, cgroups, and jailing.
- For OCI image conversion: `skopeo`, `umoci`, and `e2fsprogs`.
- For lazy (UFFD) restore: Linux 6.1 or newer with `/dev/userfaultfd` that the
  VMM can open (a jailed VMM opens it before dropping privileges). On older
  kernels authenticated snapshots and explicit lazy restores fail; other
  restores use the mapped or eager path.

Build the binary on the Linux host:

```sh
make vmm
sudo make guest
cd vmm
```

Pass `--kernel ../guest-assets/vmlinux` to use the resulting kernel.
For a published release, `sudo target/release/vmm kernel install` downloads just
the pinned binary and verifies its SHA-256. Only `make guest` falls back to
building from source when the download is unavailable. Interactive `run` and `create` commands offer the same
install when `--kernel` is omitted. Automation never prompts.

## One-shot boot with `vmm run`

`vmm run` boots a VM from CLI flags and runs it in the foreground. It does not create a control socket. Use `vmm serve` if you need API control.

Fast boot mode is the default. It is useful for kernel-load and HLT-loop checks:

```sh
sudo target/release/vmm run --kernel /path/to/hlt-test-kernel --mem 256
```

For a normal Linux userspace boot from an ext4 rootfs, use `--full-boot`:

```sh
sudo target/release/vmm run --kernel ../guest-assets/vmlinux \
  --rootfs ../guest-assets/rootfs.ext4 \
  --mem 512 \
  --vcpus 1 \
  --full-boot \
  --cmdline "root=/dev/vda console=ttyS0 reboot=k panic=1 nokaslr"
```

Attach a data volume with a private CoW overlay. `--overlay` applies to `--volume`, not to `--rootfs`. If any overlays are specified, provide one overlay for each `--volume`.

```sh
mkdir -p run
sudo target/release/vmm run --kernel ../guest-assets/vmlinux \
  --rootfs ../guest-assets/rootfs.ext4 \
  --volume disks/data-base.ext4:ro \
  --overlay run/vm0-data.cow \
  --full-boot \
  --cmdline "root=/dev/vda console=ttyS0 reboot=k panic=1 nokaslr"
```

Attach virtio-net to a host TAP. The operator creates the TAP and gives it a host address; with `guest_ip` set (API `net[].guest_ip`), the VMM configures the guest's eth0 at boot using the TAP's address as gateway, unless the kernel command line already has `ip=`. Routing and NAT beyond the TAP stay with the operator or orchestrator.

```sh
sudo ip tuntap add dev tap0 mode tap
sudo ip addr add 172.16.0.1/24 dev tap0
sudo ip link set tap0 up
sudo target/release/vmm run --kernel ../guest-assets/vmlinux \
  --rootfs ../guest-assets/rootfs.ext4 \
  --net tap=tap0,mac=02:00:00:00:00:02 \
  --full-boot \
  --cmdline "root=/dev/vda console=ttyS0 reboot=k panic=1 nokaslr"
```

For name resolution, add `tarit.dns=1.1.1.1[,second-server]` to the kernel
command line. When the guest agent runs as init and the image has no usable
`/etc/resolv.conf`, it writes one from that list (IPv4 or IPv6 literals; up to
three). Without `tarit.dns=`, it uses nameservers the kernel learned from an
`ip=...:<dns0>:<dns1>` argument. An image that already ships a non-empty
`/etc/resolv.conf` is left alone. The orchestrator provisions DNS itself.

### `run` flags

| Flag | Default | Meaning |
|---|---:|---|
| `--kernel <PATH>` | installed pinned kernel | User-supplied bzImage or vmlinux. |
| `--cmdline <CMDLINE>` | loader default | Kernel command line. |
| `--initramfs <PATH>` | none | Optional initramfs image. |
| `--mem <MIB>` | `256` | Guest memory in MiB. |
| `--vcpus <N>` | `1` | Number of vCPUs. |
| `--rootfs <PATH>` | none | Rootfs image attached as the first block device. |
| `--volume <PATH[:ro|rw]>` | none | Additional data volume. Repeatable. |
| `--overlay <PATH>` | none | Private sparse CoW overlay for each `--volume`. Repeatable, requires `--volume`. |
| `--net <SPEC>` | none | One virtio-net device. Format: `tap=<name>[,mac=aa:bb:cc:dd:ee:ff]`. |
| `--full-boot` | off | Enable IRQCHIP and PIT for normal userspace boot. |
| `--jail <CHROOT_DIR>` | none | Apply jailer confinement before boot. |
| `--uid <UID>` | `1000` | UID to drop to when jailed. |
| `--gid <GID>` | `1000` | GID to drop to when jailed. |

## API-server workflow with `vmm serve`

`vmm serve` starts one API server for one VM. It blocks in the foreground and listens on a Unix domain socket.

```sh
sudo target/release/vmm serve --socket /tmp/vmm.sock
```

Use `vmm create` to send an API `create` request, or send the same request
with any framed JSON client. Then use the CLI API subcommands against the same
socket.

```sh
target/release/vmm --socket /tmp/vmm.sock create \
  --kernel ../guest-assets/vmlinux \
  --rootfs ../guest-assets/rootfs.ext4 \
  --mem 512 \
  --vcpus 1 \
  --cmdline "root=/dev/vda console=ttyS0 reboot=k panic=1 nokaslr"
```

```sh
python3 - <<'PY'
import json, socket, struct

SOCK = "/tmp/vmm.sock"

def recvn(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise EOFError("socket closed")
        data += chunk
    return data

req = {
    "op": "create",
    "config": {
        "kernel": {
            "path": "../guest-assets/vmlinux",
            "cmdline": "root=/dev/vda console=ttyS0 reboot=k panic=1 nokaslr",
            "initramfs": None,
        },
        "memory": {"size_mib": 512},
        "vcpus": {"count": 1},
        "volumes": [{"path": "../guest-assets/rootfs.ext4", "read_only": False, "overlay": None}],
        "net": [],
    },
}
body = json.dumps(req).encode()
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.connect(SOCK)
    s.sendall(struct.pack(">I", len(body)) + body)
    size = struct.unpack(">I", recvn(s, 4))[0]
    print(recvn(s, size).decode())
PY
```

Drive the running VM through the socket. The global `--socket` flag selects the target `vmm serve` process.

```sh
target/release/vmm --socket /tmp/vmm.sock status
target/release/vmm --socket /tmp/vmm.sock exec "uname -a" --timeout 5000
target/release/vmm --socket /tmp/vmm.sock attach-pty --shell /bin/sh
target/release/vmm --socket /tmp/vmm.sock pause
target/release/vmm --socket /tmp/vmm.sock resume
target/release/vmm --socket /tmp/vmm.sock suspend
target/release/vmm --socket /tmp/vmm.sock resume
target/release/vmm --socket /tmp/vmm.sock snapshot
target/release/vmm --socket /tmp/vmm.sock snapshot --diff
target/release/vmm --socket /tmp/vmm.sock snapshot --base /path/to/last.snap
target/release/vmm --socket /tmp/vmm.sock snapshot --memory-only
target/release/vmm --socket /tmp/vmm.sock snapshot --live
target/release/vmm --socket /tmp/vmm.sock update-egress \
  --allow 10.0.0.0/8:443/tcp \
  --allow 8.8.8.8/32:53/udp \
  --allow-existing
target/release/vmm --socket /tmp/vmm.sock stop
```

### Snapshots, disks, and forks

A regular `snapshot` (full or `--diff`) also captures every writable disk in the same pause as memory, so the snapshot can be restored after the source VM is gone and forked any number of times at once:

- a volume with a CoW `overlay` has its upper copied;
- a disk the guest writes directly is copied whole and becomes the read-only lower of each restore;
- read-only volumes and inherited (orchestrator persistent) volumes are not copied.

Copies use reflink when the filesystem supports it and otherwise copy only the allocated extents. The command prints the captured files as `volume_paths` and releases them to you with the snapshot. Keep them with the snapshot file: restore looks for a moved capture beside the snapshot. Captured disks carry the `user.tarit.disk-template` xattr; every restore writes to its own private overlay in the VMM runtime directory, removed when the VM stops, so captures never change. Use `snapshot --memory-only` for the old memory-only behaviour (the API's `capture_disks: false`, which the orchestrator uses because it manages disks itself). Live snapshots capture a single overlay and require reflink.

A restore enables dirty-page tracking before the guest runs, so `snapshot --diff` after a restore writes only the pages the guest changed since that snapshot. Restoring the tip of a diff chain maps the base image and the long page runs of each diff directly, so it does not slow down as the chain grows.

`snapshot --base PATH` (the API's `base`) takes a full, standalone snapshot while pausing the guest only long enough to write the pages it changed since `PATH`; the rest is copied from `PATH` after the guest resumes. `PATH` must be this VM's last full snapshot, or the snapshot it was restored from, unchanged: the VMM checks its header, size and checksums, and otherwise logs why and takes an ordinary full snapshot. The result is identical to a full snapshot and does not depend on `PATH` afterwards, so either file can be deleted. Use it for the checkpoint, resume, checkpoint loop, where a diff chain would keep every parent alive.

After a restore you do not need `--base` for the first checkpoint: a VM restored lazily or from a mapped file keeps that file open anyway and uses it as the base, even if you delete or move it. Before any byte of a base is used, the VMM checks the base's memory CRC against its header; if they differ the snapshot fails and the next one is an ordinary full snapshot. A caller that pauses the VM itself (to capture other state in the same pause) can send the API's `resume: true` with `snapshot` so the VM resumes as soon as its memory is captured, before the copy from the base.

After a lazy (UFFD) restore, KVM counts every page the guest has touched since the restore as dirty, reads included, so the pause covers those pages rather than only the ones it wrote.

Restore inside a `vmm serve` process by sending the API `restore` request. `overlay` is optional.

```sh
python3 - <<'PY'
import json, socket, struct

SOCK = "/tmp/vmm.sock"
SNAPSHOT = "/path/to/snapshot.snap"

def recvn(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise EOFError("socket closed")
        data += chunk
    return data

req = {"op": "restore", "snapshot_path": SNAPSHOT, "overlay": None}
body = json.dumps(req).encode()
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.connect(SOCK)
    s.sendall(struct.pack(">I", len(body)) + body)
    size = struct.unpack(">I", recvn(s, 4))[0]
    print(recvn(s, size).decode())
PY
```

To restore as a separate foreground VMM process, use the local restore command instead:

```sh
sudo target/release/vmm restore --snapshot /path/to/snapshot.snap
```

### `serve` flags

`--socket` is a global flag used by `serve` and by API client subcommands.

| Flag | Default | Meaning |
|---|---:|---|
| `--socket <PATH>` | `/run/vmm.sock` | Unix socket path. |
| `--jail <CHROOT_DIR>` | none | Apply jailer confinement before serving. |
| `--uid <UID>` | `1000` | UID to drop to when jailed. |
| `--gid <GID>` | `1000` | GID to drop to when jailed. |
| `--netns <PATH>` | none | Network namespace path to enter when jailed. |
| `--isolate-network` | off | Create an empty VMM process network namespace. Host networking must be supplied through inherited TAP descriptors. |
| `--pid-namespace` | off | Fork the VMM child as PID 1 in a new PID namespace while a privilege-dropped launcher remains visible to the host supervisor. |
| `--seccomp` | automatic with `--jail` | Compatibility flag for the mandatory built-in profile; jail mode cannot disable seccomp. |
| `--cgroup <PATH>` | none | cgroup v2 path for the served VMM process. |
| `--cgroup-memory-max <BYTES>` | none | Set `memory.max`. Accepts bytes or K/M/G/T suffixes. Requires `--cgroup`. |
| `--cgroup-cpu-max <QUOTA/PERIOD|MILLICPU>` | none | Set `cpu.max`. Accepts `1000m`, `max`, `QUOTA/PERIOD`, or `QUOTA PERIOD`. Requires `--cgroup`. |
| `--cgroup-pids-max <N>` | none | Set `pids.max`. Requires `--cgroup`. |
| `--cpuset <CPUS>` | none | Set `cpuset.cpus`, for example `0-3` or `0,2`. Requires `--cgroup`. |

## OCI images

`vmm pull` pulls an OCI image and converts it to an ext4 disk image. With `--agent`, the VMM guest exec agent is installed as `/usr/sbin/vmm-agent` and can be used as the image init when needed.

```sh
mkdir -p images
sudo target/release/vmm pull docker://alpine:3.20 \
  --output images/alpine.ext4 \
  --size 1024 \
  --agent guest/agent/vmm-agent

sudo target/release/vmm run --kernel ../guest-assets/vmlinux \
  --rootfs images/alpine.ext4 \
  --full-boot \
  --cmdline "root=/dev/vda console=ttyS0 reboot=k panic=1 nokaslr"
```

Registry pulls use `umoci`, which needs permission to set file ownership. For rootless conversion, use the `docker-daemon:` or `podman:` source. The engine pulls the image if needed (using its own registry logins) and exports the flattened root filesystem; `skopeo` and `umoci` are not needed. A `docker://` reference uses the same path automatically when `skopeo` or `umoci` is missing. This works without root: ownership, setuid/setgid bits and device nodes are written into the ext4 image with `debugfs` after `mke2fs`.

```sh
target/release/vmm pull docker-daemon:python:3.12-slim \
  --output images/python.ext4 --size 1024 --agent guest/agent/vmm-agent
target/release/vmm pull podman:gcr.io/distroless/python3-debian12 \
  --output images/distroless.ext4 --size 1024 --agent guest/agent/vmm-agent
```

With the agent as init, the guest gets `/proc`, `/sys`, `/dev`, `/run`, `/tmp` and a loopback interface (`127.0.0.1`), so programs can reach servers they start inside the VM. Commands run through `/bin/sh -c`; images without a shell (distroless, `scratch`) run plain commands split on whitespace instead.

For an image that already boots systemd via `/sbin/init`, add `--systemd`
to `vmm pull --agent ...` or `taritd image build`. This preserves the image's
init, enables `vmm-agent.service` under `multi-user.target` and masks
`serial-getty@ttyS0.service` to leave the console to the agent. The image
must supply systemd, its boot dependencies and a usable default target.
Check `cat /proc/1/comm` and `systemctl is-active vmm-agent` from the guest.

Private registries can pass an auth file:

```sh
target/release/vmm pull docker://ghcr.io/owner/image:tag \
  --output images/app.ext4 \
  --size 2048 \
  --auth "$HOME/.docker/config.json" \
  --agent guest/agent/vmm-agent
```

### `pull` flags

| Flag | Default | Meaning |
|---|---:|---|
| `<IMAGE_REF>` | required | OCI reference, for example `docker://ubuntu:22.04`. |
| `--output <PATH>` | required | Output ext4 disk image path. |
| `--size <MIB>` | `1024` | Disk image size in MiB and basis for OCI unpack limits. |
| `--auth <PATH>` | none | Auth file for private registries. |
| `--agent <PATH>` | none | Compiled guest exec agent to inject into the image. |
| `--systemd` | off | Run the injected agent as a service. Requires `--agent`. |

OCI descriptor size and SHA-256 are verified before extraction. The pull fails
without publishing an output if the image exceeds 128 layers, an 8 MiB
manifest/config limit, twice the requested disk size in compressed or expanded
layer data, the requested disk size for one file, 4096 bytes for one path, or
`max(16384, 256 * MIB)` layer entries. Private build workspaces are removed on
failure.

## Jailer and cgroup confinement

Use `serve` confinement when an external supervisor launches one VMM process per microVM. When jailed, the socket path is interpreted inside the chroot. The supervisor must make the socket reachable outside the jail and provide `/dev/kvm` inside the jail.

```sh
sudo target/release/vmm serve \
  --socket /run/vmm.sock \
  --jail /srv/tarit/vm0-jail \
  --uid 1000 \
  --gid 1000 \
  --netns /var/run/netns/vm0 \
  --cgroup /sys/fs/cgroup/tarit/vm0 \
  --cgroup-memory-max 512M \
  --cgroup-cpu-max 1000m \
  --cgroup-pids-max 64 \
  --cpuset 0-1
```

The standalone `update-egress` command validates rules and returns `"enforced": false`. A jail or network namespace does not install firewall rules. Enforce egress with a host firewall or use taritd’s egress API.
