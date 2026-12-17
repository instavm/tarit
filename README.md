# Tarit

Tarit runs untrusted code in KVM microVMs. It is built for AI agents and
other workloads that create many short-lived sandboxes, run commands in
them, checkpoint and restore them, and fork them.

It has two parts, developed together in this repository:

- **`vmm/`**: the Tarit VMM, a microVM monitor built on
  [rust-vmm](https://github.com/rust-vmm) crates. One process runs one VM.
  It works on its own or under any orchestrator.
- **`orch/`**: `taritd`, which runs VMs on one host or across a fleet:
  placement, warm pools, networking, snapshots, SSH/PTY access, usage
  records and an audit trail.

They talk over a Unix socket protocol whose types live in **`proto/`**
(`tarit-proto`), so another control plane can drive the VMM with the same
types.

## What it does

- **Isolation.** Each sandbox is a KVM guest with its own kernel. The VMM
  runs each thread under its own seccomp profile. With taritd's VM jail
  configured, each VMM also gets its own uid, PID namespace, network
  namespace and cgroup. [Security model](SECURITY.md)
- **Fast creates.** taritd keeps warm pools of VMs restored from a golden
  snapshot, one for each registered image and for each VM shape in use, so
  most creates return in a few milliseconds. An image can carry a command
  its golden runs first, so the first command in a sandbox finds its
  runtime already in memory.
- **Checkpoints.** A snapshot captures memory, device state and the
  writable disk. A checkpoint after the first pauses the guest only for
  memory changed since the previous one, and still restores on its own.
  Live snapshots keep the guest running until a short final stop.
- **Fork.** Fork a running VM at one RAM, device and disk checkpoint. Each child
  resumes the captured processes with independent lazy RAM and a private disk
  overlay. Before admitting requests, taritd waits for guest repair. Workloads
  with cached keys or PRNG state need a [post-fork hook](vmm/guest/agent/README.md#post-fork-repair).
- **Images.** Build an ext4 disk with `taritd image build` or `vmm pull`. Registry
  pulls use `umoci` and need permission to restore file ownership. For rootless
  conversion, use a [local Docker or Podman image](vmm/docs/STANDALONE.md#oci-images).
- **Network.** With taritd's networking on, each VM gets its own TAP and
  address, and outbound traffic is denied unless allowed.
- **Access.** Commands run over vsock; there are also PTYs, an SSH
  gateway and HTTP port shares.

## Performance evidence

Latency depends on the host kernel, CPU, storage, guest image, workload and
commit. `vmm/ci/perf-gates.sh` measures VMM lifecycle latency,
`test/bench.sh` measures end-to-end time to first command, `test/compare/`
runs the same workloads against Firecracker, and `test/soak/api_soak.py`
holds many sandboxes busy and checks what they hold. A published result
should name the commit, the host and guest configuration, the artifacts,
the iteration count and percentile method, and include the raw report.
Numbers without those are not release evidence.

## Architecture at a glance

```
            HTTP API + CLI + SSH gateway
                        |
                   taritd (orch)          one multi-node control plane
                   /      |     \          placement, warm pool, fleet
                  /       |      \         usage + audit -> PostgreSQL
        vmm serve   vmm serve   vmm serve  one process per microVM
           |            |           |
        microVM      microVM     microVM   KVM guest, own kernel
```

`taritd` and any third-party orchestrator speak the same `tarit-proto` protocol
to `vmm serve`: one length-prefixed JSON request, one response, over a per-VM
Unix socket. See `vmm/docs/INTEGRATION.md` for bring-your-own-orchestrator.

## Quickstart

The quickstart is layered. Layer 1 gets your code running in a microVM. Layer 2
adds snapshots, suspend, and restore. Layer 3 runs a managed fleet with the
orchestrator. Take only the layer you need.

You need a Linux host with KVM (`/dev/kvm`) and a Rust toolchain. The Makefile also requires Python 3 to build the VMM. Running
microVMs needs root (or membership in the `kvm` group), so the commands use
`sudo`.

### Layer 1: run code in a microVM

```sh
git clone https://github.com/instavm/tarit && cd tarit
make build             # compile vmm, taritd, and the guest agent as your regular user
sudo make install      # copy the prebuilt artifacts into system locations
sudo make guest        # one-time: fetch a verified guest kernel + pull an Ubuntu rootfs
```

`make guest` downloads the pinned, checksum-verified guest kernel and pulls the
OCI rootfs once. If the release artifact is unavailable, it builds the same
kernel from checksum-pinned source. It writes `guest-assets/vmlinux` and
`guest-assets/rootfs.ext4`, so later starts do not repeat image conversion.
The [guest kernel documentation](vmm/guest/README.md) lists the pins, build,
and release checks. In Bash, start the server, wait for its socket and run a
command in the guest. Keep this shell open for Layer 2.

```bash
sudo true
work=$(mktemp -d)
sudo vmm serve --socket "$work/vm.sock" & server=$!
vm() { sudo vmm --socket "$work/vm.sock" "$@"; }
for i in {1..100}; do [[ -S "$work/vm.sock" ]] && break; sleep 0.1; done
vm create --kernel "$PWD/guest-assets/vmlinux" --rootfs "$PWD/guest-assets/rootfs.ext4" --mem 256 --vcpus 1
for i in {1..100}; do vm exec true --timeout 1000 >/dev/null 2>&1 && break; sleep 0.1; done
vm exec "uname -a"
```

If you finish here, run the [shutdown commands](#stop-the-vm-and-server).

For a published kernel binary, run `sudo vmm kernel install`. If the download
returns 404, use `sudo make guest` and pass `--kernel guest-assets/vmlinux`. Interactive
`vmm run` and `vmm create` commands offer to install that pinned kernel when
`--kernel` is omitted. Non-interactive commands require `--kernel` or a prior
install.

Only want the hypervisor? Run `make vmm` as your regular user, then
`sudo make install-vmm` to install just `vmm`. Install targets only copy prebuilt
artifacts and fail with build guidance if an artifact is missing or older than
the sources it was built from (for example after a `git pull` without `make
build`); they never run Cargo or the guest compiler under sudo. If you build
with nondefault VMM features (including `VMM_FEATURES=` for a host-only build),
pass the same `VMM_FEATURES` to the install target.

### Layer 2: snapshot, suspend, restore

Drive the same socket to capture and move VM state. A full snapshot writes memory
and device state with the writable disks by default. With a usable parent,
`--diff` writes the changed RAM pages. Suspend releases resident
guest RAM; resume brings it back. Restore boots a fresh VMM from a snapshot.
Snapshots include the architectural and host-advertised KVM paravirtual MSR
state used by the guest. Restore validates that state against the destination
before changing a vCPU and rejects incompatible hosts without a partial
restore. Suspend parks the block, network, and vsock workers after stopping the
vCPUs; resume waits for those workers to leave the parked state before vCPUs
run again.

Use `jq` to save the path of the full snapshot. The second server restores
that snapshot while the first VM is still running.

```bash
snap=$(vm snapshot | jq -er .path)
vm snapshot --diff
vm snapshot --live
vm suspend
vm resume
sudo vmm serve --socket "$work/copy.sock" & copy=$!
for i in {1..100}; do [[ -S "$work/copy.sock" ]] && break; sleep 0.1; done
sudo vmm --socket "$work/copy.sock" restore --snapshot "$snap"
sudo vmm --socket "$work/copy.sock" exec "uname -a"
sudo vmm --socket "$work/copy.sock" stop
sudo kill -TERM "$copy"
wait "$copy"
```

#### Stop the VM and server

```bash
vm stop
sudo kill -TERM "$server"
wait "$server"
rmdir "$work"
```

The snapshots and their disk artifacts remain at the paths printed by the
snapshot commands. Keep the full snapshot while any diff depends on it.

Tarit also does **live snapshots** (`snapshot --live`): pre-copy rounds run
while the guest executes, then a final stop copies only the residual dirty
pages and captures vCPU + device state. The final stop targets sub-millisecond
downtime (500µs by default); dirty pages are tracked from both KVM's dirty log
(vCPU writes) and a software tracker covering virtio DMA, and device I/O
threads are quiesced for the final stop so the image stays coherent. One
caveat: a guest that dirties memory faster than it can be copied never
converges, so after a bounded number of rounds (or timeout) the snapshot
forces the final stop and downtime grows with the residual — the reported
`downtime` in the result is always the real measured blackout. Orchestrated
full snapshots similarly use a disk-consistency pause. They use
FICLONE/reflink when available; the correctness-preserving sparse-copy
fallback is not a low-latency path, so production latency gates require
reflink-capable storage. See
[vmm/docs/STANDALONE.md](vmm/docs/STANDALONE.md) for the full device, egress,
jailer, and PTY surface.

### Layer 3: run a fleet with the orchestrator

`taritd` manages many microVMs across one or more nodes over an HTTP API, with
placement, warm pools, per-key usage accounting, and an SSH/PTY gateway.
Start one node from the repository root. The shell keeps the API key for
the [HTTP and SDK examples](https://tarit.instavm.io/taritd.html#run).

```bash
export TARIT_API_KEY=$(openssl rand -hex 24)
export TARIT_URL=http://127.0.0.1:8080
sudo true
sudo --preserve-env=TARIT_API_KEY env TARIT_LISTEN=127.0.0.1:8080 \
  TARIT_VMM_BIN="$(command -v vmm)" TARIT_WARM_POOL=0 \
  TARIT_KERNEL="$PWD/guest-assets/vmlinux" \
  TARIT_ROOTFS="$PWD/guest-assets/rootfs.ext4" taritd serve &
```

After the examples, bring the server to the foreground with `fg` and press Ctrl-C to stop it.
For configuration and multi-node deployment, see the following guides.

- Orchestrator quickstart and config: [orch/docs/QUICKSTART.md](orch/docs/QUICKSTART.md),
  [orch/docs/CONFIGURATION.md](orch/docs/CONFIGURATION.md)
- Architecture and HTTP API: [orch/docs/ARCHITECTURE.md](orch/docs/ARCHITECTURE.md),
  [orch/docs/API.md](orch/docs/API.md)
- Sandboxes for agents (exec, files, checkpoints, forks, idle sleep, egress):
  [orch/docs/SANDBOX.md](orch/docs/SANDBOX.md), SDKs in [sdk/README.md](sdk/README.md)
- Multi-node cluster, failover, autoscaling: [orch/docs/RESILIENCE.md](orch/docs/RESILIENCE.md),
  [orch/docs/AUTOSCALING.md](orch/docs/AUTOSCALING.md)
- Usage stats and audit trail: [orch/docs/USAGE-AND-AUDIT.md](orch/docs/USAGE-AND-AUDIT.md)
- Drive the VMM from your own control plane: [vmm/docs/INTEGRATION.md](vmm/docs/INTEGRATION.md)

## Repository layout

```
vmm/     the Tarit VMM (microVM monitor) - its own cargo workspace
orch/    taritd, the orchestrator and PaaS control plane - its own cargo workspace
proto/   tarit-proto, the shared UDS wire protocol crate (KVM-free)
```

`vmm/` and `orch/` are independent cargo workspaces so the VMM can be built,
tested, and consumed on its own. Both depend on `proto/` for the wire types.

## Documentation

- Tarit VMM (standalone): [vmm/README.md](vmm/README.md),
  [vmm/docs/STANDALONE.md](vmm/docs/STANDALONE.md)
- Bring your own orchestrator: [vmm/docs/INTEGRATION.md](vmm/docs/INTEGRATION.md)
- VMM build + CLI + UDS API: [vmm/docs/BUILD-AND-API.md](vmm/docs/BUILD-AND-API.md)
- Orchestrator quickstart + config: [orch/docs/QUICKSTART.md](orch/docs/QUICKSTART.md),
  [orch/docs/CONFIGURATION.md](orch/docs/CONFIGURATION.md)
- Orchestrator architecture + API: [orch/docs/ARCHITECTURE.md](orch/docs/ARCHITECTURE.md),
  [orch/docs/API.md](orch/docs/API.md)
- Sandboxes for agents, with the SDKs: [orch/docs/SANDBOX.md](orch/docs/SANDBOX.md),
  [sdk/README.md](sdk/README.md)
- Production deployment: [docs/PRODUCTION.md](docs/PRODUCTION.md)
- Upgrading without losing VMs: [docs/UPGRADING.md](docs/UPGRADING.md)
- Resilience and scale (tested scenarios): [orch/docs/RESILIENCE.md](orch/docs/RESILIENCE.md)
- Usage stats and audit trail: [orch/docs/USAGE-AND-AUDIT.md](orch/docs/USAGE-AND-AUDIT.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)

## Platform support

- Host: x86_64 Linux with KVM. Development also works on macOS for building and
  cross-checking; running microVMs needs KVM.
- Not yet implemented: aarch64 guests.

## Self-hosting

Tarit has run on AWS, GCP and Azure hosts with KVM access. [Release status](PRODUCTION_READINESS.md)

## License

Tarit is licensed under **AGPL-3.0-or-later**. See [LICENSE](LICENSE).
