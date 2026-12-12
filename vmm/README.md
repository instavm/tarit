# Tarit VMM

Tarit VMM is a minimal rust-vmm based microVM monitor for x86_64 Linux/KVM. It boots one microVM per `vmm` process, exposes a Unix domain socket control protocol, and can be used directly, under the Tarit orchestrator (`taritd`), or under any orchestrator that speaks the protocol in `proto/`.

The VMM provides direct kernel boot, virtio-mmio block and net devices, full
Linux userspace boot, snapshots, suspend and resume, guest exec and PTY, and OCI
image conversion. The release kernel is an uncompressed ELF `vmlinux`. The
loader also accepts user-supplied `bzImage` kernels. The VMM is not an HTTP
service. Its control API is length-prefixed JSON over a Unix domain socket.

It is built from rust-vmm components including kvm-ioctls, vm-memory, linux-loader, virtio-queue, vm-superio, seccompiler, and vmm-sys-util.

## Quickstart

On an x86_64 Linux host with `/dev/kvm`, run these commands from the repository
root:

```sh
make vmm
sudo make guest
sudo install -m 0755 vmm/target/release/vmm /usr/local/bin/vmm
sudo vmm run --kernel guest-assets/vmlinux --rootfs guest-assets/rootfs.ext4 --mem 512 --vcpus 1 --full-boot \
  --cmdline "root=/dev/vda console=ttyS0 reboot=k panic=1 nokaslr"
# API mode, one socket per microVM process:
sudo vmm serve --socket /tmp/vmm.sock
```

`sudo vmm kernel install` installs only the pinned kernel. Interactive `run`
and `create` commands offer that install when `--kernel` is omitted.

## Capabilities

- Direct x86_64 Linux/KVM boot with MMIO-only virtio devices and no PCI.
- One-shot foreground boot with `vmm run`, including `--full-boot` for normal userspace boot.
- Single-VM UDS API server with `vmm serve`.
- Snapshot, diff snapshot, restore, suspend, and resume.
- Restore with optional CoW overlays for clone-style workflows.
- Guest exec and interactive PTY through the guest agent and vsock path.
- Host TAP backed virtio-net plus live egress rule updates.
- Virtio-balloon memory reclaim with bounded guest requests and snapshot/restore
  state preservation. New guests that negotiate `VIRTIO_BALLOON_F_REPORTING`
  can release free pages to the host even at a zero balloon target. Linux guests
  need `CONFIG_VIRTIO_BALLOON` and `CONFIG_PAGE_REPORTING`. Older snapshots keep
  their negotiated features, so rebuild base snapshots to enable reporting.
  On a Linux/KVM worker, `ci/balloon-validate.sh` checks the host RSS drop after
  boot and lazy restore separately from manual balloon inflation.
- Jailer, cgroup, network namespace, uid, gid, and cpuset confinement flags.
- OCI image pull and ext4 conversion with optional guest agent injection.

## Control model

- One `vmm` process owns at most one microVM. Commands and API requests do not take `--id` or VM id fields.
- `vmm run` boots a VM in the foreground from CLI flags.
- `vmm serve --socket <uds>` starts a single-VM API server. The caller can use `vmm create` or send a framed `create` request, then control that VM with `exec`, `attach_pty`, `snapshot`, `pause`, `suspend`, `resume`, `status`, `update_egress`, and `stop` requests.
- A higher-level orchestrator owns VM identity, placement, socket paths, tap creation, cgroups, jails, auth, scheduling, and multi-VM lifecycle.
- `taritd` is one orchestrator for this protocol. It is not required to run Tarit VMM.

## Documentation

- [Standalone operation](docs/STANDALONE.md): run microVMs directly with no orchestrator.
- [Bring your own orchestrator](docs/INTEGRATION.md): wire protocol, JSON operations, PTY stream framing, and a Rust client using `tarit-proto`.
- [Build and API reference](docs/BUILD-AND-API.md): build commands, complete CLI reference, API reference, and architecture notes.

## Robustness tests

Property-based tests (proptest, stable toolchain, no KVM) feed malformed
guest-controlled and snapshot input to the parsers and check that they return
an error or drop the input, never panic, loop without bound or allocate without
bound:

- `crates/vmm-devices/tests/robustness/`: virtqueue walking (`vqueue.rs`),
  virtio-blk requests and CoW overlay headers (`blk.rs`), virtio-net and vsock
  packets (`net_vsock.rs`), MMIO register writes on every transport (`mmio.rs`),
  and restore of saved device and UART state (`restore.rs`).
- `crates/vmm-snapshot/tests/robustness.rs`: device-state blob, snapshot
  validation and diff application.
- `../proto/tests/robustness.rs`: the chunk-integrity manifest (also the
  live-snapshot sidecar) and PTY frames.

They run with the normal `cargo test` (about 30 s for all three in a debug
build). `PROPTEST_CASES=<n>` sets every property to `n` cases, including the
slow ones whose defaults are deliberately low, so use a release build:

```sh
cd vmm
# About 3 minutes on an arm64 Mac:
PROPTEST_CASES=3000 cargo test --release -p vmm-devices -p vmm-snapshot --test robustness
cd ../proto && PROPTEST_CASES=50000 cargo test --release --test robustness   # seconds
```

Known failures in `findings.rs` are `#[ignore]`d and also need an opt-in,
because the KVM CI job runs every ignored test:

```sh
cd vmm
TARIT_ROBUSTNESS_FINDINGS=1 RUST_BACKTRACE=1 \
  cargo test -p vmm-devices --test robustness findings -- --ignored
```

A failing property prints its shrunk input. Add it to `findings.rs` before
excluding it from the property.

## Current limits

- Running guests requires x86_64 Linux with KVM. macOS is useful for development and non-KVM checks only.
- aarch64 guest boot is not implemented.
- The API is local UDS framing, not REST or HTTP.
- A block read or write can transfer at most 256 MiB per request. This covers the advertised 256-descriptor queue with 1 MiB segments and also permits large requests from restored drivers without `SIZE_MAX`. Larger requests complete with an I/O error before any payload transfer.
- The disk worker checks for pause and stop requests between passes of at most 32 descriptor chains, 16 MiB of serviced payload, or 2 ms. It finishes the current request before yielding, so one request can exceed the byte or time budget. Remaining queued work resumes without another guest kick. A guest FLUSH is served between passes and does not delay a pause: it stays on the queue until the host flush finishes, so a snapshot taken meanwhile serves it again on restore. A blocked host read or write can still exceed the snapshot pause timeout.

Rootless OCI conversion preserves ownership for names containing quotes, backslashes, control characters, and non-UTF-8 bytes without interpreting filenames as commands. It discovers image inode numbers in one persistent debugfs process and batches metadata updates by inode, avoiding a process per unusual filename. Special-file links that cannot use a command batch are limited to 64 per conversion; images exceeding that limit fail before metadata changes. Non-UTF-8 regular files require a staging filesystem that supports those names; macOS APFS rejects them.
