# Production readiness

**Hold v0.2.0.** The release candidate is under qualification. Hostile multi-tenant
production use still has open security and durability gates. Setting
`TARIT_PRODUCTION=1` enforces startup and admission checks. [Configuration](orch/docs/CONFIGURATION.md#cluster-and-durability)

## Release evidence

The candidate build and SDK package checks passed. The latest lifecycle soak
failed during its first case. On `main` at 614a27b (2026-12-02) the KVM
lifecycle and performance gates passed on the second attempt; the first
attempt exceeded the resume-to-exec ceiling once. [Failure audit](docs/LIVE_FORK_KNOWN_FAILURE_AUDIT.md) · [Soak procedure](orch/docs/OPERATIONS.md#continuous-lifecycle-qualification)

## Stop-ship items

| Gate | Evidence still required |
| --- | --- |
| Lifecycle and ownership | Complete the guest/kernel rotation and verify multi-hour hibernation and ownership handoff between independent hosts. |
| Fork and snapshot rollback | Verify source recovery and cleanup after cancellation, corruption and storage exhaustion. |
| CPU compatibility and latency | Check cross-build restore and measure fork, snapshot and restore latency on representative hosts. |
| Durable storage | Verify independent NFS server loss, stale handles, host-crash durability and remote object recovery. [Storage coverage](orch/docs/SANDBOX-MIGRATION-AND-VOLUMES.md#acceptance-gates) |
| Release from main | Merge the NFS volume API and SDK fix (#197) and the share WebSocket and hibernation handoff fixes (#226). Pass CI, Security and KVM on the release commit and verify the final artifacts. [Release workflow](.github/workflows/release.yml) |

## Implemented and testable

- **Isolation and admission.** Production startup requires per-VM UID/GID jails, PID and network namespaces, cgroups and a signed-image policy. taritd owns host TAPs and passes validated descriptors to jailed VMMs. API admission bounds request bodies, concurrency, deadlines and PTY usage. [Isolation](orch/docs/ISOLATION.md)
- **VMM confinement.** Every VMM thread runs under a seccomp filter for its role, and lazy restore opens userfaultfd through `/dev/userfaultfd` rather than the syscall. taritd launches each VMM with an environment allowlist, closes every inherited descriptor except stdio and the VM's own KVM, TAP and volume descriptors, and runs a SHA-256-verified private copy of the binary inside a `pivot_root` jail. [Security model](SECURITY.md)
- **Device input.** Virtio queue processing is bounded on malformed rings. A virtio interrupt that cannot be signalled is an error rather than being dropped, and the VM does not start without the serial port's interrupt route.
- **Tenants and service keys.** `user` keys act as their own tenant. A `service` key acts for one tenant per request, named in `X-Tarit-On-Behalf-Of`, with that tenant's ownership checks and quota and no admin bypass. [Service keys](orch/docs/CONFIGURATION.md#service-keys)
- **Ownership and recovery.** Revision and incarnation checks fence writes and deletion. Suspend parks the vCPUs and device workers and releases resident RAM. Hibernation also releases the VMM and its capacity. Concurrent ingress joins one wake operation. [Lifecycle and recovery](orch/docs/RESILIENCE.md)
- **Fork and restore.** The running source and child share a checkpoint of RAM, devices and writable root disk. Each child has independent lazy memory and a private disk overlay. Before admitting traffic, Tarit repairs clocks, entropy, clone identity and network configuration. Applications with cached keys or PRNG state need a guest hook. [Failure audit](docs/LIVE_FORK_KNOWN_FAILURE_AUDIT.md)
- **Artifacts and storage.** Orchestrated snapshots are standalone and authenticated. Fleet fork verifies transferred artifacts and enforces replica policy. OCI conversion verifies descriptors and bounds extraction. Production generic NFS requires Kerberos privacy. [Snapshot API](orch/docs/API.md) · [Volume providers](orch/docs/SANDBOX-MIGRATION-AND-VOLUMES.md)
- **Release artifacts.** The guest kernel uses checksum-pinned source. Release builds checksum and attest binaries and SDK packages. Registry publishing has a separate opt-in. [Guest kernel](vmm/guest/README.md) · [SDK release](sdk/README.md#versioning-and-publication)

## Required gates

CI checks formatting, tests, lint and dependency policy. The protected-main KVM job
runs on a dedicated runner with a fresh disk for each job. It checks the
suspend contract, snapshot disk ownership, checkpoint and wake loops, the KVM
integration suite, cold and warm create-to-exec latency, and the VMM's boot,
snapshot, restore and suspend latency ceilings.
[KVM workflow and thresholds](.github/workflows/kvm.yml)

## PaaS capability gaps (non-billing)

Product work beyond these release gates includes declarative deployments and
rollback, volume backup and restore, managed secrets, service discovery and
TLS lifecycle, centralized observability, placement and disruption policies,
and promotion of images between environments.
