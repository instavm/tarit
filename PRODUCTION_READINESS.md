# Production readiness

**Hold v0.2.0.** The release candidate is under qualification. Hostile multi-tenant
production use still has open security and durability gates. Setting
`TARIT_PRODUCTION=1` enforces startup and admission checks. [Configuration](orch/docs/CONFIGURATION.md#cluster-and-durability)

## Release evidence as of 2026-12-07

The pre-qualification baseline is protected `main` at
`0ffe470beac87a72f3db1218ce8390ac642cc690`, after #255 and #256.
The candidate still needs a fresh protected-main run and release rehearsal.

| Tested revision | Result |
| --- | --- |
| Pre-qualification main `0ffe470` | CI, Security and guest-kernel build passed. All 16 migration checks passed in KVM, but two snapshot-verifier fixtures failed and the performance stages did not run. This PR corrects the fixtures, not the production compatibility policy. [CI](https://github.com/instavm/tarit/actions/runs/47840058028) · [Security](https://github.com/instavm/tarit/actions/runs/47840058065) · [KVM](https://github.com/instavm/tarit/actions/runs/47840058030/job/146701040326) |
| Earlier main `d5eb1d0` | CI and Security passed. KVM passed the suspend, snapshot-disk and checkpoint/wake steps, then failed `snapshot_verify_records_the_key_restores_honour` and `snapshot_verify_rejects_damage_and_records_nothing` in the integration suite. The in-process latency, cold/warm create-to-exec and startup performance steps were skipped. [CI](https://github.com/instavm/tarit/actions/runs/47254962808) · [Security](https://github.com/instavm/tarit/actions/runs/47254962762) · [KVM job](https://github.com/instavm/tarit/actions/runs/47254962788/job/144779801040) |
| Earlier main `614a27b` | KVM passed on attempt 2 after attempt 1 exceeded the resume-to-exec ceiling. CI and Security failed on that SHA. Separate AMD bare-metal measurements cover 100 iterations per benchmark. [KVM](https://github.com/instavm/tarit/actions/runs/46949231187/attempts/2) · [CI](https://github.com/instavm/tarit/actions/runs/46949231027) · [Security](https://github.com/instavm/tarit/actions/runs/46949231024) · [AMD results](site/bench/amd-614a27b/README.md) |
| Rehearsal `7b1ec28` | The build-only run passed the musl binary and SDK package jobs. Publication was skipped. [Candidate build](https://github.com/instavm/tarit/actions/runs/45039199864) |

The recorded lifecycle rotation failed in its first case. The audit records a stalled
command after resume and guest-repair timeouts on wake and live fork. Focused tests
passed, but the sustained rotation remains open. **The AMD lifecycle soak was skipped
at the owner's direction.** [Failure audit](docs/LIVE_FORK_KNOWN_FAILURE_AUDIT.md) · [Soak procedure](orch/docs/OPERATIONS.md#continuous-lifecycle-qualification)

### Scope of the merged work

- [#255](https://github.com/instavm/tarit/pull/255) integrates #245–#254. The [focused KVM run](https://github.com/instavm/tarit/actions/runs/47822752187) passed its 25 fork/restore and cleanup checks. This does not prove independent-host failover.
- [#256](https://github.com/instavm/tarit/pull/256) supports same-host migration between VMMs. The [combined-tree KVM smoke](https://github.com/instavm/tarit/actions/runs/47836752630) measured a 4.874 ms jailed handoff with RAM and disk continuity. This is a single measured case, not a downtime guarantee. Live cross-host migration and a restart-safe migration trigger in taritd are not implemented.

## Release evidence checklist

For each gate, retain the release SHA, binary and guest-image hashes, host and kernel,
configuration, seed where applicable, logs and cleanup results. Keep failed attempts
alongside reruns. [Failure audit and evidence requirements](docs/LIVE_FORK_KNOWN_FAILURE_AUDIT.md#release-execution-rule)

- [ ] **Lifecycle and ownership.** Pass four continuous six-hour epochs, one per Ubuntu 24.04 / Alpine 3.20 × Linux 6.6.155 / 5.10.230 pair, plus crash recovery, ingress wake and persistent-volume checks for every pair (12 checks). Verify multi-hour zero-VMM hibernation, timer and application-state repair, and one fenced owner after a handoff between independent hosts. Require completed guest commands and zero leaked VMMs, mounts or artifacts. [Rotation](orch/docs/OPERATIONS.md#continuous-lifecycle-qualification)
- [ ] **Fork and snapshot rollback.** On real KVM cover cancellation, dirty-rate non-convergence, corrupt artifacts and ENOSPC at each publication phase. After failure and restart verify source progress and data, a single writer, no partially published child or checkpoint, and removal of staging files. Ten earlier injected failures passed within their tested phases. [Coverage by failure area](docs/LIVE_FORK_KNOWN_FAILURE_AUDIT.md#upstream-derived-invariants)
- [ ] **CPU compatibility and latency.** Restore across VMM builds with paravirtual MSRs enabled and disabled. Retain 100-sample fork, snapshot and restore distributions on representative, non-overcommitted reflink storage, with separate local and cross-node fork results.
- [ ] **Durable storage.** Local guest-sync and NFS restart checks passed. For host-crash durability, match acknowledged guest writes after recovery to provider flush evidence. Exercise independent NFS server loss and stale handles with `krb5p`, managed-block node loss and stale-generation fencing, and remote object conditional writes, checksum verification and outage recovery. Verify recovered data and exactly one writable attachment where applicable. [Provider acceptance gates](orch/docs/SANDBOX-MIGRATION-AND-VOLUMES.md#acceptance-gates)
- [ ] **Release from main.** Require successful CI, Security and protected-main KVM on the exact release SHA, including every performance step on the dedicated KVM runner with a fresh job disk. Cold and warm create-to-exec each require 100/100 successes with p99 at most 5,000 ms and 1,000 ms respectively. Rebuild the Linux binaries and coordinated SDK packages at that SHA, verify their checksums and attestations, and pass installed wheel, sdist and npm consumer tests. [KVM thresholds](.github/workflows/kvm.yml) · [Release workflow](.github/workflows/release.yml)

## Implemented and testable

- **Isolation and admission.** Production startup requires per-VM UID/GID jails, PID and network namespaces, cgroups and a signed-image policy. taritd owns host TAPs and passes validated descriptors to jailed VMMs. API admission bounds request bodies, concurrency, deadlines and PTY usage. [Isolation](orch/docs/ISOLATION.md)
- **VMM confinement.** Every VMM thread runs under a seccomp filter for its role, and lazy restore opens userfaultfd through `/dev/userfaultfd` rather than the syscall. taritd launches each VMM with an environment allowlist, closes every inherited descriptor except stdio and the VM's own KVM, TAP and volume descriptors, and runs a SHA-256-verified private copy of the binary inside a `pivot_root` jail. [Security model](SECURITY.md)
- **Device input.** Virtio queue processing is bounded on malformed rings. A virtio interrupt that cannot be signalled is an error rather than being dropped, and the VM does not start without the serial port's interrupt route.
- **Tenants and service keys.** `user` keys act as their own tenant. A `service` key acts for one tenant per request, named in `X-Tarit-On-Behalf-Of`, with that tenant's ownership checks and quota and no admin bypass. [Service keys](orch/docs/CONFIGURATION.md#service-keys)
- **Ownership and recovery.** Revision and incarnation checks fence writes and deletion. Suspend parks the vCPUs and device workers and releases resident RAM. Hibernation also releases the VMM and its capacity. Concurrent ingress joins one wake operation. [Lifecycle and recovery](orch/docs/RESILIENCE.md)
- **Fork and restore.** The running source and child share a checkpoint of RAM, devices and writable root disk. Each child has independent lazy memory and a private disk overlay. Before admitting traffic, Tarit repairs clocks, entropy, clone identity and network configuration. Applications with cached keys or PRNG state need a guest hook. [Failure audit](docs/LIVE_FORK_KNOWN_FAILURE_AUDIT.md)
- **Artifacts and storage.** Orchestrated snapshots are standalone and authenticated. Fleet fork verifies transferred artifacts and enforces replica policy. OCI conversion verifies descriptors and bounds extraction. Production generic NFS requires Kerberos privacy. [Snapshot API](orch/docs/API.md) · [Volume providers](orch/docs/SANDBOX-MIGRATION-AND-VOLUMES.md)
- **Release artifacts.** The guest kernel uses checksum-pinned source. Release builds checksum and attest binaries and SDK packages. Registry publishing has a separate opt-in. [Guest kernel](vmm/guest/README.md) · [SDK release](sdk/README.md#versioning-and-publication)

## PaaS capability gaps (non-billing)

Product work beyond these release gates includes declarative deployments and
rollback, volume backup and restore, managed secrets, service discovery and
TLS lifecycle, centralized observability, placement and disruption policies,
and promotion of images between environments.
