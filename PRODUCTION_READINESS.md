# Production readiness

**Hold v0.2.0.** The release candidate is under qualification. Hostile multi-tenant
production use still has open security and durability gates. Setting
`TARIT_PRODUCTION=1` enforces startup and admission checks. [Configuration](orch/docs/CONFIGURATION.md#cluster-and-durability)

## Release evidence as of 2026-12-06

This review uses GitHub's `main` at
`d5eb1d0f4aae5603f9a09c38b348238ba781336c`. Both December 3 merges are ancestors
of that commit. #197 corrected the NFS volume contract in the API and SDKs and the fleet
polling guidance. #226 fixed share WebSocket close handling and the persisted timestamp
returned on hibernation handoff. [#197 · `5a6056e`](https://github.com/instavm/tarit/pull/197) · [#226 · `b384b75`](https://github.com/instavm/tarit/pull/226)

| Tested revision | Result |
| --- | --- |
| Current main `d5eb1d0` | CI and Security passed. KVM passed the suspend, snapshot-disk and checkpoint/wake steps, then failed `snapshot_verify_records_the_key_restores_honour` and `snapshot_verify_rejects_damage_and_records_nothing` in the integration suite. The in-process latency, cold/warm create-to-exec and startup performance steps were skipped. [CI](https://github.com/instavm/tarit/actions/runs/47254962808) · [Security](https://github.com/instavm/tarit/actions/runs/47254962762) · [KVM job](https://github.com/instavm/tarit/actions/runs/47254962788/job/144779801040) |
| Earlier main `614a27b` | KVM passed on attempt 2 after attempt 1 exceeded the resume-to-exec ceiling. CI and Security failed on that SHA. Separate AMD bare-metal measurements cover 100 iterations per benchmark. [KVM](https://github.com/instavm/tarit/actions/runs/46949231187/attempts/2) · [CI](https://github.com/instavm/tarit/actions/runs/46949231027) · [Security](https://github.com/instavm/tarit/actions/runs/46949231024) · [AMD results](site/bench/amd-614a27b/README.md) |
| Rehearsal `7b1ec28` | The build-only run passed the musl binary and SDK package jobs. Publication was skipped. [Candidate build](https://github.com/instavm/tarit/actions/runs/45039199864) |

The recorded lifecycle rotation failed in its first case. The audit records a stalled
command after resume and guest-repair timeouts on wake and live fork. Focused tests
passed, but the sustained rotation remains open. **The AMD lifecycle soak was skipped
at the owner's direction.** [Failure audit](docs/LIVE_FORK_KNOWN_FAILURE_AUDIT.md) · [Soak procedure](orch/docs/OPERATIONS.md#continuous-lifecycle-qualification)

### Open PRs outside this release evidence

- **#255, `23f5f3a`.** The integration PR for #245–#254 remains open. Its author reports three passing KVM runs on one Linux 6.8 host, including two taritd workers sharing PostgreSQL. Independent-host failover remains unqualified. Cross-node forks with an exit or secret binding are refused, and rollback remains single-node. [PR](https://github.com/instavm/tarit/pull/255) · [Results at this head](https://github.com/instavm/tarit/pull/255#issuecomment-7458378935)
- **#256, `0f76b4a`.** The open PR covers same-host migration between unjailed VMM processes. Its author reports two quiet-host moves at 4.53 and 3.52 ms. A dirty 1 GiB guest under load exceeded the 50 ms goal at 80.3 and 82.8 ms with the default budget. Production qualification still needs a handoff between jailed VMMs and a taritd-driven run proving ownership, recovery and cleanup. Cross-host live migration is milestone 2. [PR](https://github.com/instavm/tarit/pull/256) · [Results at this head](https://github.com/instavm/tarit/pull/256#issuecomment-7458572838)

## Release evidence checklist

For each gate, retain the release SHA, binary and guest-image hashes, host and kernel,
configuration, seed where applicable, logs and cleanup results. Keep failed attempts
alongside reruns. [Failure audit and evidence requirements](docs/LIVE_FORK_KNOWN_FAILURE_AUDIT.md#release-execution-rule)

- [ ] **Lifecycle and ownership.** Pass four continuous six-hour epochs, one per Ubuntu 24.04 / Alpine 3.20 × Linux 6.6.155 / 5.10.230 pair, plus crash recovery, ingress wake and persistent-volume checks for every pair (12 checks). Verify multi-hour zero-VMM hibernation, timer and application-state repair, and one fenced owner after a handoff between independent hosts. Require completed guest commands and zero leaked VMMs, mounts or artifacts. [Rotation](orch/docs/OPERATIONS.md#continuous-lifecycle-qualification)
- [ ] **Fork and snapshot rollback.** On real KVM cover cancellation, dirty-rate non-convergence, corrupt artifacts and ENOSPC at each publication phase. After failure and restart verify source progress and data, a single writer, no partially published child or checkpoint, and removal of staging files. Ten earlier injected failures passed within their tested phases. [Coverage by failure area](docs/LIVE_FORK_KNOWN_FAILURE_AUDIT.md#upstream-derived-invariants)
- [ ] **CPU compatibility and latency.** Restore across VMM builds with paravirtual MSRs enabled and disabled. Retain 100-sample fork, snapshot and restore distributions on representative, non-overcommitted reflink storage, with separate local and cross-node fork results.
- [ ] **Durable storage.** Local guest-sync and NFS restart checks passed. For host-crash durability, match acknowledged guest writes after recovery to provider flush evidence. Exercise independent NFS server loss and stale handles with `krb5p`, managed-block node loss and stale-generation fencing, and remote object conditional writes, checksum verification and outage recovery. Verify recovered data and exactly one writable attachment where applicable. [Provider acceptance gates](orch/docs/SANDBOX-MIGRATION-AND-VOLUMES.md#acceptance-gates)
- [ ] **Release from main.** Require successful CI, Security and protected-main KVM on the exact release SHA, including every performance step on the dedicated KVM runner with a fresh job disk. Cold and warm create-to-exec each require 100/100 successes with p99 at most 5,000 ms and 1,000 ms respectively. Rebuild the Linux binaries and coordinated SDK packages at that SHA, verify their checksums and attestations, and pass installed wheel, sdist and npm consumer tests. [KVM thresholds](.github/workflows/kvm.yml) · [Release workflow](.github/workflows/release.yml)

For this refresh, `git diff --check` passed and all 19 local Markdown links resolved, including eight heading fragments.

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
