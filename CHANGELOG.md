# Changelog

All notable changes to Tarit are documented in this file. The `proto/`,
`vmm/`, and `orch/` workspaces are versioned together.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Until 1.0, minor
versions may contain breaking changes.

## [Unreleased]

## [0.2.3] - 2026-12-26

### Upgrading from 0.2.2

- Replace `taritd`, `vmm` and `vmm-agent` on each node and restart `taritd`. A
  rolling upgrade works. The agent protocol and the snapshot format are
  unchanged; the database gets one new column, which 0.2.2 ignores. Running VMs
  keep their networks, except on nodes with a per-VM bandwidth limit.
- Images hold their own copy of the agent: import an image again to give it the
  new one, which the read-only root fix below needs.
- Install the new `taritd.service` too, and run `systemctl daemon-reload` before
  the restart (see the cgroup fix below).
- The fixes for a deleted TAP and for a VM killed while it is snapshotted or
  hibernated are in `vmm`, so they apply to VMs started or resumed after the
  upgrade.
- Going back to 0.2.2 is possible. It rebuilds the networks of running VMs, which
  interrupts them for a few seconds.
- With VM jails on, an idle pooled VM uses more memory than before (see Changed).
  Check the size of the warm pool against the node's memory.
- Some requests that answered 500 now answer 404, 409, 429 or 503 (see Fixed).

### Added

- `prewarm_clones` under `[warm_pool]` (or `TARIT_WARM_POOL_PREWARM_CLONES=1`)
  also runs a class's prewarm command in every pooled VM, not only in the golden
  VM they are restored from. The first command in a sandbox is then faster; each
  pooled VM keeps the memory the command touched. Off by default. (#293)
- The snapshot lists (`GET /v1/snapshots`, `GET /v1/vms/{id}/snapshots`) and
  both SDKs report `allocated_bytes`: the space a snapshot's files take on disk.
  `size_bytes` stays the length of those files, which for a sparse disk can be
  many times more. The space is measured once, when the snapshot is complete.
  The field is absent for snapshots taken before the upgrade. (#308)
- A warm-pool class can name the egress allowlist its waiting VMs have in force:
  `egress = ["0.0.0.0/0"]` in `[[warm_pool.class]]`, or `TARIT_WARM_POOL_EGRESS`
  for the first class. A create that asks for the same list then gets a VM whose
  network is already set up, instead of waiting for a firewall change. Any other
  create still gets exactly the egress it asks for, and none if it asks for none:
  taritd replaces the class's list before it hands the VM over. IPv4 addresses
  and CIDRs only. Without the setting nothing changes.
- A warm-pool class can require the guest's post-fork hook:
  `require_post_fork_hook = true` in `[[warm_pool.class]]`. A VM restored for the
  class enters the pool only after `/usr/libexec/tarit/post-fork` succeeded in
  it; one whose hook is missing, fails or hangs is destroyed and never handed
  out. `TARIT_REQUIRE_POST_FORK_HOOK` does the same for every restore on a node,
  including snapshots, forks and wakes, and those keep following it. In a fleet, a
  create of such a class is forwarded only to nodes that set that variable. taritd does
  not start if the class also has `restore = false`. Without the setting nothing
  changes. taritd 0.2.2 and older ignore it, so upgrade before relying on it.
- With `handover = true` as well, the hook can leave a short text, for example a
  password it made for this copy, in `/run/tarit/handover`. taritd removes the
  file before the VM enters the pool and returns the text once, as `handover` in
  the answer to the create that gets the VM. It is not stored, logged or shown
  anywhere else. The field can be missing, for example after a cold boot, so
  callers must be ready to set up their own secret. It needs `vmm` of the same
  release and does not work in a fleet, where taritd refuses to start with it.
- The metric `taritd_warm_pool_restore_failures_total` counts, by class, the
  restores for the warm pool that failed.
- `warm_only` on `POST /v1/vms`: take a VM that waits in the node's warm pool,
  or get `429` with the code `no_warm_vm` at once, with nothing created or
  booted. A client of several nodes can then ask the next one instead of waiting
  for a cold start. The refusal names its reason, and the same request may
  succeed later. In a fleet it asks only the node that receives it. Off by
  default. 0.2.0 to 0.2.2 refuse the field with `422`; 0.1 releases ignore it.
  The SDKs take it as `warm_only` and `warmOnly`, and send it only when it is
  set.
- A create's answer (`POST /v1/vms`) now includes the VM's `labels`, as
  `GET /v1/vms/{id}` does, so a caller that lets taritd choose the VM can match
  the answer to its request. They are read back from where they are stored, not
  repeated from the request. Without labels the answer is unchanged.
- `TaritApiError.code` in the Python SDK: the server's machine-readable reason,
  such as `busy` or `no_warm_vm`, or `None`.
- `TARIT_READOPT_MAX_WAIT_SECS`: how long taritd waits at start for running VMs
  that are slow to answer, before it takes them over. Unset, nothing changes.
  (#323)

### Fixed

- In a fleet, a node that had just copied a snapshot from another node could
  delete its copy again. The periodic cleanup of unreferenced files did not know
  the copy yet if it ran at that moment. The copy still counted as good, so if the
  other node was then lost, a hibernated VM, branch or fork that needed it could
  not start. The cleanup now leaves files alone that are newer than its list of
  the files in use. It also logs the path of each file it deletes. Nodes without a
  fleet were not affected. (#324)
- TypeScript SDK: `execute`, `waitExecution`, `fork`, `openPty` and
  `deletePtySession` of `TaritClient` could hang past `deadlineMs` when the
  server stalled in the middle of an answer. Node.js could collect the request
  object while the body was read, and with it the abort at the deadline. Seen on
  Node.js 20 and 22 in long-running processes. A server that does not answer at
  all was not affected.
- A VM hibernated in the last seconds before its host lost power or was reset
  could not be woken after the reboot. The API had answered `200`, and the memory
  and disk of the VM were on disk, but the database had not yet synced the
  records that name them: the VM was `error` or unknown (404), and its files were
  later removed as unreferenced. Those records are now on disk before the VM is
  stopped. If they cannot be, the hibernation fails and the VM keeps running.
  Rollback to a snapshot does the same. (#299)
- A snapshot or volume created in the last seconds before the host lost power or
  was reset could be lost, and a deleted snapshot, sleeping VM, volume, branch,
  share, SSH key, secret or recording could be back. After a change to an egress
  policy, a secret or the secrets a VM may use, the previous value could apply
  again. taritd now syncs its database before it answers these calls. If that
  fails, the call fails: a new snapshot is removed again, and a changed policy or
  secret stays in force. Creating a VM and running commands do not wait for the
  disk. (#302)
- A VM whose host was reset some seconds after a wake could come back `hibernated`
  without the files it wakes from, and could not be woken. The wake is now on disk
  before those files are removed: the VM is `error` after the reboot, like any VM
  that was running. (#302)
- Every restore from a snapshot with a large disk took as long as the first.
  taritd read the whole disk file twice each time: once to verify the snapshot,
  once to verify the private copy the VM gets. It now reads the disk once and
  reuses the result while the file is unchanged (same device, inode, size, mtime
  and ctime, and the same manifest). A copy that is a reflink of that very file is
  not read again. A disk that was changed or replaced is still refused. The first
  restore from a snapshot reads its disk once, and on a file system without
  reflink every restore reads its own copy, as before. Damage below the file
  system that happens after that first read is noticed after the next boot of the
  machine, not at the next restore. (#298)
- After a restart of taritd, by a crash or an upgrade, the first starts were slow
  and could fail with `guest network repair timed out`. taritd read every image,
  kernel and snapshot disk again, and a VM that was restored meanwhile did not get
  its memory from the busy disk in time. It now remembers what it has verified, in
  `<TARIT_DB>.verified.json`: for unchanged files and the same boot of the machine
  only. `TARIT_KEEP_VERIFIED_FILES=0` turns that off. After a boot of the machine
  the files are still read, and the reading in the background now pauses while a VM
  is started (`TARIT_DIGEST_PREWARM_MAX_WAIT_SECS`, 600 in all). An older taritd
  leaves the record alone. (#300)
- API requests no longer wait while a restore reads a snapshot's disk for the
  first time, and stopping taritd no longer waits until it has read all images.
  When many VMs are started from one snapshot at once, one of them reads its disk
  and the others wait for that. (#300)
- A live snapshot could get its VM killed. While the guest runs, the snapshot
  copies its RAM to a file, first all of it and then what changed. Each of these
  copies was synced only once, at its end, and until then its page cache counted
  towards the memory limit of the VM's cgroup. With a slow disk, a guest that uses
  most of its RAM, and snapshots stored on a loop device without direct I/O, the
  limit was reached and the kernel's OOM killer ended the VMM. The copies are now
  written back every 32 MiB. The fix is in `vmm`, so it applies to VMs started or
  resumed after the upgrade. (#301)
- A snapshot of a running guest could keep old contents of memory the guest had
  returned to the host, when the host failed to release part of the returned
  range: the range was then missing from the log of changed pages. It is now
  logged whether or not the release succeeds. (#301)
- On XFS, Linux before 6.13 (without the fix that 6.12.6 and other stable releases
  carry) can report success for a reflink that a full disk ended halfway. The disk
  in a snapshot, the disk of a VM restored from one, and a copy, checkpoint or
  rollback of a volume could then be cut short. The length of each such copy is now
  compared with its source, and a short one fails the operation and is removed.
  (#300, #303)
- Creating the first disks on a new node could answer one of several simultaneous
  requests with a 500 `internal error`. The node's volume folder is now private
  from the moment it is created, so a request that arrives while another creates
  it no longer refuses it. (#297)
- Hibernating a VM could get it killed instead, for the same reason as the live
  snapshot above. The VM's RAM was written to a file with one sync at the end,
  and that file's page cache could use up the memory limit of the VM's cgroup.
  The hibernate then failed and the VM was gone. RAM is now written back every
  32 MiB. The same goes for suspending a VM and for a checkpoint of a paused one.
  The fix is in `vmm`, so it applies to VMs started or resumed after the upgrade.
  (#304)
- A VM that had been woken from hibernation, or started from a snapshot, could be
  killed once it used most of its RAM and was then hibernated or snapshotted. The
  VMM read the snapshot through a memory mapping, and Linux reclaims page cache
  that came in that way last. The snapshot stayed in the memory cgroup of the VM
  as a second copy of its RAM and left no room to write the new one. The VMM now
  reads the file instead, so that cache can be reclaimed at once. Every chunk is
  still checked against its hash each time it is read. Restores without an
  integrity manifest still use the mapping. (#304)
- Checkpoint, fork, hibernate and usage requests for a VM that came from the
  warm pool no longer fail with 500. (#293)
- An exec or file request that meets a VM being deleted, paused, hibernated or
  snapshotted waits, or gets 404, 409, 429 or 503 with a reason, instead of 500.
  `DELETE` of a VM another request is changing no longer returns 500 either. (#293)
- Forks, restores and wakes no longer get 429 while idle pool VMs hold the
  node's last slots; the pool gives them up. (#293)
- A configured pool class for an image runs that image's prewarm command unless
  it sets its own. (#293)
- A VM whose egress update failed comes back with the next update that
  succeeds. It used to stay offline until its network was set up again. (#293)
- With `TARIT_ROOTFS_READONLY` and `TARIT_GUEST_DNS` both set, forks failed, the
  warm pool never filled and a woken VM could not be used. The guest agent now
  mounts a file over `/etc/resolv.conf` when the root is read-only. (#293)
- A create cancelled while it claimed a pooled VM no longer leaves that VM
  running, and the disk overlay of a killed VMM is removed. (#293)
- taritd refuses to start with a `TARIT_SOCKET_DIR` too long for a Unix socket
  path, instead of failing every create. (#293)
- Deleting a VM whose VMM had already died took about 4 s; it now takes about
  0.1 s. (#293)
- taritd starts again after it was killed while creating a VM. If it died
  between saving the VM's network slot and creating its TAP, every later start
  failed with `Cannot find device "instaN"` and left all VMs on the node without
  network. Such a slot is now set aside, and only that VM is marked `error`. A
  running VM whose TAP was deleted stays up without a network instead of
  blocking the node. (#288)
- After taritd is killed during an egress policy update, the next start enforces
  the policy the API returns. The update writes the host rules and
  `net-state.json` before the database, and startup used to trust
  `net-state.json`, so a policy that was never committed stayed in force. A VM
  whose saved policy is not the committed one is now contained when the database
  is read, and rebuilt with the committed policy before its traffic is released.
  `net-state.json` now also records the policy as it was set, host names
  included. A file from an earlier release does not, so on the first start after
  the upgrade a VM with host names keeps its network if its saved rules fit its
  names, and they are checked again right after taritd starts. A stored policy
  that is damaged blocks the egress of its own VM only, is logged as an error,
  and can be replaced through the API, which used to answer 500 for one that
  could not be read. (#291)
- A node that has run no VM since it booted no longer refuses every create with
  `cgroup v2 controller 'cpu' is not available` after another service is reloaded.
  `taritd.service` enabled the controllers in the root cgroup only, where systemd
  takes them away again. It now enables them in the VM parent as well. (#296)
- A running VM whose TAP is deleted no longer uses a full CPU core. The VMM's
  network thread was woken for the dead TAP over and over; it now stops watching
  it and keeps serving the VM, which has no network until it is resumed from
  hibernation, as before. (#292)
- A VM could be reported ready up to a second after its agent was up. `taritd`
  asks one readiness question per second, and one that reached the guest before
  its agent had the serial port open was lost. The VMM now asks again when the
  agent says on that port that it is ready. This affects cold boots whose init
  takes a while. The fix is in `vmm`; guests need no new agent. (#307)
- While the clones of a warm class's golden snapshot fail to restore, for example
  because its post-fork hook fails, creates that find the pool empty no longer
  restore one each before they boot cold. Every such create waited for the same
  failure first, up to 30 seconds with a hook that hangs. Creates now boot cold
  at once until a clone restores again, which the refill keeps trying.
- A create with labels or other settings that failed because its running VM could
  not be recorded, for example on a full disk, left that VM behind: once the
  record could be written, it ran without its labels and settings and counted
  against the quota until taritd was restarted. It is now removed.
- With PostgreSQL, a node killed while it forked a VM into several children could
  fail every later start with `clean up interrupted VM setup before serving
  requests ... is still referenced`. It now starts, keeps the fork's snapshot
  while a failed child still holds it, and removes it at a later start.
- A pooled VM whose failed create could not be cleared from the create journal
  is torn down. A later create could be given it, and the next start of `taritd`
  then stopped that VM. Without PostgreSQL, a request for a new VM under that id
  is refused with 409 until then.
- Many simultaneous creates that found their warm pool empty could use up all of
  taritd's blocking threads and wait for each other forever. It took about 512
  such creates at once, on a node with room for as many VMs.
- A VM that failed to start or restore for the warm pool left a small file in
  `runtime-deaths` below the socket directory. A class whose restores kept
  failing added thousands a day. Existing files are not removed.

### Changed

- Creates, deletes and egress updates that arrive together share their nftables
  transactions, conntrack scans and state writes instead of queueing for one
  host-wide lock. All VMs now share one netdev table, `taritd_ingress`, with a
  chain per TAP, because nft reads every table on the host for each change. (#293)
- The warm pool fills, drains and shuts down with networking on as many VMs at a
  time as with it off, and refill waits up to one second while a burst of
  creates is being served. (#293)
- VM jails share one read-only copy of the kernel, of each disk image and of a
  pool class's memory image, instead of getting copies of their own that taritd
  also waited for the disk to store. Pooled VMs in jails start sooner and need
  little disk of their own. Guests still share no memory: a jailed VMM reads
  the image of its pool class into its own, so an idle VM of a jailed pool uses
  more memory than before. See
  [orch/docs/ISOLATION.md](orch/docs/ISOLATION.md). (#293)
- Guests boot an ext4 root with `rootflags=noinit_itable`, and a golden VM sets
  its resolver and runs `sync` before its snapshot. Idle clones then write almost
  nothing to their disk overlays; each used to write megabytes. (#293)
- Restarting taritd no longer interrupts the network of running VMs. taritd
  used to take every TAP down at start and rebuild its rules one VM after
  another. It now first compares each TAP and its nftables rules with the saved
  egress policy and leaves an exact match untouched. A TAP with anything
  missing, extra, changed or unreadable is contained and rebuilt as before, and
  so is the TAP of a VM the database does not have as live. A start that fails
  after that check and before network recovery completes takes every TAP down. A taritd that is killed
  during startup leaves verified TAPs up under their saved policy, as a stopped
  taritd does. Nodes with a per-VM bandwidth limit keep the old behaviour.
  (#289)
- The released `taritd` (static musl binary) uses jemalloc for its Rust code
  instead of musl's allocator, which has one lock for the whole process. With 100
  creates at once from a full warm pool on 32 CPUs, the median create took 60 to
  68 ms instead of 92 to 96 ms. taritd uses more memory after such a burst: about
  135 to 155 MB in that test, 71 MB before it. `_RJEM_MALLOC_CONF` changes the
  allocator's settings (`orch/docs/CONFIGURATION.md`). Builds for glibc do not
  change.
- A create with settings (labels, egress, secrets and so on) that is served from
  the warm pool writes two commits fewer to the node's database. taritd recorded
  the create under an id that only a cold boot uses, and then removed that record
  again. The record under the VM's own id stays, so a VM whose create was
  interrupted is still removed at the next start.

### CI

- Every CI workflow now uses Rust 1.100.1, the version release binaries are
  built with, instead of whichever version is newest that day. (#295)
- CI runs the network isolation tests (`test/net-guards-isolated.sh` and
  `test/conntrack-reuse-isolated.sh`) in their own network namespace, and the
  device robustness tests of findings that are fixed. (#294)
- The vsock robustness test no longer fails when its generated receive buffers
  overlap. (#287)
- The network tests no longer fail now and then on Ubuntu 26.04, whose `mkdir`
  can let two processes take the same lock. (#296)
- The seccomp test no longer fails when a thread ends while the test reads its
  status. (#241)

## [0.2.2] - 2026-12-19

### Upgrading from 0.2.1

- Replace `taritd`, `vmm` and `vmm-agent` on each node. A rolling upgrade
  works: 0.2.1 and 0.2.2 nodes can share a fleet, and going back to 0.2.1 is
  possible. There is no schema change and no change to the guest agent, its
  protocol, the SSH protocol or the HTTP API.

### Changed

- taritd caps the total size of a tracked-command reply from the guest agent
  (`GET /v1/vms/{id}/exec` and the other tracked-command endpoints): its
  records may take at most 16 MiB, counting the bytes received, the text
  decoded from them and each argument's string, and one record may hold at
  most 4096 arguments. A reply past either cap fails that request with 500
  `VM operation failed`; the VM and later requests are not affected. The agent
  sends at most about 12 MiB by this count (256 records of at most 8704 bytes
  each), so no reply from a real agent is refused. (#285)
- The SSH gateway limits channels per connection: one connection may hold at
  most 64 channels that have not started a shell or command (channels running
  one are already limited by the PTY connection limits). A channel past that
  is refused with the standard SSH "resource shortage" failure; the connection
  and its other channels carry on. Channels the gateway has closed itself no
  longer stay recorded until the connection ends. (#285)

### CI

- The self-hosted KVM runner now only runs trusted workflows from `main`.
  `scripts/setup-kvm-runner.sh` installs a root-owned job-started hook,
  `scripts/kvm-runner-job-guard.sh`, which runs before any step of every job.
  It lets a job go on only for `kvm.yml` or `guest-kernel.yml` on `main` of
  `instavm/tarit`, started by a push or a manual dispatch. Every other job
  (pull requests, other branches and tags, other workflow files) is stopped
  before its first step, including steps marked `if: always()`. This no longer
  depends on remembering never to approve a fork pull request's workflow run.
  Existing runners pick it up when the setup script is run again. (#284)
- The release soak is now a manual run of the KVM workflow with `soak_tag`
  set to the candidate tag (for example `v0.2.1-rc.1`); the separate
  `Release soak` workflow is removed. The KVM runner admits only the KVM
  workflow, so the separate workflow could never get a runner. The soak checks
  out the tag, refuses a tag whose commit is not on `main`, and is never
  cancelled by a later push. It also runs the fleet chaos test
  (`orch/tests/fleet_chaos.py`), all scenarios: its PostgreSQL runs in Docker,
  which the soak installs with its firewall rules off. Without Docker the test
  falls back to the local PostgreSQL and skips the three PostgreSQL-outage
  scenarios. (#281, #282, #283)
- Release binaries no longer depend on the GitHub runner image: the Rust
  toolchain (1.100.1) and cargo-zigbuild (0.23.0) are pinned, and `vmm-agent`
  is built and every binary stripped in a digest-pinned Ubuntu 26.04 image with
  apt pinned to one archive snapshot (`scripts/release-toolchain.sh`). A stable
  release now fails to publish unless `taritd`, `vmm` and `vmm-agent` match the
  release candidate on the same commit. (In 0.2.1, `vmm-agent` differs from
  0.2.1-rc.1 because the runner image changed between the two builds.)
  (#283)

## [0.2.1] - 2026-12-17

### Security

- A new data volume now always starts from its own storage: each disk
  incarnation gets its own backing file, so a new disk never starts from an
  existing file. Upgrade by stopping every node, upgrading all of them, then
  starting them; a node refuses to start beside a running v0.2.0 node. A disk
  v0.2.0 left unfinished must be deleted and created again. (#278)

### Upgrading from 0.2.0

- Stop every taritd node, upgrade all of them, then start them. This release
  does not support a rolling upgrade from 0.2.0, and there is no downgrade.
  A 0.2.1 node refuses to start while it sees a live 0.2.0 node.
- Each volume and VM volume attachment now records a random `backing_key`.
  New volumes are stored as `{id}.{backing_key}.block`. Volumes created
  before the upgrade have no key, keep `{id}.block` and keep working. The new
  columns are nullable and are added at startup; existing rows are not
  rewritten.
- A volume that 0.2.0 left unfinished cannot be created again under the same
  id: the create answers `409` asking you to delete it and create it again.
  `DELETE` removes it.

### Added

- The Python and TypeScript SDKs can create, clone and mount persistent
  volumes. (#272)
- VMs can boot from a local or NFSv4.1 persistent volume. The API and both
  SDKs support read-only disk checkpoints, writable clones and
  revision-checked rollback, and a cold fork boots a fresh kernel from a
  clone. (#273)
- Workers forward commands, files, PTYs and checkpoint requests to the worker
  that owns the VM (#273). A worker forwards them only to an owner whose
  `fleet_hosts` row advertises those routes for its current boot session, and
  otherwise answers as 0.2.0 did (#275).

### Changed

- When PostgreSQL is unreachable, taritd keeps existing local VM sessions
  running. Requests that need an ownership check answer `503` with
  `Retry-After`. Failed VMs stay visible until they are deleted, and warm pool
  refill reserves capacity for incoming requests. (#272)
- A volume records what it was initialised from. Reusing a volume id for a
  different source answers `409`, and an identical retry of a finished create
  is answered from the stored volume. Volumes created before this release
  behave as before. (#276)

### Fixed

- `POST /v1/execute` returns a completed command's result when its execution
  record cannot be saved. If the fleet store or the local store failed after
  the command had run, the request answered with an error (`500`, or `503`
  with `Retry-After`), so a client that retried ran the command again, and
  the command was neither metered nor audited. It now answers `200` with the
  completed record, queues its usage and audit events, logs the execution ID
  and counts it in `taritd_execution_records_unsaved_total`;
  `GET /v1/executions/{id}` may answer `404` for that ID. Those events go
  through the local store, so they can still be lost if it stays unwritable.
  An exec that failed and a command that timed out answer as before. The
  result is still lost, as a `504`, if the API request deadline passes while
  the record is being saved, as for a command that ends just before the
  deadline: the fleet store write waits up to 5 seconds, and the local store
  write after it waits for the store lock and up to 5 seconds more. (#274)
- A VM that fails re-adoption at taritd startup releases its volume
  attachments when taritd holds a confirmed record of its death, so the disk
  can be attached to a replacement VM, copied or deleted. (#277)
- A copy into a new volume reserves its source first and records nothing if
  it loses, instead of leaving a volume in `creating` that `DELETE` refuses.
  A copy only writes into a volume that is still the one it recorded. (#278)
- Two identical clones into one new volume sent at the same moment no longer
  answer one caller `409 {"error":"conflict: stale volume transition"}` when
  its request succeeded through the other: it gets `201` if it recorded the
  volume and `200` if it joined it. (#280)

### CI

- The KVM workflow's startup timing ceilings have failed on the CI machine
  since 2026-12-14. Resume -> first exec (p99 ceiling 250 ms) went from a
  median of about 75 ms (run on b1fdd0ef at 07:54 UTC) to about 285 ms (runs
  from 10:31 UTC on). Suspend -> resume -> first exec contains that step: its
  p99 went from 275 ms to 541-560 ms and reached 604 ms (ceiling 600 ms) on
  27abc9de. Only CI files changed between b1fdd0ef and 778459d9 and no VMM or
  orchestrator code, so this release treats both as a change in the CI
  machine's timing; they do not block the release. The lifecycle success rate
  stays 100/100, and the KVM functional steps pass.
- A manual `Release soak` workflow runs the persistent-volume gate on both
  volume providers, the peer artifact replication gate and a lifecycle soak
  on the KVM runner.

## [0.2.0] - 2026-12-13

### Added

- Error bodies can carry a machine-readable `code`. A `409` for a VM that stayed
  busy with another operation now includes `"code": "busy"`; its `error` text is
  unchanged. Retry after the current operation finishes. See [Busy VM](orch/docs/API.md#busy-vm).
- `POST /v1/vms/{id}/exec` runs a command with an argument vector or shell
  line, environment, working directory, user and standard input. It returns
  standard output and error separately, or streams them as server-sent events,
  and can start a command in the background. Commands in one VM run
  concurrently and no longer hold off a snapshot or fork.
- `/v1/vms/{id}/files` reads, writes, lists, stats, creates, renames and
  removes files in a VM. Reads and writes are streamed; a write is atomic.
- Both need the guest agent from this release in the image: the agent gains a
  session listener on vsock port 1021 and the VMM an `attach_agent` request.
  An older image answers these endpoints with 422. `POST /v1/execute` is
  unchanged.
- A VM can be given an idle timeout (`idle_timeout_secs` on create, or
  `PUT /v1/vms/{id}/idle-policy`). It is hibernated once nothing has used it
  for that long and wakes on the next request. The fleet schema gains a
  nullable `fleet_hibernations.idle_timeout_secs` column, added on startup.
- `POST /v1/vms/{id}/fork` takes `count` (up to 16) to start several children
  from one capture of the source, all or nothing, and `keep_snapshot` to keep
  that capture as a snapshot. The response gains `vms` and `snapshot_id`.
- Snapshots form a tree: `POST /v1/vms/{id}/snapshot` takes a `name` and
  returns `parent_snapshot_id`, `GET /v1/snapshots` reports both, and
  `GET /v1/vms/{id}/snapshots` lists the snapshots a VM can be rolled back to.
- `POST /v1/vms/{id}/rollback` returns a running VM to one of its snapshots in
  place, keeping its id, egress policy, shares and idle timeout. Single node
  only.
- Egress allowlist entries can name a host (`api.github.com:443`). taritd
  resolves the name, allows the public IPv4 addresses it resolves to, and
  follows them as they change. `GET /v1/vms/{id}/egress-policy/resolved` shows
  what each entry currently opens. `TARIT_EGRESS_DNS_REFRESH_SECS` and
  `TARIT_EGRESS_DNS_HOLD_SECS` tune it.
- The Python and TypeScript SDKs gain `Sandbox`, one object per VM: `run`,
  `stream` and `spawn` for commands, `files`, `checkpoint` and `rollback`,
  `fork_many`, hibernation, idle timeout and egress. It reads `TARIT_URL` and
  `TARIT_API_KEY` when no address or key is passed. Python also has
  `AsyncSandbox`.
- `orch/tests/e2e_sandbox.sh` checks exec, files, checkpoints and rollback,
  forks, hibernation, the idle timeout and egress by host name on a KVM host,
  through the Python SDK. `orch/docs/SANDBOX.md` walks through the same API.

- Restores load the memory the guest is going to need before it asks. A
  lazily restored VM records which RAM chunks it touches; a live snapshot
  of it stores that working set in its integrity manifest, and a restore of
  that snapshot copies those chunks in while the fault handler is idle.
  Each chunk is still checked against its hash first, faults always go
  first, and chunks the balloon gave back are skipped. On a 256 MiB guest
  with a 24 MiB working set, restore-to-ready went from 35.9 to 27.0 ms and
  a first command that reads the 24 MiB from 198 to 136 ms. A manifest with
  a working set is format version 2, which older VMMs and taritd refuse:
  snapshots taken by this version after a restore cannot be restored by an
  older one. Manifests without a working set are still version 1.

- `tarit-bench sustained`: creates sandboxes at a fixed rate for a fixed
  time (`--rate`, `--duration-secs`, `--hold-ms`, `--max-in-flight`) and
  reports the rate it reached and what it had to shed.

- `sdk/computesdk`: a `@computesdk/tarit` provider for ComputeSDK.
- `test/soak/api_soak.py`: keeps N sandboxes busy through the public API
  (commands, synced disk writes, checkpoint and restore, fork, pause,
  recycle), checks the data each holds, and fails on errors or leftovers.
- `scripts/setup-kvm-runner.sh` provisions the self-hosted runner the KVM
  workflow needs; `scripts/run-readiness-gates.sh` runs that workflow's
  gates, the e2e suite and a bounded soak on a host and keeps the logs.
- Incremental checkpoints through taritd: snapshots accept `diff=true`, and
  every checkpoint after the first (or after a restore or wake) pauses the
  guest only for pages changed since the previous one, while still producing
  a standalone snapshot. The VMM exposes the same as `vmm snapshot --base`.
- Every snapshot can capture the guest's writable disks with its memory, so a
  checkpoint restores on its own; snapshots of VMs on storage without reflink
  use a paused, extent-copied capture.
- Snapshot list and delete endpoints.
- Images carry an optional prewarm command (`taritd image build --prewarm`,
  `taritd image prewarm`) that the golden VM of the image's warm pool runs
  before its snapshot; changing it on a running taritd rebuilds that
  golden. Stored in a new `prewarm` column of the images table.
- The warm pool learns: each registered image (the newest four at startup,
  then any registered later) gets a golden snapshot and a pool of its own,
  and so does any other shape creates ask for after its first cold boot.
  Classes unused for 30 minutes are retired and their snapshots deleted.
  Tuned with `TARIT_WARM_POOL_LEARN_CLASSES`, `_LEARN_TARGET` and
  `_LEARN_IDLE_SECS`; `GET /v1/warm-pool` and the depth metric include them.
- Warm-pool classes take a `prewarm` command (`TARIT_WARM_POOL_PREWARM`) that
  the golden VM runs before its snapshot, so clones start with an image's
  runtime in their page cache.
- A create that finds the warm pool empty restores a clone of its class's
  golden snapshot on demand instead of cold-booting, so a burst larger than
  the pool is served at restore speed.
- Docker and Podman images run as VMs without root (`vmm pull
  docker-daemon:`/`podman:`), and images build without skopeo.
- `test/compare/`: a head-to-head harness against Firecracker covering cold
  boot, exec, snapshots, restore chains, fan-out, bursts, reliability, and an
  agent-workload suite (coding session, resume, fork, burst, disk, bulk
  network, soak) with correctness checks.
- `VmmController::net_counters` reports per-device packet counts and queue
  kicks the vCPU had to handle.
- Experimental: the VMM API can resize a running virtio-mem VM.
  `memory_hotplug_status` reports aperture, block, plugged and requested sizes;
  `set_memory_hotplug` grows or shrinks the requested hotplug size (0 unplugs
  all) with an optional bounded wait. Unplugged blocks are discarded so host
  RSS drops. See `docs/memory-growth.md`.
- Generated Python and TypeScript clients now cover the public OpenAPI contract.
  Their handwritten layers provide API-key setup, typed failures,
  deadline-bounded execution polling, stable-child-id live-fork retries, and
  bounded PTY/WebSocket sessions with terminal resize, typed protocol failures,
  and server-side session cleanup.
- SDK releases now share the server version, build and install both registry
  artifacts before release, retain checksums and attestations, and publish
  through registry-trusted short-lived identities after a protected tag.
- The continuous mixed-OCI supervisor now publishes an atomically replaced,
  root-only status record and runs bounded orchestrator/VMM crash recovery,
  multi-ingress wake qualification, and persistent-volume hibernation between
  long-lived lifecycle epochs.
- Cross-node fork operations now persist the target daemon boot session and
  reuse an exact child-bound private artifact across interrupted retries.
- Version-2 snapshot state now records the state ABI, device-model ABI,
  architecture, CPU-template identity, and writer version for pre-KVM
  compatibility checks; version 1 remains the explicit legacy format.

### Changed

- The SSH gateway accepts at most 256 connections per node, at most 32 of them
  unauthenticated and at most 64 authenticated for one tenant, and closes a
  connection that has not authenticated within 15 seconds. Connections over any
  of these limits are closed at once; for the tenant limit, when the login's key
  is accepted.

- `tarit_proto::ApiResponse::Err` gains an optional `code` field
  (`reflink_required` for now; unknown codes decode as `Unknown`). The JSON on
  the VMM control socket is unchanged for older peers, which ignore the field,
  but Rust code that builds or matches `Err { msg }` needs `code: None` or `..`.
  See [failure classifications](docs/typed-failure-compatibility.md).

- The share gateway limits concurrent share requests per node: 256 in total,
  32 per tenant and 8 per share. Requests over a limit get `429 Too Many
  Requests` instead of queueing. See
  [share gateway admission](orch/docs/share-gateway-admission.md).

- Python `TaritApiError` is a plain exception class instead of a frozen
  dataclass, so it passes through `@contextmanager` blocks unchanged. Its
  constructor, attributes and message are the same.

- Every TAP now drops traffic to Azure WireServer (`168.63.129.16`), the guest
  pool, IPv4 link-local and the operator ranges in the new
  `TARIT_DENY_EGRESS_CIDRS` before routing or destination NAT and again after
  it, whatever the VM's egress allowlist, and forwarded traffic toward a guest
  is dropped unless it answers the guest's own connection.
  `TARIT_PRODUCTION=1` refuses to start without `TARIT_DENY_EGRESS_CIDRS`, and
  a `TARIT_GUEST_DNS` resolver inside a denied range (the Azure-provided
  `168.63.129.16` included) is rejected at startup. taritd now validates its
  configuration before it lowers existing TAPs, so a refused start leaves
  running guests as a stopped taritd does. A running guest keeps the resolver
  it booted with, so one that booted with a resolver that is now denied has no
  DNS until it is restarted or restored. Rolling back to an earlier
  release needs a drained node. See the
  [network boundary](orch/docs/ISOLATION.md#network-boundary).

- Live VM controls allow brief lock contention. The VM record remains readable
  during an exec, and live status now reports fresh VMM uptime and vCPU health
  during the command. DELETE can cancel an active local exec before teardown.
- A single tenant can use the full authenticated HTTP concurrency budget.
  Operators can configure the node, tenant and VM limits for background commands.
- Rebuilt guest kernels with the same Linux version can coexist in the default
  VMM cache. Python fork callers receive a definitive late response by default.
- Upgrade the VMM and guest agent together. Older in-memory snapshots need
  their original host/agent pair for recovery. See the [migration steps](vmm/guest/agent/README.md).
- Network recovery writes version 3 state. Hosts with existing Tarit TAPs need
  `conntrack` even with networking disabled. See [host requirements](orch/docs/OPERATIONS.md).
- A restore's RAM CRC check reads only the snapshot's data extents and folds
  the holes into the CRC without reading them, so it costs what the guest
  wrote rather than the RAM size; the CRC is the same. A snapshot with an
  8 GiB virtio-mem window and about 150 MB of data spent 1.4-4 s of every
  restore in this check, because a jailed VMM that maps the snapshot
  read-only cannot record that the file passed. On an InstaVM host, a
  synthetic 8.6 GiB image with 150 MiB in 35,640 scattered extents now
  checks in 71 ms from the page cache (1.3-2.9 s before) and in 0.8 s from
  disk (3.2 s before). `vmm snapshot-verify [--record] PATH` checks a full
  snapshot's header, state and RAM CRCs as a restore does, prints one JSON
  line, and with `--record` stores the `user.tarit.ram-verified` xattr
  restores look for, so a privileged caller can stamp golden and freshly
  downloaded snapshots once.
- vCPU threads are named `vcpu N` (N = vCPU id) so host tooling can find them,
  for example to place only vCPU threads in a cgroup v2 threaded child.
- A restore or fork child seeds and verifies its private disk upper while
  the network is provisioned and the VMM process starts, instead of after.

- Records of deleted VMs are deleted after
  `TARIT_STOPPED_VM_RETENTION_HOURS` (default 24; 0 keeps them), together
  with the fork records of children that are gone. Every deleted VM used to
  stay in SQLite and in taritd's in-memory cache forever, and every scan of
  that cache (metering, artifact GC) grew with it; deleted VMs now leave the
  cache five minutes after deletion. A client-chosen VM or fork id is
  reserved for as long as the record is kept, instead of forever.

- Finished command records, with their captured output, are deleted after
  `TARIT_EXECUTION_RETENTION_HOURS` (default 24; 0 keeps them). Every
  `/v1/execute` stored one, so a busy host's database grew without bound.

- Live snapshots of lazily restored VMs (every checkpoint after a restore,
  and every fork) do much less I/O. Untouched memory the restore snapshot
  records as all zeros is neither read nor hashed; on a reflink filesystem
  the rest of the untouched memory shares the restore snapshot's blocks,
  after each chunk is checked against its manifest, instead of being
  written and synced; and publication hashes only the staged image's data
  extents. For a 256 MiB node:22 sandbox the live snapshot went from about
  500 to 250 ms and the bytes written from 84 to 22 MiB.

- virtio-blk reads go straight into guest memory with one `preadv` per
  request (per run of sectors, under a copy-on-write overlay) instead of
  through a freshly zeroed bounce buffer: large reads from the host page
  cache went from about 1.3 to 2-3 GB/s on the reference host. The block
  worker's seccomp profile allows `preadv`.
- An authenticated lazy restore serves a memory chunk its integrity
  manifest records as all zeros with `UFFDIO_ZEROPAGE`, without reading or
  hashing it; untouched guest memory is most of a freshly booted snapshot.

- taritd keeps a warm pool by default (eight 1 vCPU / 256 MiB clones of a
  golden snapshot); `TARIT_WARM_POOL=0` turns it off. A golden that cannot
  be built is retried with backoff (1 s doubling to a minute) instead of on
  every refill round.
- `TARIT_MAX_VMS` defaults to the host's vCPU ceiling (at least 32) instead
  of a fixed 32, and taritd raises its open-file limit to the hard limit.
- A create that finds the host full stops an idle warm VM of a class it
  cannot use and takes its capacity; warm refills wait while any create is
  waiting for capacity.

- VM boots, publications and warm-pool claims on a host no longer run one at
  a time: they hold the supervisor's lifecycle gate shared, and only
  shutdown, stops, exit reconciliation and re-adoption hold it exclusively.
  Concurrent claims each take a different warm VM.
- virtio-net offers checksum and segmentation offloads, mergeable receive
  buffers, EVENT_IDX, and 1024-entry queues, receives straight into guest
  buffers, and waits for receive buffers instead of dropping frames. Both
  queue kicks reach the network thread through KVM. Bulk download in a 1 vCPU
  guest is on par with Firecracker.
- Restores map the RAM image instead of copying it; restore and teardown no
  longer wait in polling loops.
- Full and live snapshots are sparse: zero pages are not written. Live
  snapshots of lazily restored guests read untouched pages from the restore
  snapshot (verified against its integrity manifest) instead of faulting all
  of RAM in. Through taritd, a 1 GiB guest using 200 MiB checkpoints in about
  2 s into 250 MiB, down from 5-8 s and 1 GiB.
- The copy-on-write disk issues one syscall per run of sectors instead of
  one per 512-byte sector.
- virtio-blk supports EVENT_IDX and advertises read-only devices.
- x2APIC is offered to guests on bare-metal hosts.
- taritd boots guests with a quiet console and derives its default capacity
  from the host.
- The SSH gateway rejects a wrong key without the one-second delay, so an
  agent's other keys no longer cost each login a second apiece. Every offered
  key still gets the same answer; registration is checked only after the
  client signs, so offers cannot reveal which keys are registered.
- Live snapshots now pause, capture, and resume every configured vCPU through
  one bounded barrier; live fork supports SMP guests instead of rejecting them.
- Hibernated exec, PTY, SSH, and public-share requests now join the same
  registered activation instead of competing for or replacing its boot
  reservation.
- Guest IPv4 restore repair is applied and verified through the Linux network
  API, removing the `iproute2` dependency from minimal OCI guests.
- Continuous lifecycle qualification now carries absolute and monotonic timers
  through two live sibling forks and verifies independent delivery and state.
- Continuous lifecycle qualification can keep a separate logical VM at true
  scale-to-zero for the full workload epoch while other VMs continue forking,
  then verify single-flight wake, clocks, timers, identity, and artifact cleanup.
- Continuous lifecycle qualification now guarantees live fork,
  snapshot/restore, and concurrent guest-work coverage before randomized
  transitions and reports per-action p50, p95, p99, and maximum latency.
- Runtime recovery qualification now stages the exact candidate guest agent in
  its private OCI-derived rootfs before testing hibernation and restore.
- Persistent-volume hibernation qualification now stages the exact candidate
  guest agent in its private OCI-derived rootfs before testing restore.
- Balloon release qualification now injects the exact candidate guest agent
  into each OCI fixture and creates cgroup pressure without blocking control on
  a throttled VMM.
- Clone-generation qualification now injects the exact candidate guest agent
  into a private OCI rootfs copy, supports minimal images without Python, and
  places large scratch artifacts on a configurable test volume.
- Differential restore qualification can use separate source and restore VMM
  binaries to verify rolling snapshot-format upgrades.

### Fixed

- A guest FLUSH no longer blocks a pause or snapshot. On a disk backed by
  an NBD device, a FLUSH writes every page the host has buffered for it to
  storage, which under heavy guest writes takes seconds; the block worker
  served it with the queue held, so a pause that arrived meanwhile ran out
  of its 5 s budget and the suspend or clone failed (8 of 20 pauses on an
  Azure host with a guest writing 200 MB/s). The worker now runs the host
  flush between passes, holding no queue state, and a pause proceeds at
  once. The FLUSH stays on the avail ring until the flush has finished and
  the worker runs again, so a snapshot taken in between records it as
  pending and the restored VM serves it again. The same benchmark: 0 of 20
  refused, 19 pauses in about 1 ms.

- Share WebSocket bridges drain the close handshake in both directions.
- Guest repair timeouts identify the last reported stage. Fleet hibernation handoff returns the timestamp persisted by PostgreSQL. See the [release checklist](PRODUCTION_READINESS.md) for qualification status.

- A burst of snapshots or forks on one host all wrote and synced guest RAM
  at once. On a 40-VM soak with a saturated disk, 40% of live snapshots ran
  past their 30-second pre-copy budget, which makes the final pause copy
  more, and the slowest guest pause reached 8 seconds. Captures now take
  turns, `TARIT_MAX_CONCURRENT_SNAPSHOTS` at a time (default: half the CPUs,
  at least 2).

- Pause, suspend, snapshot, hibernate and fork answered 500 when a block
  device's backing write was still in flight after the five-second pause
  budget, which happens on a host short of disk bandwidth. The VMM already
  released the guest unchanged in that case; it now says so, and taritd
  answers 429 with `Retry-After: 2` instead. Network and vsock workers that
  miss the budget are still failed and still answer 500.

- Guest agent: a command that closed its output and kept running (`exec
  >/dev/null 2>&1; sleep 600`) stopped the agent from noticing the host give
  up on it, so every later command queued behind it; the agent now watches
  the host until the command exits and kills its process group if the host
  leaves. Shell-less images no longer drop arguments past the 63rd, and the
  agent running as init reaps abandoned commands' orphans within a second.

- Deletes on a host ran one at a time: each held the host-wide terminal
  transition gate while its VMM was torn down. The teardown now runs outside
  that gate, under the VM's own operation gate, and only the state checks
  before it and the record transition after it take the host-wide gate. 40
  concurrent deletes went from 39 to about 270 a second.

- Deleting a VM could return 404 after it had been torn down: the periodic
  exit reconciler drove the same terminal transition the DELETE was driving,
  without the gate the DELETE held, and both tried to retire the VM's fork
  snapshot. The reconciler now takes the VM's operation gate and the
  terminal gate, in DELETE's order, and finishes only what is still pending.
  An 8-worker snapshot/restore/fork/delete stress went from 2 failures in
  120 iterations to none in 200.

- Creates slowed down as a host's history grew: every create counted its
  tenant's active VMs by reading the whole `vms` table, deleted VMs
  included, while holding the store. The count now uses an index on
  `(owner_key, status)` and is skipped for tenants without a quota, and the
  store keeps a 64 MiB page cache instead of SQLite's 2 MiB. With about
  3,000 past VMs, a warm-pool create went from about 3 ms to 1.2 ms, and
  eight at a time from about 340 to 1,300 per second on the reference host.

- Stopping a lazily restored VM (every fork child, and restores through
  taritd) waited up to half a second for its page-fault handler to notice:
  the handler only checked for shutdown between 500 ms polls. Shutdown now
  wakes it through an eventfd; deleting a fork child went from 506 ms to
  about 30 ms.

- A burst of creates could fail one with 409 "already has a supervisor-owned
  lifecycle task": a create claimed a warm VM that an on-demand restore had
  just published but whose restore task had not finished. Claims and idle
  reclaim now skip such a VM until its task ends.
- A create whose on-demand restore found the host full fell back to a cold
  boot, which needs the same capacity and starts slower and without the
  class's prewarm; it now waits for capacity and restores.

- taritd shuts down cleanly in about 2 s during a burst of creates; it took
  the 30 s HTTP drain timeout and sometimes exited with an error. Creates
  waiting for capacity kept waiting out their admission deadline after
  shutdown began, and a VM published while shutting down failed because the
  store writer had stopped, leaving a lifecycle the shutdown sweep could not
  reap. Such publications now land durably like terminal transitions do.
- A warm-pool golden VM stays paused while its disk is copied; it kept running
  after its RAM snapshot, so the copy could change underneath and fail.
- The warm pool now serves API creates. The API gave every create an id
  before the pool was consulted, and the pool only serves creates without one,
  so every create cold-booted. Creates naming an image are served by a class
  built from that image.
- A warm-pool refill fills back to the class's target, as documented. Each
  round started a bounded number of VMs and re-checked the low watermark, so a
  refill stopped as soon as the pool crossed it: a target of 100 settled at 76.
- A warm-pool golden VM runs a command before its snapshot, so a clone's first
  command no longer reads the guest shell and libc from disk (about 2 MiB,
  20-40 ms).
- AMD guests boot: the hypervisor CPUID bit is advertised.
- Confined path opens fail with EACCES instead of killing the thread.
- Restored guests no longer hang on a device interrupt raised just before
  the snapshot; virtio-rng state is part of the snapshot.
- Large guest block writes no longer hang the disk; a timed-out command no
  longer wedges the guest agent.
- A runtime directory stays in place while any VM in the process uses it.
- Unpacking an OCI image in a user namespace that maps only part of the ID
  range no longer fails on files it cannot chown.
- A create rejected while its request is checked (an image it may not use, a
  volume it cannot attach) leaves no VM record behind.
- Pause, suspend, and snapshot now require block, network, and vsock workers to
  acknowledge quiescence before capturing state or releasing guest RAM. Resume
  waits for every worker to leave its parked state before restarting vCPUs, so
  rapid resume/suspend cycles cannot reuse a stale acknowledgement. Worker
  startup, unexpected exit, and five-second quiescence failures are surfaced
  instead of publishing a partially functional VM or snapshot. If a partial
  vCPU or device-worker transition cannot be rolled back and acknowledged,
  the VM is fenced paused and the orchestrator durably records that state
  before returning the failure.
- OCI image conversion now verifies manifest, config, and layer descriptors and
  streams layers through disk-size-derived expansion, entry-count, file-size,
  path-length, and layer-count limits before unpack. Rejected images publish no
  rootfs and leave no private build workspace.
- The OCI compatibility gate follows a fork request for its full bounded
  lifetime, so a contended snapshot phase cannot make it miss the child repair
  state; VM-create and VM-delete failures now retain the exact HTTP status and
  response body.

- Internal live-fork and hibernation snapshots now carry an explicit VM lease.
  Successful resume and terminal child deletion retire the exact RAM, integrity,
  and CoW files; user-created snapshots remain durable. Continuous lifecycle
  qualification also rejects stale ephemeral rows and untracked snapshot files.

- Production generic-NFS volume configuration now requires `krb5p`; mount
  admission verifies the live NFS version, TCP transport, hard-mount policy,
  and security flavor instead of accepting an `AUTH_SYS` downgrade.
- Failed all-vCPU live snapshot transitions resume the source and discard
  staging state; a live request against an already-paused VM fails without
  changing its state.
- Live snapshot capture and restore now reject malformed or incomplete runtime
  state instead of publishing a paused, partially restored VM.
- Restored x86 vCPUs apply LAPIC state before MSRs so TSC-deadline timers resume
  correctly on secondary CPUs.
- Duplicate activation can no longer replace an in-flight boot registration;
  waiters observe the result of the exact registered incarnation.
- Snapshot restore now repairs guest realtime inside the mandatory
  pre-admission barrier while leaving monotonic timers independent of the host
  hibernation interval.
- Continuous lifecycle shutdown now waits for the active epoch to remove its
  process tree, mounts, and runtime storage before the service exits.
- A restarted cross-node fork target can reclaim its own durable quota
  reservation immediately. Same-session duplicate requests, wrong-target
  takeover, and rebinding a private snapshot to another child still fail
  closed; replaying the same child ownership bind is idempotent.
- Pathname vsock listeners now retain the exact socket identity, refuse to
  replace a pre-existing filesystem entry, and unlink the owned socket during
  VMM teardown. Empty private runtime directories are removed after VM-owned
  artifacts are retired.
- Incremental snapshot qualification now proves full-snapshot fallback for the
  first diff request, restores a real parent/diff RAM chain, and verifies that
  a hardlink-spelled input is neither mutated nor reused as snapshot output.
- Snapshot restore rejects a checksum-valid incompatible CPU template or
  removed-manifest downgrade before publishing a VM. The compatibility gate
  can build a deliberately newer state ABI and prove the same fail-closed
  behavior across actual VMM binaries. Differential restore qualification can
  also force guest-sized VMM mappings into host swap and verify pre-parent and
  post-parent RAM contents.

## [0.1.2] - 2026-08-07

### Added

- `vmm snapshot --live` on the CLI and a wire-compatible `live` flag on the
  snapshot API request, exposing live snapshots of a running guest.
- Integration test that verifies pages written by device DMA during a live
  snapshot survive restore byte-for-byte.

### Changed

- Live snapshot final stop targets sub-millisecond downtime (500µs default,
  measured at 92–279µs on c8i): pause/park polling is now µs-granular, device
  I/O quiesce happens before the vCPU pause, and the reported downtime spans
  the entire guest-visible blackout including both handshakes.

### Fixed

- Live snapshots no longer capture stale device-DMA pages: the software
  host-dirty tracker (virtio used rings, blk/net/vsock payloads — invisible
  to KVM's dirty log) is merged into every pre-copy round and the final stop.
- Net and vsock I/O pump threads are parked during the live snapshot final
  stop, so no VMM thread writes guest memory while the residual is copied.

## [0.1.1] - 2026-07-27

### Added

- `vmm kernel install`: downloads a reproducibly built Linux 6.12 LTS `vmlinux`
  over HTTPS and verifies its pinned SHA-256, falling back to a checksum-pinned
  source build.

### Changed

- Fenced lifecycle and snapshot transitions, with tightened isolation and
  admission control.
- SSH gateway client authentication no longer accepts RSA public keys.
- Lifecycle and snapshot clients use a 600s request deadline instead of a 5s
  per-read timeout, so suspend and snapshot no longer fail while guest RAM is
  copied.

### Fixed

- Live snapshots now pre-copy and restore correctly: state is captured at the
  final stop, dirty bits consumed from KVM are replayed so a following diff
  snapshot stays a diff, and only the residual is copied during downtime.
- SSH gateway command mode and serial exec: command strings run through `sh -c`,
  client EOF no longer tears down the VMM stream, and exec markers no longer
  desync.
- Warm pools stayed empty because the golden overlay was deleted with its source
  VM.

## [0.1.0] - 2026-07-03

Initial public release of Tarit, a microVM platform for secure, fast,
ephemeral sandboxes, licensed under AGPL-3.0-or-later.

### Added

- `vmm/` 0.1.0: the Tarit VMM, a minimal rust-vmm-based microVM monitor for
  x86_64 Linux with KVM. One process per microVM, MMIO virtio device model
  (block, net, vsock, serial), snapshot/restore with diff snapshots, live
  snapshots, suspend/resume, seccomp and jailer sandboxing, nftables-based
  egress filtering, and vsock exec/PTY into the guest.
- `orch/` 0.1.0: `taritd`, a multi-node orchestrator and control plane with
  an HTTP API, placement, warm pools, networking, snapshots, an SSH/PTY
  gateway, per-key usage stats, and an audit trail backed by PostgreSQL.
- `proto/` 0.1.0: `tarit-proto`, the shared dependency-light crate holding
  the Unix-domain-socket wire protocol between the VMM and any orchestrator.
- Guest tooling: `make guest` builds a guest kernel and pulls an Ubuntu
  rootfs; a guest agent handles exec and PTY inside the VM.
- Project docs (README, per-workspace docs, benchmarks), CI covering fmt,
  clippy, check, tests, and KVM type-checks across all three workspaces, and
  security policy files.
