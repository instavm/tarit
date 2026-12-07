# Live migration

A running VM moves to another VMM process while it runs. The guest stops only
for the final hand-over, and that pause should stay under 50 ms. Connections
stay up across it.

## Downtime

Downtime is the guest's blackout. It starts when the source pauses its vCPUs
and ends when the destination releases its own. Everything else happens while
the guest runs: copying RAM, handing over devices, and tearing the source
down. On one host both processes read the same `CLOCK_MONOTONIC`, so the
destination reports the instant it released its vCPUs and the source
subtracts its own pause instant. Across hosts the measure is what the outside
sees: the longest gap in traffic the guest sends continuously.

Inside the blackout the time goes to:

1. pausing the vCPUs and parking the device workers;
2. sending the pages written since the last pre-copy round;
3. capturing and sending vCPU, interrupt controller, clock and device state;
4. on the destination, attaching the devices, applying that state and
   starting its vCPUs.

Step 2 is the part that varies with the guest. Pre-copy keeps it small by
copying RAM while the guest runs, in rounds, until the rest would take no
longer than the residual target (2 ms by default) to send at the measured copy
bandwidth. The decision is `vmm_snapshot::live::decide`, the same one live
snapshots use; reaching the round limit is reported as such, not as
convergence.

Step 4 is kept to what depends on the state. When the hello arrives, before
any page, the destination creates the KVM VM with its irqchip, PIT and memory
slots, binds the guest agent's control socket, and grows its descriptor table
past what the build will open: a multithreaded process that outgrows the
table waits out an RCU grace period, and a fresh destination otherwise did
so mid-blackout.

A guest that writes memory faster than it can be sent never converges on its
own. From the third round, or as soon as the dirty rate passes the bandwidth,
the source slows it: a thread pauses every vCPU for a share of each 5 ms
period, 30% at first and 20 points more each round that does not converge, up
to 95%. The guest keeps running, slower, until the rest fits. If pre-copy
still ends without converging (round limit, time budget, or a guest that
outruns the strongest throttle), the source estimates the blackout: the last
round's dirty pages and any it had no time to send, at the measured bandwidth,
plus 20 ms for capture and the destination's part. A round sends until the
time budget runs out, so a low bandwidth estimate does not end pre-copy before
the throttle has had its turn. Over `max_downtime_us`, 50 ms unless the caller
sets it, the move fails and the VM keeps running on the source. At the final
stop, even if pre-copy converged, the source checks again using the exact
residual and time already paused, before sending any of the residual: the
guest can dirty more pages since the last round. A move refused there resumes
the guest on the source. This is an estimate, not a hard guarantee on
observed downtime, since destination scheduling and transport time can vary.

The guest's clocks cover the blackout. The source sends, with the state, its
`CLOCK_REALTIME` at the two instants it read the guest's clocks: when the
vCPUs paused, which is when each read its TSC, and when it captured kvmclock
with the rest of the VM state, after the residual pages. The destination moves
kvmclock forward by the time since the second, and every vCPU's TSC by the time
since the first at the guest's TSC rate, all by the same number of cycles, so
a guest keeps wall time whichever clocksource it uses. This is explicit rather
than `KVM_CLOCK_REALTIME`, which KVM offers only when the host's clocksource is
the TSC. A restore does not do this: a snapshot may be restored much later,
and its guest must not jump ahead.

## Milestone 1: two VMM processes on one host

This is what the code does now. It is also a way to replace the `vmm` binary
under a running VM: the destination can be a newer build.

- **Transport.** A Unix stream socket that the destination listens on. Both
  sides check that the peer is the same user or root.
- **RAM.** A page frame is an offset into the packed RAM backing (the space
  the dirty log and snapshot files use) followed by whole pages. The
  destination writes them straight into its guest memory after checking the
  range. The bulk round leaves out zero pages, since the destination's memory
  starts zeroed; later rounds send every dirty page, zero or not.
- **Devices.** The source hands its open TAP queues and disk files to the
  destination as descriptors (`SCM_RIGHTS`) before anything else. Nothing is
  reopened by path, so the destination may sit in another jail and the
  interface, its address, the nftables rules and every TCP connection stay as
  they were. While the guest is paused, packets wait in the TAP's queue.
- **Disk.** The copy-on-write upper's bitmap is written through on every
  guest write. The source parks its block worker at the final stop; the
  destination opens the upper from the handed-over descriptor afterwards and
  reads the bitmap from it. The right to remove an upper when the VM stops is
  sent per disk, and only when the source holds it for that very file: an
  upper whose cleanup the caller took back stays the caller's. The destination
  takes the rights it was sent once its VM runs, after checking that each
  upper's path still names the file it was handed. An upper in the source
  VMM's private runtime directory is refused up front: that directory goes
  away with the source process.
- **VM generation ID.** Kept. A migrated VM is the same VM, not a copy, so the
  guest is not told to reseed.
- **vsock.** In-guest vsock connections, such as the guest agent's sessions,
  are reset by the move, as after a restore. The guest agent reconnects;
  callers retry.

### Protocol

Frames are a one-byte tag, a little-endian `u32` length and the payload. Page
payloads are raw bytes; metadata frames are JSON. The destination checks every
length and address before it reads the bytes behind them.

```
source                                      destination
  Handoff {TAP names, files per disk} + fds  ->   (read exactly, before any buffering)
  Hello {versions, RAM layout, vCPUs, disks} ->
                                            <-  Accept | Reject {reason}
  Pages {offset, bytes} ...                  ->   (bulk round, then each pre-copy round)
  RoundEnd {round}                           ->
  ... final stop: vCPUs paused, I/O parked ...
  Pages {offset, bytes} ...                  ->   (residual)
  State {capture times, blob}                ->
                                            <-  Running {resumed_at_ns} | Failed {reason}
```

### No split brain

The VM runs in at most one place at any instant, and a disk is written from
one place at a time.

- Until the source has sent `State`, the VM is the source's. On any error it
  resumes, and the destination discards what it received. A send that fails
  leaves the destination an incomplete frame: the source drops whatever it
  still had buffered and shuts its side of the socket before it resumes, so
  nothing more can arrive later. A destination that fails while reading
  answers `Failed`, so a source already waiting for the answer takes the VM
  back.
- The destination builds the VM with its block and network workers held:
  sandboxed and ready, but touching no queue, disk or TAP. Just before it
  releases its vCPUs it records that the VM started there (its status then
  says so, with `migrated_vm_ran_here`, even if the VM fails afterwards),
  releases them, then the workers, and puts the VM in its slot before it
  answers. A rebuild that fails before that point leaves every frame in the
  shared TAP and every request in the queues to the source.
- Once `State` is sent, the destination owns the VM if it starts it.
  `Running`: the source stops for good. `Failed`, sent only when no vCPU ran
  on the destination: the source resumes.
- No answer, from a timeout or a broken connection: the source cannot tell
  which happened, so it stays paused with its devices parked and reports the
  outcome as unknown (`migration_outcome_unknown`). Its status says so and
  names the migration, and a plain `resume` is refused. A destination that ran
  the VM even briefly may have written its disk, so the source's RAM no longer
  matches it: "stopped now" is not "never ran". The source therefore resumes
  in place only on proof that the destination never crossed cutover:
  - Every migration carries an id and a secret only the two VMMs know.
  - The destination crosses cutover under a lock that turns "receiving" into
    "started here". `fence_migration {id}` on the destination turns
    "receiving" into "aborted" under the same lock, so the migration can never
    start there, and answers with the secret. It refuses when the VM started
    there, and when the destination has no record of the migration (it
    restarted, say): then nothing proves the VM never ran.
  - `resolve_migration {keep_here: true, proof}` on the source resumes only
    when the proof is that secret. `keep_here: false` stops the source; with
    no proof that is the only way out. A VM lost this way is lost safely; a VM
    resumed on a disk that moved on is corrupted.
- A destination whose vCPUs ran and which then fails sends no answer: the
  guest may already have written the shared disk, so the source must not take
  the VM back on its own.

### API and CLI

- `migrate_in {socket, accept_timeout_ms?}` on the destination VMM, which must
  have no VM. It listens at `socket`, which must not exist, takes one source,
  and answers `migrated_in` with its receive and build times once the VM runs.
- `migrate_out {socket, target_downtime_us?, max_rounds?, timeout_secs?,
  max_downtime_us?}` on the source. It connects (retrying until the
  destination listens) and answers `migrated_out` with rounds, bytes, residual
  pages, downtime, handover time and the highest throttle share used; an error
  when the VM stayed; or the unknown-outcome error above.
- `fence_migration {migration_id}` on a destination, answered at once even
  while it is receiving: `migration_fenced {proof}`, or `migrated_vm_ran_here`.
- `resolve_migration {keep_here, proof?}` on a source with an unknown outcome.
- Status on a destination reports `migration_in_progress` while it receives
  and `migrated_vm_ran_here` from just before its vCPUs run until the VM is in
  its slot, or for good if it failed after running.
- `vmm --socket DST migrate-in --at PATH`,
  `vmm --socket SRC migrate-out --to PATH` and
  `vmm --socket DST fence-migration --id ID` and
  `vmm --socket SRC resolve-migration --keep-here --proof P|--stop-here` wrap
  them.

### Tests

- `vmm/crates/vmm-integration/live_migration_scenarios.rs`, on KVM: a VM
  restored lazily and eagerly from a snapshot (lazy restore needs access to
  `/dev/userfaultfd`, so it runs as root); a guest appending and syncing a
  numbered log through the move, read back past its page cache, in order with
  nothing missing; a hotplug VM with memory plugged that still grows and
  shrinks after the move; live and full snapshots of a moved VM that restore;
  four vCPUs rewriting memory, which needs the throttle and either moves
  within the downtime gate or is refused with the VM running; the guest clock,
  monotonic and within 10 ms of the host's after the move; thirty moves with
  no descriptor or thread leak, where only the last owner's stop removes the
  disk upper; a command running during the move that ends instead of hanging;
  and a move that cannot meet `max_downtime_us`, which leaves the VM running.
  Live snapshots need a reflink-capable directory (`VMM_TEST_OVERLAY_DIR` and
  `TMPDIR`).
- `vmm/crates/vmm-integration/live_migration.rs`, two controllers in one
  process on KVM (`--features kvm`, `--ignored`): a RAM payload and a disk file
  keep their digests; the source ends Stopped; a guest rewriting memory in a
  loop still converges; four moves back and forth; a scripted destination
  breaks the protocol at the hello, in the bulk round, after the state with
  `Failed`, by not reading, and by hanging up after the state. Before the
  state the source must keep running unchanged; after it, without an answer,
  it must be Paused and resumable.
- `vmm/ci/live-migration-e2e.py`, as root: three `vmm serve` processes, a TAP
  and a TCP connection from the guest to the host that writes a line every few
  milliseconds, moved A to B to C. The connection must survive, lines must keep
  flowing, the longest gap on the host is reported next to the VMM's downtime,
  and digests and ping are checked after each move. Then the destination is
  SIGKILLed during the bulk round: the source must keep running with its
  connection and data. Then the source is: the destination must hold no VM and
  leave no socket.
- `vmm/ci/live-migration-failure-e2e.py`, as root, with a `vmm` built with
  `test-failpoints`: separate source and destination processes, a failpoint
  (`TARIT_TEST_MIGRATION_FAIL`) in one of them. The source fails with the state
  still buffered: the destination must never start the VM, even seconds later.
  The destination fails just before its vCPUs run: pings sent meanwhile must
  all be answered once the source resumes. It runs the guest, which syncs
  writes to its disk, then fails: the shared upper must hold writes made after
  the source paused, the fence must refuse, and the source must refuse to
  resume without the proof or with a forged one. It stalls short of cutover:
  the fence must give the proof, the source must resume in place with it, and
  the destination must never start the VM. It never answers but runs the VM:
  the source is fenced and the fence refuses. A
  disk upper whose cleanup the caller took back survives the destination's
  stop; one the VMM owned is removed by the last owner only.
- `VMM_MIGRATION_DOWNTIME_GATE_MS` (default 50) is the downtime the tests
  enforce. Downtime grows on a host whose CPUs are saturated by other work:
  the threads that apply state and start the vCPUs wait to be scheduled.

### Not yet

- Device objects are still built after the state arrives: their
  configuration travels in the state. Sending it in the hello would let the
  destination build and sandbox the device workers during pre-copy too.
- A jailed KVM check is available, but an actual jailed run is still required.
  On a disposable Linux x86_64 KVM machine using a boot-enabled VMM and
  compatible guest kernel/rootfs, create a fresh, root-owned 0700 scratch
  parent on local disk. Reserve a non-root UID/GID solely for this synthetic
  VM. Run as root (including access to its child processes' procfs):

  ```sh
  python3 vmm/ci/live-migration-jailed.py "$VMM" "$KERNEL" "$ROOTFS" "$SCRATCH" \
    --uid "$TEST_VM_UID" --gid "$TEST_VM_GID"
  ```

  Both incarnations run the real jailer and seccomp filters in separate
  mount, PID, and network namespaces, using just one logical VM identity. The
  receiver's private one-shot Unix socket gets a hard link inside the source
  jail; neither jail sees the other's directory. The gate checks the API
  peers' kernel-reported identities, roots, namespaces, capabilities and
  seccomp, the stopped/running handoff, a RAM marker, durable guest bytes
  after dropping the guest page cache, and observed downtime. A hardware
  failure or missing prerequisite fails the command; only a successful real
  run emits a JSON pass. Local `test_live_migration_jailed.py` tests the
  harness, not migration. This fixture does **not** qualify TAP continuity,
  named exits, cross-host transfer, cgroup limits, daemon ownership handoff
  or restart recovery; publish the Git revision and hardware-run output
  before treating jail migration as qualified.
- taritd does not drive it yet.

## Milestone 2: across hosts

- The transport becomes TCP with mutual TLS, authenticated and encrypted. Pages
  can be sent over parallel streams and compressed.
- Disks cannot move by descriptor: the upper is pre-copied the way RAM is,
  driven by its dirty sectors, so the residual at the final stop stays small.
- The address moves with the VM: a routed per-VM address announced from the
  destination, then gratuitous ARP. The source's rules are removed after
  `Running`.
- CPU compatibility: a fleet baseline CPU template instead of host
  pass-through, and a check before the move.
- taritd drives it: a planned ownership handoff in the fleet, fenced by
  incarnation and boot session.
