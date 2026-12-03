# Upgrading without losing VMs

Every Tarit VM runs in its own `vmm serve` process. Nothing upgrades that
process in place: it keeps running the binary, device model and guest agent it
started with until the VM ends. An upgrade therefore has two separate parts:

- **Keep running VMs alive** while the software around them is replaced. This
  always works if the processes are left alone. Part 1 covers the VMM on its
  own; part 2 covers taritd.
- **Keep saved VMs usable.** Hibernated VMs, warm pools, golden templates, fork
  sources and user snapshots are files the new binaries must read. Whether they
  can depends on what changed; check it before upgrading.

There is no live migration. A running VM moves to a new VMM binary only by
snapshot and restore, which pauses it for that time and resets its vsock
connections.

## What a release can change

| Change | Running VMs | Snapshots and hibernated VMs |
| --- | --- | --- |
| taritd only | Keep running; taritd re-adopts them when it starts | Unaffected |
| VMM binary, same snapshot ABI and agent transport | Keep running on the old binary until they end; new VMs use the new one | Restore on the new binary |
| Snapshot state ABI, device-model ABI or CPU template | Keep running on the old binary | **Refused by the new binary**: wake or restore them on a node that still runs the old one |
| Guest agent transport | Keep running on the old VMM | **Refused**: the snapshot holds the old agent in RAM; wake it on an old node and capture a new one |
| Downgrade or rollback | See [Rolling back](#rolling-back) | New snapshot formats cannot be read by older binaries |

`CHANGELOG.md` says when a release changes the VMM and guest agent pair or
state an older release cannot read. The commands below check it for the
binaries and files you have.

## Check compatibility first

Two VMM commands answer this without taritd and without touching a VM. Run
them on the host with both binaries present.

```sh
# What each binary reads and writes, and the guest agent it requires.
/usr/local/bin/vmm compat
/opt/tarit-next/vmm compat
```

```json
{"vmm_version":"0.2.0","snapshot_versions_read":[1,2],"snapshot_version_written":2,"state_abi":1,"device_model_abi":2,"architecture":"x86_64","cpu_template":"bare","cpu_template_digest":"sha256:...","agent_transport":2}
```

Snapshots written by the old binary restore on the new one when the new
binary's `snapshot_versions_read` contains the old `snapshot_version_written`
and `state_abi`, `device_model_abi`, `architecture` and `cpu_template_digest`
are equal. Guests restored from RAM keep their agent, so `agent_transport` must
be equal too. `vmm_version` may differ.

To check real files, run the **new** binary's verifier on each full snapshot:

```sh
/opt/tarit-next/vmm snapshot-verify /var/lib/tarit/sockets/snapshots/<file>.snap
```

It checks the header, checksums and compatibility as a restore would, prints
one JSON line, and exits non-zero for a snapshot the new binary would refuse.
It does not check the guest agent in RAM; compare `agent_transport` for that.
A version 1 file written before snapshots carried a compatibility manifest
prints `"compatible":false` and `"legacy_without_manifest":true` and exits
zero: a restore accepts it, but nothing shows its state matches the new VMM.
Treat such snapshots as incompatible, or restore one on a test node first.

## Part 1: the VMM under your own orchestrator

This applies when you start `vmm serve` yourself (see
[vmm/docs/INTEGRATION.md](../vmm/docs/INTEGRATION.md)).

**Keep the old processes running.**

- Install the new binary by rename, never by writing over the old file:
  `install -m 0755 vmm /usr/local/bin/vmm.new && mv -f /usr/local/bin/vmm.new /usr/local/bin/vmm`.
  `make install-vmm` does this. Running processes keep the old inode.
- `vmm serve` stops its VM on SIGTERM or SIGINT. Do not leave VMM processes
  where a restart of your own service signals them: start each in its own
  process group (`setsid` or `setpgid`), outside your service's cgroup, and use
  `KillMode=process` if your service runs under systemd.
- New VMs started after the swap use the new binary. Old ones end on the old
  binary; nothing else is needed for them.

**Move a running VM onto the new binary** (only when compatible):

1. Through the old process's socket, take a full snapshot with disks:
   `{"op":"snapshot","diff":false,"capture_disks":true}`
   (or `vmm --socket <sock> snapshot`). The VM is paused while it is
   written. The reply names the file: `{"status":"snapshot","path":...}`.
2. Check it with the new binary: `vmm snapshot-verify <path>`.
3. Start a `vmm serve` from the new binary and send `restore` with
   `snapshot_path`, the network binding (`net`, required when the VM has a
   NIC) and any inherited volume descriptors (`volumes`).
4. Stop the old process once the restored VM answers.

What carries over: guest RAM, vCPU and device state, and captured disks. What
does not: the TAP device (you pass it again in `restore.net`), and open vsock
streams, which the restored guest sees reset, so in-flight exec and PTY
sessions end and clients reconnect.

**Guest agent changes.** When `agent_transport` changes, rebuild every rootfs
with the new agent and roll the VMM and the agent out together. Snapshots
hold the old agent, so restore them only on the old VMM. The full sequence is
in [vmm/guest/agent/README.md](../vmm/guest/agent/README.md).

## Part 2: taritd

### Settings that keep VMs across restarts

Set these once per node. The production setup in
[PRODUCTION.md](PRODUCTION.md) already does.

- `TARIT_REAP_ON_SHUTDOWN=false`. It is the default with `TARIT_PRODUCTION=1`.
  With `true`, stopping taritd stops every VM on the node.
- Run taritd with the unit in `orch/deploy/systemd/taritd.service`
  (`KillMode=process`), so systemd stops only taritd.
- Set `TARIT_VM_CGROUP_PARENT` (for example `/sys/fs/cgroup/tarit`) so VMMs
  live outside the taritd unit's cgroup.
- Keep `TARIT_SOCKET_DIR`, `TARIT_DB`, `TARIT_NET_STATE` and
  `TARIT_VM_JAIL_BASE` on persistent storage at the same paths. Re-adoption
  reads them.
- Without the VM jail, replace the VMM binary at the same path by rename
  (`make install` does), and do not point `TARIT_VMM_BIN` at a new path or
  flip a symlink to a new version while VMs run. Re-adoption checks that an
  unjailed VMM runs the configured file, or a deleted file at the same path;
  a VMM running a different file is not re-adopted and its VM is marked
  failed. Jailed VMMs (required by `TARIT_PRODUCTION=1`) run a private copy
  in their jail and are not affected.

With reaping off, taritd starts each VMM in its own process group, so a signal
to taritd's group does not reach VMs. On start it re-adopts each VMM it finds, after checking the
process, its socket, its cgroup, its network allocation and that it answers;
the log shows `re-adopted running VM after restart` for each. A VM that fails
those checks is stopped and marked `error`.

Check a node before relying on it:

```sh
sudo systemctl restart taritd
journalctl -u taritd -n 50 | grep re-adopted
taritd vm list
```

### While taritd is down on a node

Its VMs keep running and keep their network, but nothing can reach them
through the API until taritd is back, usually a few seconds: requests
forwarded from other nodes return 503, and requests sent to the node itself
fail to connect. Point the load balancer's health check at `/readyz` so it
stops sending to the node. Other nodes and their VMs are not affected. A
hibernated VM owned by the node can be woken on another node after the node
has missed heartbeats for 15 seconds, if its artifacts have two replicas
(`TARIT_ARTIFACT_MIN_REPLICAS=2`, the production default).

### A. Upgrade taritd in place

For releases whose upgrade notes change only taritd, or change the VMM in a
compatible way. One node at a time:

1. Install the new binaries: `make build` as your user, then `sudo make install`.
2. `sudo systemctl restart taritd`.
3. Confirm it is back and re-adopted its VMs:
   `taritd node ls` shows the node with `LIVE yes`, and the log shows one
   `re-adopted running VM` line per running VM.
4. Move to the next node.

Nodes of the old and new release share PostgreSQL during the rollout: schema
changes are additive and old nodes ignore new columns. Peer requests carry a
protocol version, and nodes refuse a version they do not speak; the upgrade
notes say when that changes, and then the rollout should be quick.

If the VMM binary changed compatibly, running VMs stay on the old binary and
new ones use the new binary. Warm-pool VMs that no request had claimed are
stopped when taritd starts, and the pool refills from the new binary.

This path is tested by `orch/tests/fleet_chaos.py`
(`restart_keeps_vms` with `--upgrade-taritd`).

### B. Upgrade across an incompatible change

For releases that change the snapshot ABI or the guest agent transport. Running
VMs are still safe, but saved VMs from the old release cannot be used by the
new one, and new VMs should not be created on a node that is about to change.
One node at a time:

1. Stop new VMs landing on the node. Its VMs keep running and serving:
   ```sh
   taritd node cordon node-a --reason "upgrade to 0.3.0"
   ```
2. Wait until its VMs have ended. `drain` cordons and waits; it moves nothing:
   ```sh
   taritd node drain node-a --timeout-secs 3600
   ```
   It waits for running and hibernated VMs. A hibernated VM holds the device
   state and guest agent of the pair that captured it, so after an
   incompatible change the new pair refuses to wake it: its user must wake it
   and let it end, or delete it, while the old binaries are still installed.
   Running VMs end when users delete them. A running VM that hibernates
   becomes a hibernated VM on the same node, so it is still waited for.
   `--keep-hibernated` stops waiting for hibernated VMs; use it only when the
   new release can wake them (path A changes).
3. Install the new binaries and the guest images built with the new agent.
   Regenerate warm pools and golden templates from the new pair.
4. Restart taritd and check a cold boot, exec, PTY, snapshot and restore.
5. `taritd node uncordon node-a`.

`taritd node ...` reads `TARIT_DATABASE_URL` and talks to PostgreSQL directly,
so it works from any host with database access and while the node is stopped.
A cordon is stored in the fleet database and survives restarts of the node.

While a node is cordoned, restores, forks and wakes of VMs whose data is on it
still run there, and the autoscaler still counts its free capacity.

### Single node

Path A applies unchanged. For path B, a single node has nowhere else to put
new VMs: stop admitting them at your load balancer, let the VMs end, then
upgrade.

## Rolling back

A rollback is a downgrade, and older binaries may not read state the newer one
wrote (network state v3, newer nftables rules, newer snapshots). Roll back only
a drained node: cordon and drain it, stop taritd once with
`TARIT_REAP_ON_SHUTDOWN=true` so its warm-pool VMs stop too, install the older
binaries, start, uncordon.
Keep the previous binaries until the new release has run for a while.

## Not available yet

- Live migration of a running VM to another node or binary.
- A command that upgrades a whole fleet; each node is upgraded by the steps
  above.
- Cordon state in `GET /v1/cluster`; use `taritd node ls`.
