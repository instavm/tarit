# Per-VM isolation and writable disks

Every VM the orchestrator assigns is a genuinely separate microVM (its own KVM
instance, vCPU threads, guest RAM, kernel, vsock and PID) with a **writable,
isolated root filesystem**. A fork intentionally inherits the source checkpoint.
Subsequent writes to each VM’s private root overlay are isolated. Attached
persistent volumes have a separate [access and lifecycle policy](SANDBOX-MIGRATION-AND-VOLUMES.md).

## How

A single immutable rootfs image is the shared **base**, opened read-only. Each VM
gets its own **sparse copy-on-write overlay** on top of it (`vmm-core`'s
`blk_backend` CoW: a dirty-bitmap sparse file; writes copy-up into the overlay,
reads hit overlay-or-base). The base file stays byte-for-byte unchanged, so:

- **Isolated:** VM A's writes land in `A`'s overlay only; VM B never sees them,
  and vice-versa. Deleting a VM removes its overlay.
- **Writable by default:** the guest mounts `/` read-write and writes go to the
  overlay. `TARIT_ROOTFS_READONLY=true` instead requests a read-only guest mount
  without changing host-side base isolation.
- **Thin-provisioned / inflatable:** the overlay stores only written sectors, so
  it costs ~0 bytes until filled, up to the base's virtual size. Make the base a
  large sparse ext4 (e.g. 3 GB) to hand every VM a big writable disk for free.

For an unjailed VM, taritd sets `VolumeConfig.overlay` to
`<TARIT_SOCKET_DIR>/overlays/<vm-uuid>.cow`. A jailed VM has an overlay in
its own jail. VM teardown removes the private overlay.
Restore-based warm-pool clones pass the same per-VM path as the VMM
`Restore.overlay` override, so clones restored from one golden snapshot do not
share writable disk state. Jailed restores use a VM-specific in-jail overlay
name, and taritd persists that runtime path so a restored VM can be snapshotted
and restored again without aliasing the source disk.

## Production confinement gate

`TARIT_PRODUCTION=1` fails closed unless the per-VM jail, cgroup, PID namespace,
and process network namespace are enabled together. taritd keeps each TAP,
routing policy, nftables state, and traffic control in the host namespace. It
opens the TAP queue before launch and passes the validated descriptor to the
VMM child after that child enters an otherwise empty network namespace.
Production mode also refuses to start without `TARIT_DENY_EGRESS_CIDRS`, the
operator's list of infrastructure ranges no guest may reach (see
[Network boundary](#network-boundary)).

For cold boot and restore, taritd starts the launcher with an empty environment.
It copies only `RUST_LOG` (env_logger), `VMM_VSOCK_EXEC` (exec transport) and
`VMM_KERNEL_HUGEPAGES` (kernel load tuning) when set. It sets `TMPDIR=/tmp`
inside the jail and supplies `VMM_KVM_FD` and `VMM_TAP_FDS` only for devices
it opened for that VM. Unjailed development VMs use the configured host
`TMPDIR`. Builds with `test-failpoints` also pass the VMM test controls
`TARIT_TEST_UFFD_HANDLER_FAILURE`, `TARIT_TEST_UFFD_MAPPING_EVENT` and
`TARIT_TEST_LIVE_SNAPSHOT_FAIL_PHASE`.

- A Linux pre-exec hook marks every fd above stderr close-on-exec with
  `close_range(CLOSE_RANGE_CLOEXEC)`, then clears that flag for the exact KVM,
  TAP and volume fds. A kernel that cannot apply the sweep fails the launch.
- taritd copies the configured VMM into the root-owned jail, verifies the copy
  against the source SHA-256 through an open descriptor, and grants execute
  permission. The launch executes that copy through the verified jail
  directory descriptor. The source must be a regular executable, or a link
  owned by root to one that only root can write. taritd refuses to start when
  the jail base is on a `noexec` mount. The
  copy has its own inode and stays in place until teardown. Recovery checks that inode,
  including after a host binary upgrade. Older jails without a staged binary
  retain the configured-executable recovery check. Relaunch those VMs to
  apply the new launch controls.
- Path-based security profiles such as AppArmor attach to the path of the
  executed file. A jailed VMM runs `<TARIT_VM_JAIL_BASE>/tarit-<vm id>/vmm`, so
  a profile written for the installed path (for example `/usr/local/bin/vmm`)
  does not apply to it; attach the profile to `<TARIT_VM_JAIL_BASE>/tarit-*/vmm`.
- The VMM unshares its mount, UTS and IPC namespaces, makes mounts recursively
  private, pivots into the jail and detaches the old root. Its separate PID
  and network namespaces and unique UID/GID are required in production.
  The child and waiting launcher have a soft and hard NOFILE ceiling of 4096.
  A lower inherited soft limit is kept, not raised. Each PTY session holds
  about seven descriptors, so a VM can serve several hundred sessions.
- The jail contains staged boot assets and VM-owned runtime and scratch
  directories. Jails share one copy of the kernel, of each disk image and of
  the memory image of each warm-pool golden: taritd keeps it in
  `<TARIT_VM_JAIL_BASE>/.tarit-shared` and hard-links it into the jails. The
  copy belongs to taritd's user with mode 0444, so a VMM can read it but not
  change it. Guests never share memory through it. The VMM reads a golden's
  image into memory of its own, and any image that it may map as guest memory
  is a private copy in the jail. A jailed pool VM therefore holds all the
  memory its golden had touched from the start, while one without a jail shares
  the pages it does not write: plan host memory for that. As without jails,
  reads of a shared disk image come from one host page cache, so their timing
  can tell a guest whether another VM on the host read the same part recently.
  Unused copies are removed after `TARIT_ARTIFACT_GC_MIN_AGE_SECS`. taritd
  pre-opens `/dev/kvm` outside the jail and rewrites the
  control socket, disk, and snapshot paths for the new root. VM processes
  enter the configured cgroup before running guest code.

Partial staging must fail the VM spawn. Falling back to an unjailed process is
never a production recovery path. The privilege-dropped launcher remains in the
host PID and network namespaces only to supervise the namespace child; it holds
no Linux capabilities and does not process guest requests.

## Network boundary

Each networked VM has its own TAP and `/30`; there is no shared guest bridge.
taritd programs every rule below before the TAP is brought up, again on every
recovery while the TAP is quarantined and down, and for every slot reuse. All
rules of a TAP are written in one nft transaction, so a taritd that stops
part way leaves them complete or absent, never partial. None of it is
configurable per VM or per tenant.

**Destinations no guest can reach.** Each TAP's `netdev` ingress chain drops
IPv4 packets addressed to:

- IPv4 link-local `169.254.0.0/16` (instance metadata services);
- Azure WireServer `168.63.129.16`;
- the guest pool `172.16.0.0/16` (every other guest and every other TAP's host
  address; the TAP's own host address stays reachable only for replies to
  connections the host opened);
- every range in `TARIT_DENY_EGRESS_CIDRS`: the worker's own network, peered
  networks, management and storage endpoints.

The ingress hook runs before prerouting, so the drop is decided on the
destination the guest wrote, before routing and before any destination NAT on
the host can replace it. The forward chain then drops the same ranges again on
the destination after any destination NAT, ahead of the egress allowlist, so a
host rule that rewrites an allowed address cannot carry guest traffic into a
denied range. Egress allowlists are evaluated in the forward chain only for
packets that passed both sets of drops: an allowlist entry that
covers a denied range (`0.0.0.0/0` included) is accepted by the API but opens
nothing inside it. Entries entirely inside link-local are still rejected with
`400`; entries inside an operator range are not, so the API does not disclose
the operator's infrastructure ranges.

`TARIT_PRODUCTION=1` refuses to start with an empty
`TARIT_DENY_EGRESS_CIDRS`: the built-in ranges do not cover the worker's own
network, and taritd does not guess it. List at least the worker VNet/subnet and
every network routable from it that guests must not reach. Changing the list
takes effect for running VMs at the next taritd restart, when recovery rebuilds
each TAP's ingress chain and refuses to release a TAP whose chain does not
carry exactly the configured list.

**Traffic toward a guest.** The forward chain forwards to a TAP only replies
in connections the guest opened, whatever the source. It drops packets that
open a connection, packets conntrack classifies as invalid, packets exempted
from connection tracking, and the original direction of any connection someone
else opened, including one established before taritd installed these rules.
Intended ingress does not use forwarding: the share gateway and the restore
connectivity check reach the guest from the host's own sockets, which the
forward chain never sees, and readiness, exec, PTY and the SSH gateway go
through the VMM over vsock. taritd creates no port forwards, and DNAT or routed ingress to a guest
installed by anything else is unsupported and dropped by these rules.

**Egress policy.** An allowlist entry is an IPv4 `CIDR[:port[/tcp|udp]]` or a
host name with an optional port, enforced per TAP and guest source address
with a final drop. taritd resolves host names itself and allows only public
addresses they resolve to; it has no DNS-interception or TLS/SNI policy, so a
name rule matches by address: another site on a shared address is reachable
too, and an address the guest learns before taritd's next refresh is refused
until then ([API.md](API.md#host-names)). A control plane in front of taritd
should pass names through rather than resolve them to CIDRs itself, which would
silently stop matching when the addresses change. No allowlist entry, CIDR or
name, opens the ranges dropped above.

Also enforced per TAP: only ARP and IPv4 frames are accepted (IPv6 and every
other EtherType are dropped), the source address must be the guest's own
(checked in the ingress chain, before the host reassembles IPv4 fragments),
guest traffic may leave only through the detected uplink, and a guest cannot
open a connection to the host.

Rolling back to a taritd release without these rules needs a drained node: an
older binary does not recognize the newer ingress and forward rules and fails
recovery closed instead of adopting them.

## Tenant identity for a fronting service

Assign each customer a distinct taritd tenant. A trusted backend can use one
`service` key and name the authenticated customer's tenant in
`X-Tarit-On-Behalf-Of` on each request. Taritd checks the asserted tenant's
quota and ownership of VMs, snapshots, volumes and shares. The service role
cannot bypass snapshot ownership, supply host paths on create, skip required
image signatures or use admin routes. Admin tenants must be outside the
service namespace. See [Service keys](CONFIGURATION.md#service-keys).

Native shells bypass whatever authorization the platform applies in its own
guest agent, so for service tenants `/v1/execute*`, PTY sessions, SSH key
registration and the SSH gateway are refused unless
`TARIT_SERVICE_SHELL_ACCESS=1`.

A private share proxies to a guest that its customer controls as root. When
the share's owner is in a service namespace or its VM was created through a
service key, it therefore strips the caller's `Authorization` and `Cookie` by
default, and
`TARIT_SHARE_PRIVATE_FORWARD_HEADERS` restricts it to an exact allowlist of
client headers. A platform relaying to its own agent through a share should
build a fresh request carrying only the headers that agent needs.

## Check the VM jail on a host

`orch/tests/e2e_jail_pool.sh` starts a throwaway taritd with VM jails on and
fills a warm pool. It checks that each VMM runs as its own user without
capabilities, that jails share only read-only files that no VMM maps, and that
every VM has its own disk. It then snapshots, rolls back, forks and hibernates
pooled VMs, and kills and restarts taritd under them. Run it as root:

```sh
TARIT_KERNEL=... TARIT_ROOTFS=... orch/tests/e2e_jail_pool.sh
```

## Verified (bare metal, c8i.metal-48xl)

- VM A writes `/iso.txt`; `test -w /` → exit 0 (writable).
- On VM B, `test ! -e /iso.txt` → exit 0 (A's file absent = isolated).
- After B writes its own `/iso.txt`, A still reads its original content
  (exit 0); no cross-VM leakage.
- Base rootfs md5 unchanged; A and B have separate sparse overlays.
- Guest held a 1.8 GB file (disk inflates past the ~1 GB base content).
- pause / resume / snapshot / restore all return success on an overlay VM.

## Restore warm-pool clones

With `restore = true`, the warm-pool replenisher builds one golden snapshot for a
class, then restores each warm clone with `overlay_path_for(<clone-id>)`. The
golden snapshot and shared read-only base remain cached; per-clone overlays are
removed when those VMs are stopped or deleted.

Only the private golden builder may produce a shared snapshot. It starts a fresh
VM from the operator's configured base or an explicitly operator-built image,
before tenant access. Demand can teach the pool a resource shape. A customer
snapshot, attached data volume or peer-localized boot image cannot seed a class.
On upgrade, images already registered by the operator image builder keep
working as bases; images localized from a peer stay unmarked. Configure only
secret-free base disks and prewarm commands.

Customer snapshots, forks, branch restores and attached volumes require the
same tenant on both sides, including for admin callers and forwarded requests.
On restore, taritd waits for the VMM to acknowledge entropy reseeding, a fresh
clone identity and the configured hook policy before exposing the runtime to
exec, PTY, SSH or shares. A restored guest has no egress until then; a wake
gets its saved allowlist back only after repair succeeds. A failed repair, or a
failure to reinstall that allowlist, leaves a hibernated VM available for a
later retry.
