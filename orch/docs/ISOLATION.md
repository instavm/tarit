# Per-VM isolation and writable disks

Every VM the orchestrator assigns is a genuinely separate microVM (its own KVM
instance, vCPU threads, guest RAM, kernel, vsock and PID) with a **writable,
isolated filesystem**. No user's VM data is ever shared with another VM.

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

Wiring: `tarit-vmm-client::VolumeConfig.overlay`, set per VM in
`taritd`'s `build_vmm_config` under the protected
`<TARIT_SOCKET_DIR>/overlays/<vm-uuid>.cow` directory; removed in `stop_vm`.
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

The launch boundary:

- allocate a unique nonzero UID/GID and a private PID, mount and network
  namespace for every VM;
- create a root-owned, non-writable jail root and bind/pre-open `/dev/kvm`, the
  kernel/initramfs and base disks read-only, with only the VM overlay and
  runtime/snapshot directory writable by the VM identity;
- map the host control socket to an in-jail path and rewrite every Create,
  Restore and snapshot asset path so chroot cannot turn it into a missing or
  host-relative path;
- apply mandatory cgroup v2 CPU, memory, swap, PIDs and I/O limits before guest
  code runs, then verify the child is in the intended cgroup and namespaces;
- retain mount, namespace, pidfd and artifact ownership in the supervisor until
  confirmed process exit, then unmount and remove them in a retryable cleanup
  path.

Partial staging must fail the VM spawn. Falling back to an unjailed process is
never a production recovery path. The privilege-dropped launcher remains in the
host PID and network namespaces only to supervise the namespace child; it holds
no Linux capabilities and does not process guest requests.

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
