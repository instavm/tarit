# Operations guide

This guide covers building, running, clustering, load balancing, deployment helpers, security, and troubleshooting for `taritd`.

## Requirements

- Linux host with KVM for actually running microVMs.
- Linux 5.11 or newer to launch any VMM: taritd marks inherited descriptors
  close-on-exec with `close_range(CLOSE_RANGE_CLOEXEC)`. Jailed VMMs also call
  `open_tree`, `move_mount` and `pivot_root`, so a syscall filter on the
  service must permit them, and `TARIT_VM_JAIL_BASE` must be on a filesystem
  mounted without `noexec`. Every directory above it must be owned by root
  (or taritd's user) and not writable by other users; sticky directories such
  as `/tmp` are accepted. taritd refuses to start otherwise.
- Linux 6.1 or newer with `/dev/userfaultfd` accessible to the VMM for lazy
  restore. On older kernels authenticated snapshots (every snapshot restore
  through the API) and explicit lazy restores fail; other restores use the
  mapped or eager path.
- Rust stable toolchain.
- The `vmm` binary from this repository’s VMM workspace.
- The release ELF `vmlinux` and optional rootfs image readable by `taritd`.
- `umoci`, `skopeo`, and `e2fsck` on hosts that run `taritd image build`;
  `cosign` is additionally required when provenance verification is configured.
- PostgreSQL for distributed cluster mode.
- `CAP_NET_ADMIN` or root only if `TARIT_ENABLE_NET=true`.

## Build

Build the orchestrator, VMM and guest agent, then stage the guest assets:

```sh
cd /path/to/tarit
make build
sudo make guest
sudo install -d -m 0755 /var/lib/taritd
sudo install -m 0644 guest-assets/vmlinux guest-assets/rootfs.ext4 /var/lib/taritd/
```

`make guest` verifies the pinned release kernel checksum and falls back to the
same checksum-pinned source build if the artifact is unavailable.

## Run one node

```sh
cd /path/to/tarit/orch

export TARIT_API_KEY='replace-with-a-long-random-token'
export TARIT_LISTEN='0.0.0.0:8080'
export TARIT_HOST_ID="$(hostname)"
export TARIT_RPC_ADDR='http://127.0.0.1:8080'
export TARIT_VMM_BIN='/path/to/tarit/vmm/target/release/vmm'
export TARIT_KERNEL='/var/lib/taritd/vmlinux'
export TARIT_ROOTFS='/var/lib/taritd/rootfs.ext4'
export TARIT_SOCKET_DIR="$HOME/.taritd/sockets"
export TARIT_DB="$HOME/.taritd/fleet.db"
export TARIT_IMAGES_DIR="$HOME/.taritd/images"
export RUST_LOG='taritd=info,tower_http=info'

./target/release/taritd
```

Health and API checks:

```sh
curl -sf http://127.0.0.1:8080/health
curl -sf -H "X-API-Key: $TARIT_API_KEY" http://127.0.0.1:8080/v1/cluster
```

## Image registry operations

Build immutable rootfs images from OCI refs on the host that has the VMM binary
and OCI tooling:

```sh
taritd image build --oci node:20-slim --name node20 --size 2048
taritd image ls
```

The build resolves the image digest, injects the guest agent from `TARIT_VMM_AGENT` (default: the agent built or installed with `TARIT_VMM_BIN`) into a
temporary ext4 filesystem and runs `e2fsck -fy`. It installs the file and registers `name:tag`, rootfs path,
size, source ref, and creation time in `TARIT_DB`. Create VMs from a registered
image:

```sh
vm=$(taritd --json vm create --image node20 --vcpus 1 --memory-mib 256 | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
taritd exec "$vm" 'node -v'
```

Remove unused records/files with `taritd image rm node20`. Garbage collection is
age and pattern gated and skips images referenced by active local VMs or
warm-pool classes:

```sh
taritd image gc --older-than-days 7 --dry-run
taritd image gc --older-than-days 30 --pattern 'node:*'
```

`--size` defaults to 1024 MiB and also bounds OCI preprocessing. Tarit verifies
manifest, config, and layer descriptor size and SHA-256, then streams each
supported layer before extraction. It rejects excessive layers, compressed or
expanded bytes, entries, file size, or path length before running the unpacker.
The command exits non-zero and removes its unpublished output and private
workspace. The public VM-create API continues to accept only a successfully
registered `image` name; no partial image becomes API-visible.

## Run a three-node cluster

All nodes share:

```sh
export TARIT_API_KEY='replace-with-a-long-random-token'
export TARIT_PEER_SECRET='replace-with-a-long-random-peer-secret'
export TARIT_DATABASE_URL='postgres://taritd:password@postgres.example:5432/taritd?sslmode=require'
export TARIT_PEER_TLS_CLIENT_CA='/etc/taritd/peer/ca.pem'
export TARIT_VMM_BIN='/opt/taritd/bin/vmm'
export TARIT_KERNEL='/var/lib/taritd/vmlinux'
export TARIT_ROOTFS='/var/lib/taritd/rootfs.ext4'
export TARIT_MAX_VMS='32'
export TARIT_MAX_MEMORY_MIB='65536'
export RUST_LOG='taritd=info,tower_http=info'
```

Peer requests go to a dedicated mutual-TLS listener, `TARIT_PEER_LISTEN`, which
serves only `/internal/v1/*`. `TARIT_RPC_ADDR` is the HTTPS origin other nodes
use to reach it. Every node needs its own certificate and key from a CA in the
shared `TARIT_PEER_TLS_CLIENT_CA` bundle; the certificate's SAN must match its
`TARIT_RPC_ADDR` host, and it needs both the `serverAuth` and `clientAuth`
extended key usages. See [Configuration](CONFIGURATION.md#one-node-of-a-three-node-cluster-with-postgresql)
for certificate rotation. For an isolated development cluster, omit the
`TARIT_PEER_TLS_*` variables, use private `http://` origins and set
`TARIT_ALLOW_INSECURE_PEER_HTTP=1` explicitly.

Each node must differ:

| Node | Required differences |
| --- | --- |
| A | `TARIT_HOST_ID=node-a`, `TARIT_LISTEN=0.0.0.0:8080`, `TARIT_PEER_LISTEN=10.0.1.10:8443`, `TARIT_RPC_ADDR=https://node-a.peer.example.com:8443`, `TARIT_PEER_TLS_CERT=/etc/taritd/peer/node-a.pem`, `TARIT_PEER_TLS_KEY=/etc/taritd/peer/node-a.key`, `TARIT_SOCKET_DIR=$HOME/.taritd/node-a/sockets`, `TARIT_DB=$HOME/.taritd/node-a/fleet.db` |
| B | `TARIT_HOST_ID=node-b`, `TARIT_LISTEN=0.0.0.0:8080`, `TARIT_PEER_LISTEN=10.0.1.11:8443`, `TARIT_RPC_ADDR=https://node-b.peer.example.com:8443`, `TARIT_PEER_TLS_CERT=/etc/taritd/peer/node-b.pem`, `TARIT_PEER_TLS_KEY=/etc/taritd/peer/node-b.key`, `TARIT_SOCKET_DIR=$HOME/.taritd/node-b/sockets`, `TARIT_DB=$HOME/.taritd/node-b/fleet.db` |
| C | `TARIT_HOST_ID=node-c`, `TARIT_LISTEN=0.0.0.0:8080`, `TARIT_PEER_LISTEN=10.0.1.12:8443`, `TARIT_RPC_ADDR=https://node-c.peer.example.com:8443`, `TARIT_PEER_TLS_CERT=/etc/taritd/peer/node-c.pem`, `TARIT_PEER_TLS_KEY=/etc/taritd/peer/node-c.key`, `TARIT_SOCKET_DIR=$HOME/.taritd/node-c/sockets`, `TARIT_DB=$HOME/.taritd/node-c/fleet.db` |

Start `./target/release/taritd` on each node. Within one heartbeat interval, every node should show in:

```sh
curl -sf -H "X-API-Key: $TARIT_API_KEY" http://10.0.1.10:8080/v1/cluster
```

Cluster startup checks:

1. `TARIT_PEER_SECRET` is the same strong value on every node. The process refuses missing or weak values when `TARIT_DATABASE_URL` is set.
2. `TARIT_RPC_ADDR` values reach each node's `TARIT_PEER_LISTEN` from all peers, and each peer certificate matches its `TARIT_RPC_ADDR` host.
3. All nodes can connect to PostgreSQL with the same database URL.
4. Each node has its own socket directory and SQLite DB path.
5. Kernel, rootfs, and VMM binary paths are valid on every node.

### Upgrading from v0.2.0

Stop, upgrade, start. Data volumes now give each disk its own backing file,
which v0.2.0 does not know, so no v0.2.0 process may run against the same
database or the same volume storage as a newer one:

1. Stop `taritd` on every node that shares the database or the volume
   storage, and disable anything that would restart the old binary
   (systemd units, supervisors, autoscaling images).
2. Install the new binary on every node. Any build between v0.2.0 and this
   release counts as an older binary too; replace it as well.
3. Start the nodes. A newer node refuses to start while it sees a healthy
   v0.2.0 node in `fleet_hosts` with a heartbeat in the last 15 seconds, and
   names that node. It checks only at startup: a node started later is not
   seen.

There is no downgrade: once a newer node has run, do not start v0.2.0 against
the same database or volume storage again.

A disk that v0.2.0 left unfinished (`creating` or `error`) is not finished by
the new release: creating it again answers `409` asking you to delete it and
create it again, and leaves its storage untouched. `DELETE /v1/volumes/{id}`
removes it. A disk in `error` may be one whose delete failed; check that you no
longer need its contents before deleting it.

Disks written by v0.2.0 keep their old revision, because v0.2.0 does not advance
a disk's revision when it attaches it writable, and a rollback at that revision
would discard those writes. Re-read each disk's `revision` after the upgrade
completes before using disk rollback; never use a revision read before then.

## Load balancer

Use `/health` for target health checks. It does not require authentication and always returns `{"status":"ok"}` when the HTTP server is alive.

Recommended public routing:

| Path | Exposure |
| --- | --- |
| `/health` | Public or load balancer only. |
| `/v1/*` | Public through TLS and `X-API-Key`. |
| `/metrics` | Monitoring access with an admin API key. |
| `/openapi.yaml`, `/docs` | Optional public exposure. Useful during development, consider restricting in production. |
| `/internal/v1/*` | Private only. Never route from the public listener. |

taritd serves internal routes on its dedicated peer listener. Restrict that listener to fleet peers.

In fleet mode, asynchronous execution records are stored in PostgreSQL, so
`GET /v1/executions/{id}` can be polled through any healthy API node.

## Resource isolation and disk pressure

Set `TARIT_VM_CGROUP_PARENT` to a delegated cgroup v2 subtree to enforce
per-VM CPU, memory, and PID limits. Optional `TARIT_VM_IO_*` limits add
`io.max` entries for each block device backing the rootfs and overlay.
Optional `TARIT_VM_NET_*` limits shape guest ingress and police guest egress on
the VM TAP. taritd reapplies these limits when it adopts a live VMM after
restart.

Configure byte and/or inode high and low watermarks with
`TARIT_DISK_*_WATERMARK`. Above a high watermark, create, restore, snapshot,
and warm refill are blocked. Admission resumes only after usage falls below the
corresponding low watermark. `/v1/warm-pool`, `/v1/cluster`, and `/metrics`
expose the current pressure state and reservations.

Use a dedicated cgroup parent and enable its controllers before starting
taritd:

```sh
mkdir -p /sys/fs/cgroup/tarit
echo '+cpu +memory +pids +io' > /sys/fs/cgroup/cgroup.subtree_control
echo '+cpu +memory +pids +io' > /sys/fs/cgroup/tarit/cgroup.subtree_control
export TARIT_VM_CGROUP_PARENT=/sys/fs/cgroup/tarit
export TARIT_VM_CGROUP_PIDS_MAX=256
```

The second `echo` keeps the controllers on. systemd owns the root group and takes
a controller away again when no unit of its own needs it, unless a group below
uses it. The systemd unit in `orch/deploy/systemd` does all of this.

See [CONFIGURATION.md](CONFIGURATION.md) for the full limit and watermark
reference.

## Warm pool operations

The warm pool is on by default: eight 1 vCPU / 256 MiB VMs on the default
rootfs, refilled by restoring clones of one golden snapshot. Set
`TARIT_WARM_POOL=0` to turn it off. To size or point it elsewhere with
environment overrides:

```sh
export TARIT_WARM_POOL_TARGET=8
export TARIT_CPU_OVERCOMMIT=4.0
export TARIT_WARM_POOL_ROOTFS='/var/lib/taritd/rootfs.ext4'
```

Or use `TARIT_CONFIG`:

```toml
[warm_pool]
enabled = true
cpu_overcommit = 4.0
replenish_concurrency = 4

[[warm_pool.class]]
vcpus = 1
memory_mib = 256
target = 8
restore = true
rootfs = "/var/lib/taritd/rootfs.ext4"
# or use the local image registry:
# image = "node20"
```

Operational behavior:

- Warm VMs reserve scheduler slots, so assigned plus warm VMs do not exceed `TARIT_MAX_VMS`. A create that finds the host full stops an idle warm VM of another class and takes its slot, and refills wait while any create is waiting for capacity.
- Shutdown and user-boot publication share a boot gate. The global order is
  `terminal transition gate` → `boot gate` → `running`/`warm` → `booting`;
  shutdown releases the boot gate before its separate `running` → `warm`
  teardown phase. No synchronous supervisor lock is held across an await.
  Create and restore first establish a boot entry, durable local `Creating`
  record, and (when configured) routable fleet ownership while holding the boot
  gate; only then may scheduler, image, or VMM work start.
- A user lifecycle is explicitly `Creating` → `Publishing` → `Running` or a
  terminal `Stopped`/`Error` transition. Publishing advances fleet ownership,
  SQLite, cache visibility, and supervisor running ownership in order. A failed
  step retains the VMM, network, reservation, and lifecycle state; a later
  stop/delete/stop-all retries convergence before teardown. Terminal records
  retain fleet ownership and capacity until SQLite, fleet clear, cache commit,
  and reservation release each acknowledge.
- Warm handout is possible only when the create request exactly matches a warm class shape and boot config. Egress is not part of the match: a VM whose class has another [egress list](CONFIGURATION.md#egress-of-a-warm-class) than the create asks for has it replaced first.
- If the pool drains, creates cold boot instead of failing.
- Replenishment limits concurrent warm spawns by `replenish_concurrency`; it
  sleeps for 150 ms after an at-capacity attempt, rather than spinning while
  the host is overloaded.
- Set `restore = true` on a warm class to cold-boot one golden VM, snapshot it, and replenish the rest of that shape by restoring clones.

## Networking

By default `TARIT_ENABLE_NET=false` and VMs are created without host networking.

When enabled, `taritd`:

1. Detects the default route interface using `ip route get 8.8.8.8`.
2. Enables IPv4 forwarding with `sysctl -qw net.ipv4.ip_forward=1`.
3. Creates an nftables table `taritd_nat` for per-VM masquerade rules.
4. Allocates one reusable slot per VM from the 172.16.0.0/16 `/30` pool.
5. Creates one tap per VM named `insta<N>` where `N` is the slot.
6. Gives each VM a deterministic private `/30`: host `.1`, guest `.2`.
7. Persists the slot map and each allocation's egress allowlist/default-deny policy in
   version-3 `TARIT_NET_STATE` (default `<TARIT_DB>.net.json`) and recovers both on
   restart. Version-1 state with any live allocation is rejected; only an empty or
   entirely stale version-1 file is safely migrated.
8. Adds a per-slot nftables masquerade rule tagged with an `taritd` comment.
9. Installs per-tap guards before bringing the tap up. The tap's own chain in
   the netdev table `taritd_ingress` drops, before routing or destination NAT,
   every packet addressed to the `172.16.0.0/16` VM pool, IPv4 link-local
   `169.254.0.0/16` (cloud instance metadata), Azure WireServer `168.63.129.16`
   or a range in `TARIT_DENY_EGRESS_CIDRS`, whatever the allowlist; the forward
   chain drops the same ranges again on the destination after any DNAT. The
   forward guards let guest traffic leave only through the detected uplink and
   forward toward the tap only replies in connections the guest opened. See
   [ISOLATION.md](ISOLATION.md#network-boundary). Releases before this table
   gave each TAP a table of its own, `taritd_ingress_<slot>`. A VM that keeps
   its network through the upgrade keeps that table until it ends or its rules
   are rebuilt. An older release that is started again programs its own tables
   and leaves `taritd_ingress` behind, where a chain without its TAP does
   nothing.
10. Appends a Linux `ip=` kernel command-line fragment so the guest configures `eth0`.

Network slot reuse requires `conntrack` from conntrack-tools (1.4.6 or later), with kernel ctnetlink and conntrack-zone support and
`CAP_NET_ADMIN` in taritd's network namespace. On Debian/Ubuntu install the
`conntrack` package alongside `iproute2` and `nftables`. Hosts with leftover
Tarit TAPs also need it at startup with `TARIT_ENABLE_NET=0` so taritd can
recover their network state. For a downgrade, drain the node with the newer
daemon and use a clean host or a consistent, compatible pre-upgrade backup.
Tarit owns its
172.16.0.0/16 pool in that namespace and uses conntrack zone zero; deployments
must not assign Tarit guest traffic to a different conntrack zone.

After containing and deleting a TAP, teardown deletes entries matching that
slot's exact guest IPv4 address in all four original/reply address positions,
across transport protocols, in zone zero. Only then may the persisted slot be
freed. Provisioning repeats this barrier before creating a fresh TAP, covering
state left by older versions and orphaned allocations. No host-wide flush is
used. Missing tools, permissions, unsupported filters, oversized diagnostics or
a five-second per-command timeout fail closed: the TAP stays absent and the
persisted allocation remains reserved. Once the TAP and exact firewall policy
are confirmed absent, the reservation is marked quarantined and runtime cleanup
can complete. Quarantined reservations do not require active masquerade/egress
policy, so a failed create cannot invalidate another tenant's network activation.

A separate persisted cleanup intent owns unfinished TAP or firewall removal.
The lifecycle worker retries one pending slot per scan, round-robin, including
slots whose initial containment failed. Background conntrack commands each have
a 250 ms timeout (at most one second per four-selector attempt). Fix the
prerequisite/error and the worker releases the address after successful cleanup;
do not manually remove its reservation while conntrack cleanup fails. Network
state version 3 preserves this intent across restart and accepts version 2 input.
Older binaries reject version 3; do not downgrade by deleting reservation data.

Live recovered VM flows are preserved. IPv6 is disabled for Tarit TAPs; IPv6
conntrack and other namespaces/zones/guest addresses are not deleted.

To validate the kernel behavior without changing host firewall state, build the
Linux taritd test binary with `cargo test --manifest-path orch/Cargo.toml -p
taritd --no-run`, then run `sudo test/conntrack-reuse-isolated.sh
/absolute/path/to/the/test-binary` from the repository root. The script creates
a private network namespace and runs an ignored test of the production flush
helper against TCP, UDP, ICMP and NAT reply tuples, including repeated cleanup
and preservation of another guest, zone and IPv6 flow. It requires permission
to create a network namespace; no KVM or VM guest is needed.

`sudo test/net-guards-isolated.sh /absolute/path/to/the/test-binary` does the
same for the per-TAP guards: in a private namespace it programs a TAP's ingress
deny rules, forward and input guards, masquerade and a broad egress policy with
the real `nft`, `ip` and `sysctl`, then checks that the kernel lists them back
in the exact form recovery, activation and teardown compare against. Run it on
a worker image before rolling out a taritd or nftables upgrade there: a listing
taritd does not recognize makes recovery fail closed.

Snapshot restore assigns a new host TAP allocation. Before publishing the VM,
taritd sends a typed IPv4 repair request to the guest agent and verifies
host-to-guest reachability. The agent applies and checks the configuration
through the kernel, so minimal OCI images do not need `iproute2` for restore.

`taritd` first loads and validates its configuration; an invalid configuration
stops it before it touches any TAP, so running guests keep the rules the
previous taritd installed, as they do while taritd is stopped. Before opening a
database, resolving images, or looking up VMs, it then enumerates strict
`insta<N>` names with structured `ip -j link` output. If any exist, it first issues a bounded, read-only conntrack query
in the host namespace. Missing conntrack or denied netlink access aborts startup
without changing their networking. Once that dependency check succeeds it lowers
the TAPs. Network-enabled provisioning also requires the same dependency check,
even on a host without existing TAPs. A containment, VM-list, or recovery error is
fatal: no supervisor or HTTP listener is published. Network-disabled startup
is allowed only when that preflight found no Tarit TAP. Networkless live VMs
can still be adopted from local durable state. It then reconciles the persisted
map with live local VM records, validates the
required nft base-chain hooks, and atomically inserts top-of-chain forward and
input drop quarantines for every recovered TAP. It removes Tarit-owned stale
policy for all their slots and programs and verifies every netdev IPv4/ARP and
denied-destination rule (the built-in ranges plus the current
`TARIT_DENY_EGRESS_CIDRS`), source, VM-pool lateral, link-local, uplink,
inbound, host-input, masquerade, and persisted egress policy while all TAPs
remain contained.

`taritd_nat` forward and input chains are closed Tarit ownership domains:
every rule relevant to a recovered TAP must have a recognized Tarit comment and
the exact managed rule shape. Operator or ambiguous rules are preserved but
make recovery fail closed; no TAP is activated behind an earlier ambiguous
accept. The completed allocator state is persisted before quarantines release
using a mode-0600 temp file, write/flush/file sync, atomic rename, and parent
directory sync.
Live egress updates durably persist the policy first. One nft transaction then
installs a top-of-chain quarantine and replaces all egress rules, `taritd`
verifies the effective stateful-return, allow, and final default-deny ordering,
and only then releases the quarantine. The VM's traffic is held for those three
steps. Updates that arrive together share them. An update that cannot be
persisted changes nothing and the VM keeps its previous policy; any later
failure takes the TAP down until an update succeeds.

An egress update reaches the host rules and the saved network state before it is
committed to the database. The database decides after a restart: once it is
open, startup contains each live VM whose saved allowlist, host names or
`allow_existing` are not the committed ones, and recovery programs the committed
policy before that VM's traffic is released. VMs whose saved policy matches are
not touched. Host names in a policy installed this way allow nothing until they
are resolved again, which starts as soon as `taritd` serves.

State saved by v0.2.2 or earlier does not say which host names its addresses
came from. On the first start after an upgrade such a VM is left alone if its
saved rules contain every committed address rule, and any other is one public
address on a port one of its names uses. The names are resolved as soon as
`taritd` serves, and rules that do not match them are replaced then.

A committed policy that cannot be read, or has an invalid rule, does not stop
startup. That VM alone gets no egress, and an error in the log names it. It
stays listed, can be deleted, and is repaired by setting a policy with
`PUT /v1/vms/{id}/egress-policy`. An unreadable policy reads as an empty
allowlist at its stored revision; one with an invalid rule is returned as stored,
so that the rule can be found.

A containment or reconciliation failure cleans partial policy and keeps every
TAP down or quarantined. If quarantine installation fails, `taritd` also
best-effort lowers/deletes every strict Tarit TAP and disables IPv4 and IPv6
forwarding before returning an aggregated fatal error. If link deletion and
both forwarding disables all fail, no stronger in-process kernel invariant can
be guaranteed; `taritd` remains unavailable and reports every failed
containment action rather than claiming containment. Stop/delete teardown is
retryable and fails the operation if the strict TAP cannot be contained and
deleted, exact policy cleanup fails, or durable slot release is ambiguous.
Tarit retains the allocation and policy for retry; operators must resolve the
reported containment error before treating the VM or its network capacity as
stopped/freed. After a post-rename state-directory sync failure, the running
process refuses further provisioning until it is restarted and the persisted
state is inspected/reconciled.

Malformed or ambiguous `TARIT_NET_STATE` (an out-of-range slot, mismatched
slot/TAP identity, duplicate slot, duplicate VM ID, or nil VM owner) is never
pruned or rewritten. Startup first contains every strict Tarit TAP, then fails
before nft recovery or slot release. Preserve the state file and resolve the
duplicate/corrupt ownership with manual host inspection; do not reuse or delete
the affected slot until its TAP is confirmed absent and its exact managed policy
has been cleaned.

Requirements:

- Linux `ip`, `nft`, and `sysctl` commands available.
- Run as root or grant enough capabilities for tap and nftables changes.
- Ensure host firewall policy allows intended forwarding.

## Rootfs mode

Every rootfs base is opened immutably and attached through a private per-VM CoW overlay, so guests never share writable filesystem state. `TARIT_ROOTFS_READONLY=true` additionally requests read-only guest mount semantics by rewriting the common `root=/dev/vda rw` fragment to `root=/dev/vda ro`.

For an ext4 root image, `taritd` adds `rootflags=noinit_itable` after
`root=/dev/vda` when the VM boots, unless the command line already has
`rootflags=`. The guest kernel would otherwise zero the inode tables that `mkfs`
left uninitialized, in the overlay of every VM and clone. ext4 initializes a
table itself when it first uses it.

## PostgreSQL and RDS

The fleet store creates tables automatically. For AWS RDS, `deploy/provision-rds.sh` provisions an isolated PostgreSQL 16 `db.t4g.micro`, writes credentials to `$HOME/.taritd/cp-rds.env`, downloads the RDS global CA bundle, and sets:

```sh
export TARIT_DATABASE_URL='postgres://...?...sslmode=require'
export TARIT_RDS_CA_FILE="$HOME/.taritd/rds-global-bundle.pem"
```

`TARIT_RDS_CA_FILE` is loaded in addition to webpki and native roots.

## Deploy scripts

For the strict jailed launch path, enable both
`TARIT_VM_JAIL_PID_NAMESPACE=1` and
`TARIT_VM_JAIL_NETWORK_NAMESPACE=1`. The supervised host PID is a minimal
privilege-dropped launcher; its child is PID 1 inside the VM's PID namespace.
The VMM process network namespace is empty. taritd keeps the TAP and host
routing policy in the host namespace and transfers an already-open TAP queue
descriptor to the VMM before it enters confinement.

| Script | Purpose | Important inputs |
| --- | --- | --- |
| `deploy/c8i-deploy.sh` | Rsync this repo to an EC2 c8i host, build `taritd`, build or reuse `vmm`, start network-enabled `taritd` as root, and run `tests/e2e_c8i.sh`. | `C8I_HOST`, a 32-character `TARIT_API_KEY`, `TARIT_KERNEL`, and `TARIT_ROOTFS` are required. The host must be in `C8I_KNOWN_HOSTS`. It binds to `127.0.0.1:8080` unless `TARIT_LISTEN` is set. |
| `deploy/provision-rds.sh` | Create a new RDS PostgreSQL fleet store and credentials env file. | `AWS_REGION`, `TARIT_CP_VPC_ID`, `TARIT_CP_C8I_SG`, `TARIT_CP_DB_PASSWORD`. |
| `deploy/open-api-port.sh` | Open TCP API port on the configured EC2 security group. | `C8I_SG`, `TARIT_PORT`, `TARIT_PUBLIC_CIDR`, `AWS_REGION`. |

The c8i rootfs must contain `curl`; `make guest` includes it. The deploy script
records the remote daemon PID in `~/.taritd/taritd.pid` and verifies the process
identity before stopping a prior run.

## Continuous lifecycle qualification

`tests/continuous_mixed_oci_soak.sh` runs one bounded epoch at a time while
keeping three guest workloads active. It rotates entries from a case file with
the format `name|kernel|rootfs`, writes per-operation JSONL logs, and checks a
configurable free-space floor. Each guest keeps a background writer active
while the driver performs live forks, snapshot/restore, hibernate and ingress
wake, pause/resume, balloon changes, mutations, and concurrent work across all
anchors. It also issues four concurrent execute requests to one VM immediately
after pause/resume. Each request verifies a distinct guest-side token before the
driver rechecks the long-lived workload, detecting cross-transport command
interleaving, duplicate execution, stale completion, and response loss. The
status and terminal records include per-action counts and p50, p95, p99, and
maximum latency. Fork records additionally retain phase distributions, live
pre-copy rounds, copied and residual dirty pages, downtime, convergence reason,
and local versus cross-node path counts. Retained snapshots are bounded per
epoch; live fork artifacts are deleted with their transient children.

Update [production readiness](../../PRODUCTION_READINESS.md) when a release gate changes and the [failure audit](../../docs/LIVE_FORK_KNOWN_FAILURE_AUDIT.md) when a failure is confirmed or resolved. Keep traces with the run logs.

For focused reproduction, pass `--actions` through
`TARIT_LIFECYCLE_DRIVER_ARGS`. Supported comma-separated actions are `assert`,
`mutate`, `fork`, `hibernate`, `pause`, `balloon`, `guest-work`,
`contended-exec`, and `snapshot`. The required baseline fork, snapshot, and
concurrency checks still run before the selected loop. For example,
`--actions hibernate` repeatedly exercises scale-to-zero and execute-triggered
resume without removing the baseline lifecycle checks.

Without `--duration-seconds`, the lifecycle driver runs exactly `--steps`
randomized actions for every value in `--seeds`. Duration mode is intended for
continuous qualification and requires one explicit seed so a failure remains
reproducible.

When `TARIT_CONTINUOUS_EPOCH_HIBERNATE_MIN_SECONDS` is nonzero, each epoch also
creates a fourth logical VM, arms monotonic and realtime timers, and hibernates
it while the three resident anchors continue working. At epoch completion,
concurrent execute requests must single-flight its restore. The driver verifies
the minimum zero-VMM hold, host-relative realtime repair, paused monotonic time,
timer delivery, clone identity and session rotation, database state, artifact
ownership, and capacity cleanup. The checked-in systemd unit requires at least a
one-hour hold; its six-hour workload epoch normally yields a hold longer than
six hours.
`tests/tarit-continuous-soak.service` is the systemd unit for the continuous runner. It archives a
failed epoch and restarts after 30 seconds so an isolated failure does not stop
subsequent qualification. Repeated failures remain visible in
`failures/index.jsonl`; they are not treated as passing epochs.

After each configured number of epochs, the supervisor runs independent
qualification gates against the same OCI and kernel case. The runtime-crash
gate kills and re-adopts active VMMs. The ingress gate verifies live fork,
true scale-to-zero, and single-flight wake through execute, PTY, SSH, and HTTP
share traffic. The volume gate alternates local block and NFS 4.1-backed block
storage, writes and flushes a filesystem in the guest, hibernates to zero VMM
processes, wakes through HTTP, and verifies the durable attachment. Set
`TARIT_CONTINUOUS_CHAOS_EVERY_EPOCHS`,
`TARIT_CONTINUOUS_INGRESS_EVERY_EPOCHS`, or
`TARIT_CONTINUOUS_VOLUME_EVERY_EPOCHS` to `0` to disable a gate or to a larger
integer to reduce its frequency. Successful auxiliary runs are recorded in
`qualification.jsonl`; their complete logs use the same 14-day bounded
retention as epoch logs.

Required environment entries are `TARIT_CONTINUOUS_CASES_FILE`,
`TARITD_BIN`, `TARIT_VMM_BIN`, and `TARIT_TEST_GUEST_AGENT_BIN`. The case file
and environment file belong under `/etc/tarit` with mode `0600`. The
`current.jsonl` symlink follows the active or most recently failed epoch;
`epochs.jsonl` records completed epochs. Failure bundles and their index are
stored under `/t/tarit-continuous-soak/failures`.

```sh
sudo systemctl status tarit-continuous-soak
sudo journalctl -u tarit-continuous-soak -n 100 --no-pager
sudo systemctl stop tarit-continuous-soak
```

Manual KVM gates use the same global lock. Stop the service before running a
manual gate rather than bypassing the lock.

## Benchmarks

`tarit-bench` exercises create, execute, poll, and delete flows and writes reports under `./bench-results` by default.

Key options:

```sh
cargo run --release -p tarit-bench -- all \
  --url http://127.0.0.1:8080 \
  --api-key "$TARIT_API_KEY" \
  --iterations 100 \
  --concurrency 100 \
  --command 'node -v' \
  --memory-mib 256 \
  --vcpus 1
```

Modes are `sequential`, `staggered`, `burst`, or `all`.

## Security checklist

- Use a long random `TARIT_API_KEY`.
- Use a long random `TARIT_PEER_SECRET` for peers and rotate it with a coordinated restart.
- Do not expose `/internal/v1/*` publicly.
- Use TLS for public clients, usually at the load balancer.
- Peer requests use a replay-protected HMAC; the shared key is never transmitted.
- Fleet peers use a dedicated listener, mTLS by default, and host-session fencing. Keep the peer listener private.
- Keep `TARIT_RPC_ADDR` values private and stable.
- Use PostgreSQL TLS and CA validation where available.
- Restrict VMM, kernel, rootfs, socket, and SQLite paths to trusted local directories.
- If `TARIT_ENABLE_NET=true`, audit nftables and host forwarding policy.
- Keep base images immutable; taritd always places guest writes in a private per-VM CoW overlay.

## Troubleshooting

| Symptom | Likely cause | What to check |
| --- | --- | --- |
| Startup fails with `configure at least one API key ...` | No API key configured. | Set `TARIT_API_KEY`, `TARIT_API_KEYS`, or `[api_keys]` in `TARIT_CONFIG`. |
| Startup fails with `fleet mode requires a dedicated TARIT_PEER_LISTEN` or `fleet peer RPC requires mutual TLS ...` | Cluster mode without a peer listener or without the three `TARIT_PEER_TLS_*` variables. | Set `TARIT_PEER_LISTEN` and the peer TLS certificate, key and CA bundle, or `TARIT_ALLOW_INSECURE_PEER_HTTP=1` on an isolated development network. |
| Startup fails with peer secret error | Cluster mode without a strong `TARIT_PEER_SECRET`, or an explicit secret shorter than 32 characters. | Set a strong `TARIT_PEER_SECRET` on every node. |
| `401 unauthorized` on `/v1/*` | Missing or wrong `X-API-Key`. | Check client header and environment value. |
| `401` on `/internal/v1/*` | The request HMAC does not verify, or the client certificate does not match the one the source node registered. | Ensure all nodes share the same `TARIT_PEER_SECRET` and CA bundle, and restart a node after replacing its certificate. |
| Create returns 429 | All visible nodes are full for the admission window. Response carries `Retry-After`. | Check `/v1/cluster`, `TARIT_MAX_VMS`, max vCPUs, max memory, and stale heartbeats. |
| Create returns 409 | A VM with the same explicit `id` already exists in the fleet. | Use a fresh id or look up the existing VM. |
| Peer placement never happens | No PostgreSQL fleet or no healthy peers. | Check `TARIT_DATABASE_URL`, heartbeats, `rpc_addr`, and peer reachability. |
| A node shows `up: false` | Heartbeat older than about 15 seconds or unhealthy row. | Check node process, PostgreSQL connectivity, and clock skew. |
| Owner operations fail with peer HTTP errors | `fleet_vms` points to a host that is down or unreachable. | Check owner `rpc_addr`, firewalls, and node status. |
| Restore fails on another node | Snapshot owner or locator unavailable. | Use the returned `snapshot_id` and check the holding node and fleet registry. |
| Execution polling returns 404 | Unknown or expired execution ID. | Check the ID returned on submission and the configured execution retention. |
| `spawn vmm` fails | Wrong `TARIT_VMM_BIN` or missing execute bit. | Verify path and permissions. |
| `wait for socket` times out | VMM child failed to create UDS. | Check VMM logs, kernel/rootfs paths, and KVM availability. |
| Network provisioning fails | Missing privileges or `ip`/`nft`. | Run with required capabilities and verify host networking tools. |
## OCI image admission and provenance

`taritd image build` resolves a registry tag once with `skopeo inspect`, verifies
the resulting digest reference with `cosign verify` when a trusted key is
configured, and passes only that immutable digest reference to the OCI pull.
The image row records the registry manifest, generated ext4, injected agent,
and provenance-key SHA-256 digests. VM admission rehashes the rootfs and rejects
legacy, truncated, substituted, tag-only, or policy-mismatched records before
the VMM starts.

Production nodes must set both `TARIT_IMAGE_REQUIRE_SIGNATURE=1` and
`TARIT_IMAGE_COSIGN_KEY=/absolute/path/to/cosign.pub`. Rotate policy by admitting
the desired images with the new key before removing the old policy. Restoring
the prior trusted key permits rollback to a previously admitted digest; Tarit
never resolves its old mutable tag again.

Use `taritd image verify NAME[:TAG]` during rollout and rollback to rehash the
published ext4 and confirm that the record was admitted by the currently
trusted provenance key before directing tenant traffic to it.
