# Production deployment

This guide sets up a fleet of taritd nodes that share one PostgreSQL database,
run under systemd, and can be restarted and upgraded without stopping VMs
([UPGRADING.md](UPGRADING.md)). For a single development host, use
[orch/docs/QUICKSTART.md](../orch/docs/QUICKSTART.md) instead.

Read [PRODUCTION_READINESS.md](../PRODUCTION_READINESS.md) first. It lists the
open items that stand between this setup and running hostile multi-tenant
code; `TARIT_PRODUCTION=1` enforces the configuration gates but does not close
those items.

## Hosts

Each node needs:

- x86_64 Linux with `/dev/kvm`, cgroup v2, and root for taritd (KVM, TAP
  devices, nftables, cgroups and jails).
- Linux 5.11 or newer. Linux 6.1 or newer with `/dev/userfaultfd` for
  authenticated snapshot restores, which every restore through the API is;
  on older kernels those fail.
- `nft`, `ip` and `conntrack`. `umoci`, `skopeo`, `e2fsck` and `cosign` on
  nodes that build images.
- A persistent local disk for `/var/lib/tarit` (VM sockets, overlays,
  snapshots, jails, images and node state). Size the disk watermarks below
  from it.
- Two or more failure domains (`TARIT_ZONE`) so snapshot artifacts can be
  replicated; see [Fleet behaviour](#fleet-behaviour).

## Build and install

On a build host with the Rust toolchain, as a regular user:

```sh
make build                       # vmm (with KVM), taritd, guest agent
```

On each node:

```sh
sudo make install                # /usr/local/bin/{vmm,taritd}, /usr/local/libexec/tarit/vmm-agent
sudo OUT_DIR=/var/lib/tarit/guest ./scripts/setup-guest.sh   # verified kernel + default rootfs
```

`make install` replaces each binary by rename or unlink, so running VMMs and
a running taritd keep their old executables.

## PostgreSQL

One database holds the fleet state: nodes, VM ownership, snapshot artifact
locations, leases and cordons. Every node connects to it.

- Make it reachable from every node.
- Require TLS. `TARIT_PRODUCTION=1` refuses a `TARIT_DATABASE_URL` without
  `sslmode=require`. A private CA goes in `TARIT_RDS_CA_FILE`.
- taritd creates and migrates its tables on start, so its role needs to be
  able to create tables in its schema.
- Back it up and test restores. Without it, nodes keep their running VMs but
  cannot place, wake, fork or route between nodes.

Each node also keeps local state in SQLite (`TARIT_DB`). Back it up with the
node's disk; it holds the records taritd re-adopts VMs from.

## Peer TLS

Nodes call each other on a dedicated peer listener with mutual TLS.

- Issue one certificate per node from a private CA. Its subject alternative
  name must match the host in that node's `TARIT_RPC_ADDR`, and it must allow
  both server and client authentication: a node presents the same
  certificate when it accepts and when it calls.
- Set `TARIT_PEER_TLS_CERT` (chain), `TARIT_PEER_TLS_KEY` and
  `TARIT_PEER_TLS_CLIENT_CA` (the CA bundle used to verify other nodes, both
  as clients and as servers).
- `TARIT_PEER_LISTEN` binds the peer listener; `TARIT_RPC_ADDR` is the
  `https://` origin other nodes use to reach it.
- `TARIT_PEER_SECRET` is shared by every node. Peer requests carry an HMAC
  over it in addition to TLS.
- Certificate rotation is described in
  [orch/docs/CONFIGURATION.md](../orch/docs/CONFIGURATION.md#one-node-of-a-three-node-cluster-with-postgresql).

Only nodes need to reach the peer port. `/internal/v1/*` is served only on the
peer listener.

## Configuration

Copy [orch/deploy/systemd/taritd.env.example](../orch/deploy/systemd/taritd.env.example)
to `/etc/tarit/taritd.env` (mode 0600, owner root) and fill in each `<...>`.
[orch/docs/CONFIGURATION.md](../orch/docs/CONFIGURATION.md) describes every
setting.

With `TARIT_PRODUCTION=1` taritd refuses to start unless it runs on Linux as
root and has: PostgreSQL with TLS, peer mTLS over HTTPS, networking enabled,
the VM jail with PID and network namespaces and seccomp, a VM cgroup parent
below `/sys/fs/cgroup`, disk-pressure watermarks, a non-empty
`TARIT_DENY_EGRESS_CIDRS`, signed images, and absolute paths to existing VMM,
kernel and rootfs files. The error names the missing setting.

`TARIT_DENY_EGRESS_CIDRS` must list every network guests must never reach: the
nodes' own network, peered networks, the database, metadata and storage
endpoints. See [orch/docs/ISOLATION.md](../orch/docs/ISOLATION.md#network-boundary).

## systemd

```sh
sudo install -m 0644 orch/deploy/systemd/taritd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now taritd
```

The unit creates the VM cgroup parent `/sys/fs/cgroup/tarit` before each
start; if you change `TARIT_VM_CGROUP_PARENT`, change the unit to match, and
change it only while the node runs no VMs. It uses `KillMode=process`, and
production mode defaults `TARIT_REAP_ON_SHUTDOWN` to `false`, so
`systemctl restart taritd` leaves VMs running and taritd re-adopts them when
it starts. The setting is read at start: a taritd started with reaping on
(the default before 0.2.0) still ends its VMs on its next stop, so drain a
node before its first restart into 0.2.0 ([UPGRADING.md](UPGRADING.md)).

taritd logs to the journal (`journalctl -u taritd`). VMM processes inherit its
stdout and stderr, so their output goes to the same journal.

## Load balancer and API keys

- Put a TLS-terminating load balancer in front of every node's
  `TARIT_LISTEN`. Any node accepts create, list, get, delete, snapshot,
  hibernate, wake and fork, and forwards them to the node that owns the VM.
- Exec, files, PTY, idle policy, the checkpoint list, rollback, multi-fork and
  the resolved egress view are served only by the node that runs the VM;
  another node answers `409`. VM responses do not yet say which node that is,
  so with more than one node behind one address these requests fail whenever
  they land elsewhere. Until they are forwarded, give each node its own
  address and keep track of where your VMs run, or run one node per address.
- Health check `GET /health` (process up). `GET /readyz` also checks the local
  store, the admission gate, disk pressure and PostgreSQL, and returns 503
  when one fails; use it to stop sending new work to a node.
- Expose `/v1/*`. `/openapi.yaml` and `/docs` are optional.
- `TARIT_API_KEYS` holds `key:tenant:role[:max_vms]` entries. Keep one admin
  key for operators; `/metrics` (Prometheus) needs an admin key.

## Images

Production creates must name a registered image whose cosign signature was
verified with `TARIT_IMAGE_COSIGN_KEY`. Build and register images on a node
with `taritd image build --oci <ref> --name <name>`; see
[OCI image admission](../orch/docs/OPERATIONS.md#oci-image-admission-and-provenance).
Rebuild images when the guest agent changes (see [UPGRADING.md](UPGRADING.md)).

## Fleet behaviour

- Nodes heartbeat every 5 s. A node silent for 15 s is stale: other nodes stop
  placing VMs on it and may wake its hibernated VMs.
- Waking a hibernated VM on another node needs its snapshot artifacts on that
  node. `TARIT_ARTIFACT_MIN_REPLICAS=2` with
  `TARIT_ARTIFACT_MIN_FAILURE_DOMAINS=2` (the production default) keeps two
  copies in two zones.
- Running VMs do not move. If a node is lost, its running VMs are lost; their
  last snapshots and hibernation artifacts remain.
- [orch/docs/RESILIENCE.md](../orch/docs/RESILIENCE.md) lists the failure
  scenarios that are tested and how to run them.

## Checks after deploying

On each node:

```sh
systemctl status taritd
curl -sf http://<node>:8080/readyz
taritd node ls                     # every node LIVE yes, scheduling enabled
sudo systemctl restart taritd      # with a test VM running: it must still answer afterwards
```

Then create a VM through the load balancer, run a command in it, snapshot it,
hibernate and wake it, and delete it.
