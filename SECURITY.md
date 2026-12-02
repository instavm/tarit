# Security Policy

Tarit runs untrusted guest workloads inside hardware-virtualized microVMs, and
the host is responsible for containing them. We take security reports seriously.

## Supported versions

Tarit is pre-1.0 and under active development. Security fixes land on the `main`
branch. There is no long-term support branch yet.

## Reporting a vulnerability

Please report vulnerabilities privately. Do not open a public issue, pull
request, or discussion for a security problem.

Use GitHub private vulnerability reporting: open the repository **Security** tab
and choose **Report a vulnerability**. This creates a private advisory visible
only to the maintainers.

Please include:

- the affected component (`vmm/`, `orch/`, or `proto/`, plus the crate and file)
  and the version or commit,
- a description of the issue and its impact,
- reproduction steps or a proof of concept if you have one.

We aim to acknowledge reports promptly and will coordinate a fix and a
disclosure timeline with you.

## Threat model

Tarit has two trust boundaries.

**Guest to host (the VMM, `vmm/`).** The guest is untrusted and assumed hostile.
The boundary is crossed via virtio devices (block, net, vsock, serial), MMIO, and
shared guest memory. KVM provides the CPU and memory boundary. On top of that the
host applies defense in depth, in two tiers:

- Enforced on the standard orchestrated path: restrictive Unix-socket
  permissions with `SO_PEERCRED` checks, fail-closed seccomp on every VMM
  thread, an nftables egress allowlist for VMs that set an egress policy, and
  per-VM cgroup v2 limits when a parent cgroup is configured.

  On the same path `taritd` applies a network boundary to every networked VM,
  independent of the VM's egress policy: each TAP drops traffic to IPv4
  link-local, Azure WireServer, the guest pool and the operator's
  infrastructure ranges (`TARIT_DENY_EGRESS_CIDRS`, mandatory in production
  mode) before routing or destination NAT and again after it, and forwarded
  traffic toward a guest is dropped unless it answers the guest's own
  connection. Egress policy is IPv4 CIDR only; `taritd` has no domain,
  DNS or TLS policy, so a control plane in front of it must reject such
  policies instead of approximating them. Details are in
  [orch/docs/ISOLATION.md](orch/docs/ISOLATION.md#network-boundary).
- Available as an opt-in hardened mode (`vmm serve --jail`): chroot, privilege
  drop to an unprivileged uid/gid, mount namespaces, optional entry into an
  explicit network namespace, and cgroup placement. Without `--netns`, the VMM
  remains in the caller's network namespace. The legacy `--seccomp` flag is
  accepted in jail mode. The built-in filters apply in both modes. This mode fails closed if a
  required confinement step cannot be applied.

The standard `taritd` launch path does not yet stage and start every VMM through
that jail. Production mode therefore remains disabled for hostile multi-tenant
workloads until unique per-VM uid/gid jails, private staged assets, namespaces,
and mandatory resource controls are wired end to end. KVM and the worker-thread
filters are important boundaries, but they are not a categorical guarantee that
a compromised guest cannot affect the host.

The evidence and remaining release blockers are tracked in
[PRODUCTION_READINESS.md](PRODUCTION_READINESS.md).

On Linux, standalone boot, restore and the API server install a process-wide
seccomp baseline before starting VM threads. It permits pthread creation and
limits new sockets to Unix streams and IPv4 datagrams used for TAP queries.
It denies process creation, exec, mount, namespace changes and the
`userfaultfd(2)` syscall. On spawning threads, `clone3` returns `ENOSYS` so
libc uses `clone`, whose flags the filter can inspect.

Each thread then adds a filter for its role. The lifecycle coordinator can
open disks and snapshots and configure KVM. The RPC listener, PTY sessions
and relays, signal waiter, vsock helpers, device workers, IRQ registration,
boot watchdog and page-fault handler have narrower permissions. A vCPU can
issue only the KVM requests used by its run loop and snapshot state capture.
Outside the coordinator and initial setup, path opens (`open`, `openat`,
`openat2`) return `EACCES`. A forbidden syscall terminates the entire VMM.

Lazy restore creates its userfaultfd through `/dev/userfaultfd` on Linux 6.1
or newer. Keep `vm.unprivileged_userfaultfd=0` and restrict device access
to the launcher or VMM service account. A jailed VMM opens the device before
dropping privileges. Authenticated restore fails if the device is unavailable.

Snapshot and migration streams are treated as untrusted input when they can
originate off-node. Raw snapshot restore validates the current CRC-based format,
which detects corruption but is not cryptographic authenticity, and full restore
currently scans the memory payload before arming lazy paging. Production use of
off-node artifacts therefore requires trusted storage or an external
authenticated artifact layer. End-to-end fs-verity sealing, trusted measurement
metadata, and restore propagation are still required before that scan can be
safely skipped. Networked restore is not production-ready until the resumed
guest also rebinds its IP, routes, gateway, and DNS; replacing only the host TAP
is insufficient.

**Client to control plane (the orchestrator, `orch/`).** `taritd` exposes an HTTP
API and drives one VMM per microVM over a Unix-domain socket. It is responsible
for tenant isolation, API-key authentication, per-tenant network and egress
policy, and resource accounting across a fleet.

API keys have three roles. `admin` keys are fully trusted and bypass tenant
ownership on some routes. `user` keys act as their own tenant. `service` keys
let a fronting platform act for one tenant per request, named in
`X-Tarit-On-Behalf-Of`. Such a request gets that tenant's ownership checks and
quota. Taritd refuses a service request that omits the header or needs admin privileges.
Native exec, PTY and SSH are refused for service tenants unless the operator
enables them, and private shares of service tenants strip the caller's
`Authorization` and `Cookie` unless an operator allowlist names them (see
`orch/docs/CONFIGURATION.md`). A service key can still act for every tenant in
its namespace, so keep it, like admin keys, on a private, authenticated path to
the API listener.

Reports about the guest-to-host boundary (seccomp or jailer escapes, egress
bypass, virtio parsing bugs) and cross-tenant isolation failures in the control
plane are the highest priority.
