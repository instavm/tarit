# taritd configuration reference

`taritd` loads daemon configuration from environment variables when `Config::from_env()` runs at server startup. `TARIT_CONFIG` is an optional TOML file for API keys and warm-pool policy; autoscaling is configured with environment variables. Single-host mode is selected when `TARIT_DATABASE_URL` is unset. Cluster mode is selected when `TARIT_DATABASE_URL` is set and `TARIT_PEER_SECRET` is a strong shared secret on every node.

## Required vs optional

At least one API key is required. Configure it with `TARIT_API_KEY`, `TARIT_API_KEYS`, or `[api_keys]` in `TARIT_CONFIG`. Fleet mode also needs a shared HMAC key and a dedicated peer listener. Configure a reachable HTTPS origin and peer certificates for the default mTLS transport. The VMM binary, kernel and rootfs must be readable at their configured paths.

Boolean environment variables accept `1`, `true`, `yes`, or `on` for true and `0`, `false`, `no`, or `off` for false. Invalid booleans fail startup.

## Core / identity

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `TARIT_API_KEY` | string | unset | Single public API key. When set, it adds tenant `default`, role `admin`, and unlimited VM quota (`max_vms = 0`). Empty values are rejected. |
| `TARIT_API_KEYS` | comma-separated string | unset | Multi-key config. Format is `key:tenant:role[:max_vms]`. `role` is `admin`, `user` or `service` (see [Service keys](#service-keys)). Omitted or `0` `max_vms` means unlimited. Entries are added to any TOML keys. |
| `TARIT_SERVICE_SHELL_ACCESS` | bool | `false` | Enable native exec, PTY, SSH key registration and SSH gateway access for service tenants. Defaults to off in every mode, including production. See [Service keys](#service-keys). |
| `TARIT_LISTEN` | socket address | `0.0.0.0:8080` | HTTP bind address for the public API. Peer routes (`/internal/v1/*`) are served only on `TARIT_PEER_LISTEN`. Invalid socket addresses are rejected. |
| `TARIT_HOST_ID` | string | output of `hostname`, else `localhost` | Stable node identity used in local records and fleet ownership. |
| `TARIT_RPC_ADDR` | string | `http://{listen.ip()}:{listen.port()}` | HTTP(S) origin advertised to peers. In cluster mode, set this to the address other nodes use to reach this node's `TARIT_PEER_LISTEN`; HTTPS is required unless insecure peer HTTP is explicitly enabled for development. |
| `TARIT_VMM_BIN` | path | `vmm` (looked up on `PATH`) | Path to the rust-vmm based `vmm` binary. `~/` is expanded. |
| `TARIT_VMM_AGENT` | path | first that exists: `guest/agent/vmm-agent` in the source tree of `TARIT_VMM_BIN`, `<prefix>/libexec/tarit/vmm-agent` next to it, `/usr/local/libexec/tarit/vmm-agent`, `/usr/libexec/tarit/vmm-agent` | Guest agent that `taritd image build` injects into new images. `~/` is expanded. |
| `TARIT_KERNEL` | path | `/tmp/vmlinux.microvm` | Default guest kernel path used when a create request omits `kernel_path`. `make guest` writes the release kernel to `guest-assets/vmlinux`. `~/` is expanded. |
| `TARIT_ROOTFS` | path | `/tmp/debian-rootfs.ext4` | Default rootfs path used when a create request omits `rootfs_path`. `~/` is expanded. |
| `TARIT_ROOTFS_READONLY` | bool | `false` | Request read-only guest mount semantics (`ro` kernel cmdline). The host base is always immutable and every VM gets a private CoW overlay. The guest agent then mounts a file from `/run` over `/etc/resolv.conf` to set `TARIT_GUEST_DNS`; an image without that file gets no resolver. |
| `TARIT_SOCKET_DIR` | path | `~/.taritd/sockets` | Directory for per-VM VMM Unix domain sockets. `~/` is expanded. A Unix socket address holds about 100 bytes, so taritd refuses to start when this path is too long for `<dir>/<vm id>.sock`. |
| `TARIT_DB` | path | `~/.taritd/fleet.db` | Node-local SQLite database path. `~/` is expanded. |
| `TARIT_KEEP_VERIFIED_FILES` | bool | `true` | Remember, in `<TARIT_DB>.verified.json`, which images, kernels and snapshot disks were read and verified, so that a restart of taritd does not read them all again. An entry counts only for the same file (device, inode, size, mtime, ctime) and the same boot of the machine. The record must be a regular file with mode `0600`, owned by the user taritd runs as, in a folder nobody else can write; otherwise it is ignored and the files are read. It needs no backup. |
| `TARIT_DIGEST_PREWARM_MAX_WAIT_SECS` | u64 | `600` | After it starts, taritd reads the images it does not remember in the background. It pauses while a VM is started, woken or put to sleep, for up to this long in all. `0` never pauses. |
| `TARIT_IMAGES_DIR` | path | `~/.taritd/images` | Directory for registered rootfs images. `~/` is expanded. |
| `TARIT_CONFIG` | path | `~/.taritd/config.toml` | Optional TOML config file. Missing file is allowed. The default path expands `~/`; a path supplied in `TARIT_CONFIG` is used as given. |

### Memory allocator

The released `taritd` (static musl binary) uses jemalloc for its Rust code, with
`narenas:4,dirty_decay_ms:1000,muzzy_decay_ms:0`: few arenas, and freed memory
goes back to the system after about a second. There is no background thread, so
memory is only given back while taritd allocates or frees, and an idle taritd can
keep some of it. SQLite and the other C libraries keep musl's allocator, and a
`taritd` built for glibc keeps glibc's.

To change a setting, set `_RJEM_MALLOC_CONF` in taritd's environment, for example
`_RJEM_MALLOC_CONF=narenas:8`. It takes jemalloc's
[options](https://jemalloc.net/jemalloc.3.html#tuning) and overrides only those it
names. An option that is not valid is reported on stderr and ignored. To see the
settings in effect, run `_RJEM_MALLOC_CONF=stats_print:true taritd --version`.

### Service keys

A `service` key lets one trusted backend, such as a platform that keeps its own
customer accounts, act for many tenants without holding an admin key. The key's
`tenant` field is a namespace, for example `svc`. Every request made with the
key must carry exactly one `X-Tarit-On-Behalf-Of: <namespace>.<name>` header,
for example `X-Tarit-On-Behalf-Of: svc.acct-42`. Use the full tenant ID
as the owner for VMs, snapshots, volumes, shares, execution results and keys.

- A missing or out-of-namespace assertion returns `403`. A malformed or
  repeated service assertion, or one longer than 256 bytes, returns `400`.
  Direct keys ignore the assertion header.
- The tenant's direct keys and service requests share VM counts and the same
  API rate and concurrency budget. Delegation uses the tightest `max_vms` of
  the tenant's user keys. For a tenant without a direct key, the service key's
  `max_vms` applies separately to that tenant.
- Service requests require owner equality on snapshot restore, follow normal
  tenant image and host-path admission, and receive `403` on admin routes.
  Usage and audit filtering uses a distinct `service:<key id>/<tenant>` ID.
- Native exec, PTY and SSH key registration require
  `TARIT_SERVICE_SHELL_ACCESS=1` for service requests. The SSH listener
  applies this switch to every owner inside the service namespace, including
  previously registered SSH keys, except that a tenant with its own `user` key
  keeps SSH to VMs that no service request created (that key can already
  exec on them). VMs attributed to a service key retain this protection after
  key removal.
- User keys may name tenants inside the namespace. Admin tenants must stay
  outside it. The bare namespace is reserved and service namespaces cannot nest.
- Upgrade all fleet members before enabling service keys. Configure the
  namespace and shell policy consistently across management and peer listeners.

Bind `TARIT_LISTEN` to a private address behind authenticated TLS termination.
Restrict ingress to the trusted backend, and restrict the separate peer
listener to fleet members. The backend can act for every tenant in its
namespace and must derive the tenant ID from its own authenticated customer.

## Cluster and durability

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `TARIT_DATABASE_URL` | string | unset | PostgreSQL fleet registry URL. Empty string is treated as unset. Setting this enables distributed fleet behavior. `TARIT_PRODUCTION=1` requires `sslmode=require` unless every host is a Unix socket, because the default `sslmode=prefer` silently falls back to plaintext. |
| `TARIT_PEER_SECRET` | string | random local-only value | Key for short-lived, source/target-bound peer request HMACs. It is never sent on the wire. Explicit values must be at least 32 characters and cannot be `dev-peer-secret`; cluster mode requires this variable. |
| `TARIT_PEER_LISTEN` | socket address | unset | Dedicated listener for peer routes (`/internal/v1/*`). Required in cluster mode. It serves mutual TLS when the three `TARIT_PEER_TLS_*` variables are set, and plain HTTP only with `TARIT_ALLOW_INSECURE_PEER_HTTP=1`. |
| `TARIT_PEER_TLS_CERT` | path | unset | PEM certificate chain this node presents on the peer listener and as a client to other nodes. Its SAN must match the `TARIT_RPC_ADDR` host, and it needs both the `serverAuth` and `clientAuth` extended key usages. |
| `TARIT_PEER_TLS_KEY` | path | unset | PEM private key for `TARIT_PEER_TLS_CERT`. Must be a regular file, not a symbolic link, with no group or other permissions. |
| `TARIT_PEER_TLS_CLIENT_CA` | path | unset | PEM CA bundle trusted for peer certificates in both directions: client certificates on this node's listener, and server certificates of the nodes it calls. The three `TARIT_PEER_TLS_*` variables must be set together. Cluster mode requires them unless `TARIT_ALLOW_INSECURE_PEER_HTTP=1`; `TARIT_PRODUCTION=1` always requires them. |
| `TARIT_ALLOW_INSECURE_PEER_HTTP` | bool | `false` | Permit `http://` peer origins and a plain HTTP peer listener in cluster mode, without mutual TLS. Use only on an isolated development network; production mode forbids it, and it cannot be combined with the `TARIT_PEER_TLS_*` variables. When set, `TARIT_PEER_LISTEN` and an IP-literal `TARIT_RPC_ADDR` must be loopback or private (RFC 1918 / IPv6 unique-local `fc00::/7`; wildcard binds are refused), and startup logs a loud `INSECURE` warning. |
| `TARIT_PRODUCTION` | bool | `false` | Enforce the strict production configuration gates, including per-VM PID and network namespaces. This does not by itself satisfy every release gate in `PRODUCTION_READINESS.md`. |
| `TARIT_IMAGE_REQUIRE_SIGNATURE` | bool | `false` | Require registered OCI images to have been verified with the currently configured cosign public key. `TARIT_PRODUCTION=1` requires this setting. Non-admin production creates must name a registered image and cannot fall back to the raw node default rootfs. |
| `TARIT_IMAGE_COSIGN_KEY` | path | unset | Trusted cosign public key used at image admission. The key is hashed into the immutable image record; rotating the configured key fences images admitted by the old policy until they are explicitly readmitted or the old key is restored. |
| `TARIT_REAP_ON_SHUTDOWN` | bool | `false` with `TARIT_PRODUCTION=1`, else `true` | On SIGTERM or SIGINT, stop local `vmm serve` children after HTTP drain. When `false`, VMs keep running while taritd is stopped and are re-adopted when it starts; this is how a restart or upgrade keeps VMs (see `docs/UPGRADING.md`). Read at start: a taritd started with `true` (the default in every mode before 0.2.0) still stops its VMs on its next stop. |
| `TARIT_READOPT_MAX_WAIT_SECS` | u64 | unset | How long a start waits, at most 600, for running VMs to answer, for example during a snapshot of their memory, before it takes them over. It ends as soon as each has answered. taritd serves nothing meanwhile, `/health` included. The takeover itself does not change: it still asks the VMs one after another, and stops one that does not answer within 30 seconds. See [UPGRADING.md](../../docs/UPGRADING.md). |
| `TARIT_RDS_CA_FILE` | path | unset | Extra CA bundle for PostgreSQL TLS. This is read by the fleet connector, not by `Config::from_env()`. Empty string is ignored. |
| `TARIT_ARTIFACT_MIN_REPLICAS` | positive u64 | `1` development, `2` production | Minimum verified available physical copies before a fleet artifact is `ready`. PostgreSQL recomputes existing rows at startup; callers cannot self-declare readiness. |
| `TARIT_ARTIFACT_MIN_FAILURE_DOMAINS` | positive u64 | `1` development, `2` production | Minimum distinct replica failure-domain labels required for readiness. Must not exceed `TARIT_ARTIFACT_MIN_REPLICAS`. |

`TARIT_RPC_ADDR` is listed in Core / identity because it is always present. In cluster mode it should be a stable private URL reachable by every peer.

### Shared block volumes

Set `TARIT_SHARED_BLOCK_PROVIDER=nfs_v4_1_block` with
`TARIT_SHARED_BLOCK_ENDPOINT`, `TARIT_SHARED_BLOCK_EXPORT` and an absolute
`TARIT_SHARED_BLOCK_MOUNT_ROOT`. `TARIT_SHARED_BLOCK_SECURITY` defaults to
`sys` in development. Production requires `krb5p`. The per-volume size limit
(`TARIT_SHARED_BLOCK_MAX_BYTES`) defaults to 1 TiB and the operation timeout
(`TARIT_SHARED_BLOCK_TIMEOUT_MS`) to 20,000 ms. [Volume providers](SANDBOX-MIGRATION-AND-VOLUMES.md)

## Capacity and admission limits

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `TARIT_MAX_VMS` | usize | the vCPU ceiling, at least `32` | Maximum concurrent local VM slots, including warm VMs. Every VM takes at least one vCPU, so the default is the effective `TARIT_MAX_VCPUS`. |
| `TARIT_MAX_VCPUS` | u64 | `ceil(available_parallelism * TARIT_CPU_OVERCOMMIT)` | Local vCPU placement ceiling. If set, it overrides the derived ceiling. |
| `TARIT_MAX_MEMORY_MIB` | u64 | host `MemTotal` in MiB (`65536` if `/proc/meminfo` is unreadable) | Local memory placement ceiling in MiB. |
| `TARIT_ADMISSION_TIMEOUT_MS` | u64 | `60000` | Time a create operation may wait for capacity before admission gives up. |
| `TARIT_API_MAX_IN_FLIGHT` | positive usize | `1024` | Node-wide authenticated handler concurrency limit. |
| `TARIT_API_REQUESTS_PER_SECOND` | positive u64 | `5000` | Request rate used by API admission budgets. |
| `TARIT_API_MAX_BODY_BYTES` | positive usize | `1048576` | Largest accepted API request body, in bytes. |
| `TARIT_MAX_ASYNC_EXECUTIONS` | positive integer | `128` | Unfinished asynchronous commands per API node. Also bounded by `TARIT_API_MAX_IN_FLIGHT`. Excess submissions return 429 with `Retry-After: 1`. |
| `TARIT_MAX_ASYNC_EXECUTIONS_PER_TENANT` | positive integer | `32` | Unfinished asynchronous commands per tenant on one API node, capped at half the node budget (at least one). Applies to admin keys too. |
| `TARIT_MAX_ASYNC_EXECUTIONS_PER_VM` | positive integer | `4` | Unfinished asynchronous commands per VM on one API node. |
| `TARIT_API_REQUEST_TIMEOUT_MS` | positive u64 | `180000` | API handler deadline in milliseconds. |
| `TARIT_METRICS_EXPOSE_TENANT_LABELS` | bool | `false` | Expose tenant and VM identity labels on the admin metrics endpoint. |
| `TARIT_CPU_OVERCOMMIT` | f64 | `4.0` | CPU overcommit ratio for the warm pool and for the derived `TARIT_MAX_VCPUS` when it is unset. |
| `TARIT_PTY_MAX_ACTIVE_CONNECTIONS` | positive usize | `1024` | Node-wide active guest PTY limit, shared by WebSocket PTYs and SSH gateway channels. |
| `TARIT_PTY_MAX_ACTIVE_CONNECTIONS_PER_TENANT` | positive usize | `128` | Active guest PTY limit for one authenticated tenant. Must be less than the node-wide limit so one tenant cannot consume every slot. |
| `TARIT_PTY_MAX_ACTIVE_CONNECTIONS_PER_VM` | positive usize | `16` | Active guest PTY limit for one VM. Must not exceed the per-tenant limit. |
| `TARIT_AGENT_SESSIONS_PER_VM` | positive usize | `32` | Commands (`POST /v1/vms/{id}/exec`) and file transfers one VM serves at once. A request past the limit returns `429`. |
| `TARIT_FILE_MAX_BYTES` | positive u64 | `536870912` | Largest body `PUT /v1/vms/{id}/files` accepts. A larger upload returns `422` and leaves the existing file in place. |

## Warm pool

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `TARIT_WARM_POOL` | bool | `true` | Warm-pool replenishment. For this variable, only `1` or `true` enables it; any other value turns the pool off. |
| `TARIT_WARM_POOL_TARGET` | usize | `8` for the default class | Override the first warm-pool class target. |
| `TARIT_WARM_POOL_ROOTFS` | path | unset | Override the first warm-pool class rootfs when non-empty. `~/` is expanded. |
| `TARIT_WARM_POOL_IMAGE` | string | unset | Override the first warm-pool class image reference when non-empty after trimming. |
| `TARIT_WARM_POOL_PREWARM` | string | unset | Command to run on the first class’s golden VM before capture. |
| `TARIT_WARM_POOL_PREWARM_CLONES` | bool | `false` | Also run a class’s prewarm command in every VM restored for the pool, before it is handed out. The first command in a sandbox then skips the page faults the golden’s run does not remove. Costs one run of the command and the memory it touches per pooled VM, and the command must be safe to run twice. VMs a create restores for itself skip it. For this variable, only `1` or `true` enables it. |
| `TARIT_WARM_POOL_EGRESS` | comma-separated list | unset | Egress allowlist the first class’s waiting VMs have in force. See [Egress of a warm class](#egress-of-a-warm-class). |
| `TARIT_WARM_POOL_RESTORE` | bool | `true` | Restore-from-golden replenishment for the first class. For this variable, only `1` or `true` enables it; any other value refills by cold boot. |
| `TARIT_WARM_POOL_LOW_WATERMARK` | usize | derived from target | Override the first class low watermark. Refill starts when depth is below this value. |
| `TARIT_WARM_POOL_HIGH_WATERMARK` | usize | derived from target | Override the first class high watermark. Refill does not intentionally grow past this ceiling. |
| `TARIT_WARM_POOL_HARD_FLOOR` | usize | derived from target | Override the first class emergency minimum. |
| `TARIT_WARM_POOL_LEARN_CLASSES` | usize | `4` | Most warm classes taritd adds on its own for registered images and for shapes creates ask for. `0` turns learning off. |
| `TARIT_WARM_POOL_LEARN_TARGET` | usize | `8` | Warm VMs kept ready for each learned class. |
| `TARIT_WARM_POOL_LEARN_IDLE_SECS` | u64 | `1800` | A learned class nobody creates from for this long is retired: its idle warm VMs stop and its golden snapshot is deleted. |
| `TARIT_REFILL_CGROUP` | path | unset | Optional cgroup v2 path for refill-spawned VMM children. Empty string clears the path. `~/` is expanded. |
| `TARIT_REFILL_CPU_WEIGHT` | u64 | `10` | cgroup v2 `cpu.weight` for refill children. Values are clamped to `1..=10000`. |

Learned classes: when the pool is on, taritd also keeps warm VMs for shapes no configured class covers. At startup the newest registered images (up to `TARIT_WARM_POOL_LEARN_CLASSES`) each get a class at the default 1 vCPU / 256 MiB shape, and so does each image registered while taritd runs. A create for any other shape a restore class can reproduce exactly (an image or rootfs, vCPUs and memory, with no custom kernel, command line, volumes, or egress) is served cold and teaches taritd that shape; later creates for it are served from its pool. Past the limit, the class asked for least recently is dropped. The TOML keys are `learn_classes`, `learn_target`, and `learn_idle_secs` under `[warm_pool]`.

The default warm class is `vcpus = 1`, `memory_mib = 256`, `target = 8`, and `restore = true`. Watermarks derive from the target as follows: if target is `0`, all three watermarks are `0`; otherwise `buffer = max(target / 4, 1)`, `low_watermark = max(target - buffer, 1)`, `hard_floor = low_watermark.saturating_sub(buffer)`, and `high_watermark = target + buffer`. For the default target `8`, this gives hard floor `4`, low watermark `6`, and high watermark `10`.

### Egress of a warm class

Setting a VM's egress policy changes the host's firewall, which takes most of the time of a create that is served from the pool. A class can name the allowlist its VMs wait with, so that this is done while the pool is refilled:

```toml
[[warm_pool.class]]
vcpus = 1
memory_mib = 256
target = 8
egress = ["0.0.0.0/0"]
```

- The entries have the form of a create's `egress.allowlist`, but only IPv4 addresses and CIDRs, with or without a port. A host name or an invalid entry stops taritd at startup, and so does a list without `TARIT_ENABLE_NET=1`.
- A create whose `egress` has the same entries, in any order and without `allow_existing`, gets a VM with its policy in force. Its policy reads the same as if the create had set it.
- The list is not a default for creates. One without `egress` can still reach nothing, and one with another list gets that list. taritd replaces the class's list before it hands the VM over, so such a create takes as long as one that sets a policy. Leave `egress` out if most creates of the shape name no egress.
- A caller that sets the policy after the create (`PATCH /v1/egress/vm/{id}`) gains nothing: send it in the create.
- The class's prewarm command runs before the list is in force. After that, whatever the image starts by itself can use the list while the VM waits.
- `GET /v1/warm-pool` shows each class's list. Classes taritd learned have none.

### Required post-fork hook of a warm class

A class can require that the guest's post-fork hook, `/usr/libexec/tarit/post-fork`, has succeeded in every VM the pool restores:

```toml
[[warm_pool.class]]
vcpus = 1
memory_mib = 256
target = 8
image = "node20"
require_post_fork_hook = true
```

- A restored VM whose hook is missing, fails, or does not finish within the 30 seconds a guest has for its repair is destroyed and never handed out. This covers the refill and the restore a create starts when it finds the pool empty.
- The setting ends at the pool. Snapshots, forks and wakes, also of VMs that came from the class, follow the node's `TARIT_REQUIRE_POST_FORK_HOOK`. Where the node requires the hook, every class does, whatever it sets.
- In a fleet, set the class the same way on every node. A create that this node has no room for goes on only to a node with `TARIT_REQUIRE_POST_FORK_HOOK=1`, because nodes do not tell each other what their classes require. If there is none, it waits and is then refused, as when the fleet is full.
- The hook does not run in a VM that boots cold. When no VM can be restored, a create still falls back to a cold boot, so the image must set up at boot what the hook sets up in a copy.
- Each failure is logged and counted in `taritd_warm_pool_restore_failures_total`, by class. The metric counts every failed restore of the class, not only failed hooks; the log has the reason. taritd tries again after 1 second, then waits twice as long each time, up to a minute.
- It needs `restore = true`, the default. With `restore = false`, taritd does not start. It also needs a VMM and a guest agent that know the required-hook mode; with older ones no VM enters the pool.
- `GET /v1/warm-pool` shows the setting. Classes taritd learned do not have it. taritd 0.2.2 and older ignore the setting without a message.

### Handover from the hook to the create

With `handover = true`, only together with `require_post_fork_hook = true`, the hook of a pooled VM can give a short text to whoever gets the VM, for example a password it made for this copy. taritd returns it once, as `handover` in the answer to the `POST /v1/vms` that gets the VM, and nowhere else.

The hook writes `/run/tarit/handover`: the clone id from `TARIT_CLONE_ID`, a newline, then the text.

```sh
#!/bin/sh
set -eu
umask 077
password=$(head -c 24 /dev/urandom | base64)
# ... set the password in the service ...
printf '%s\n%s\n' "$TARIT_CLONE_ID" "$password" > /run/tarit/handover
```

- The file must be a regular file, owned by root, with no access for others, and have at most 4096 bytes of UTF-8 text, clone id included. One newline at the end is dropped. taritd removes it before the VM enters the pool.
- A VM whose file is missing, empty, too large, readable by others or from another copy is destroyed, as if its hook had failed.
- The clone id must be the one the VMM made for this restore, so a text that was already in the snapshot is never handed over. This needs `vmm` of the same release; with an older one, no VM of the class enters the pool.
- taritd keeps the text only in memory while the VM waits. It does not store or log it. Error texts and logs name the step that failed, never what the guest answered.
- **A successful create can come without `handover`.** Callers must check for the field and otherwise set up their own secret in the VM. It is missing when:
  - the VM booted cold: the pool was empty and no VM could be restored, for example because its handover failed;
  - the VM did not come out of such a class;
  - the create failed while its VM was being recorded. taritd may then keep the VM and finish recording it, and lists show it, but its text is gone;
  - the answer was lost on its way. The text is returned once and cannot be asked for again.
- The hook also runs in later snapshots, forks and wakes. taritd does not take the file there; it stays in the guest.
- A guest that does not answer delays the refill of the other classes by up to 10 seconds per attempt.
- The high-level `Sandbox` classes of the SDKs do not offer the text. The generated clients have it as a field of the created VM. Their raw answer contains it too: do not log it. In Python, printing a detailed response prints the body.
- It does not work in a fleet: with `TARIT_DATABASE_URL`, taritd does not start if a class sets `handover = true`.

## VMM jail

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `TARIT_VM_JAIL_BASE` | path | unset | Absolute parent directory for private per-VM jail roots. |
| `TARIT_VM_JAIL_UID_BASE` | positive u32 | unset | First uid in the dedicated per-VM identity range. |
| `TARIT_VM_JAIL_GID_BASE` | positive u32 | unset | First gid in the dedicated per-VM identity range. |
| `TARIT_VM_JAIL_ID_COUNT` | positive u32 | `TARIT_MAX_VMS` | Number of uid/gid identities reserved for VMMs. |
| `TARIT_VM_JAIL_PROFILE` | string | `chroot-mount-uts-ipc-v1` | Supported jail profile. |
| `TARIT_VM_JAIL_SECCOMP` | bool | `true` | Mandatory built-in VMM seccomp policy. |
| `TARIT_VM_JAIL_PID_NAMESPACE` | bool | `false` | Launch the VMM child as PID 1 in a dedicated PID namespace. Required by `TARIT_PRODUCTION=1`. |
| `TARIT_VM_JAIL_NETWORK_NAMESPACE` | bool | `false` | Put the VMM process in an empty network namespace. taritd passes the host-owned TAP queue as an inherited descriptor. Required by `TARIT_PRODUCTION=1`. |

Network namespace isolation does not move the TAP out of the host namespace.
The host retains the TAP, nftables, routing, and traffic-control topology;
only the VMM process is isolated. taritd opens the provisioned TAP before
launch and transfers that queue descriptor to the jailed VMM.

## Per-VM resource limits

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `TARIT_VM_CGROUP_PARENT` | absolute path | unset | Dedicated cgroup v2 parent for one `tarit-<vm_id>` child per VM. When set, taritd applies CPU, memory, and PID limits to cold boots, restores, and recovered VMs. Set or change it only on a node with no running VMs: a VMM outside `<parent>/tarit-<vm_id>` is not re-adopted and is stopped. |
| `TARIT_VM_CGROUP_PIDS_MAX` | positive u64 | `1024` | Per-VM `pids.max`. Used only with `TARIT_VM_CGROUP_PARENT`. |
| `TARIT_VM_IO_READ_BPS_MAX` | positive u64 | unset | Per-VM block read bandwidth limit in bytes per second. |
| `TARIT_VM_IO_WRITE_BPS_MAX` | positive u64 | unset | Per-VM block write bandwidth limit in bytes per second. |
| `TARIT_VM_IO_READ_IOPS_MAX` | positive u64 | unset | Per-VM block read operations per second limit. |
| `TARIT_VM_IO_WRITE_IOPS_MAX` | positive u64 | unset | Per-VM block write operations per second limit. |
| `TARIT_VM_NET_INGRESS_BPS_MAX` | positive u64 | unset | Guest ingress bandwidth limit on the TAP root qdisc. Requires `TARIT_ENABLE_NET=1`. |
| `TARIT_VM_NET_EGRESS_BPS_MAX` | positive u64 | unset | Guest egress policer on the TAP ingress hook. Requires `TARIT_ENABLE_NET=1`. |

The cgroup parent must be below `/sys/fs/cgroup`, have the `cpu`, `memory`,
`pids`, and `io` controllers delegated, and be writable by taritd. I/O limits
apply to every distinct block device backing the rootfs and its overlay.
Partition-backed filesystems are resolved to their parent block device before
writing `io.max`. Any configured I/O limit requires
`TARIT_VM_CGROUP_PARENT`.

The CPU limit is derived from the reserved vCPU count. The memory limit is the
guest memory plus 50 percent and 256 MiB for VMM overhead. Reconciliation
rewrites and verifies the expected cgroup and traffic-control state after a
taritd restart, including reset of obsolete `io.max` entries and removal of
obsolete network limits.

## Disk pressure and artifact GC

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `TARIT_DISK_BYTES_HIGH_WATERMARK` | positive u64 | unset | Used-byte threshold that enters disk pressure. Must be paired with the byte low watermark. |
| `TARIT_DISK_BYTES_LOW_WATERMARK` | positive u64 | unset | Used-byte threshold below which byte pressure clears. Must be lower than the byte high watermark. |
| `TARIT_DISK_INODES_HIGH_WATERMARK` | positive u64 | unset | Used-inode threshold that enters disk pressure. Must be paired with the inode low watermark. |
| `TARIT_DISK_INODES_LOW_WATERMARK` | positive u64 | unset | Used-inode threshold below which inode pressure clears. Must be lower than the inode high watermark. |
| `TARIT_ARTIFACT_GC_INTERVAL_SECS` | positive u64 | `30` | Pressure refresh and owned-artifact sweep interval. |
| `TARIT_ARTIFACT_GC_MIN_AGE_SECS` | positive u64 | `300` | Minimum age before an unreferenced Tarit-owned artifact can be collected. |

Watermarks are absolute filesystem usage values, not percentages. Configure
them from the usable capacity and operating reserve of each host image.
Pressure is latched at the high watermark and clears only below the matching low
watermark. While active, VM create, restore, snapshot reservation, and warm-pool
refill return or apply backpressure. GC only removes recognized Tarit-owned
artifacts that are old enough and absent from the active runtime and snapshot
reference sets.

## Autoscaling

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `TARIT_AUTOSCALE` | bool | `false` | Enable the leader-elected autoscaler. |
| `TARIT_AUTOSCALE_MIN` | usize | `1` | Minimum healthy node count. |
| `TARIT_AUTOSCALE_MAX` | usize | `10` | Maximum healthy node count. |
| `TARIT_AUTOSCALE_OUT_FREE_VCPUS` | u64 | `2` | Scale out when aggregate free vCPUs drop below this threshold. |
| `TARIT_AUTOSCALE_IN_FREE_VCPUS` | u64 | `64` | Scale in when aggregate free vCPUs stay above this threshold. |
| `TARIT_AUTOSCALE_PROVIDER_CMD` | string | unset | Provider command invoked by the autoscaler. Empty string is treated as unset. The decision JSON is passed as `argv[1]`. |
| `TARIT_CLOUD` | string | `onprem` | Topology label used by autoscaling and placement decisions. |
| `TARIT_REGION` | string | `local` | Topology label used by autoscaling and placement decisions. |
| `TARIT_ZONE` | string | same as `TARIT_REGION` | Topology label used by autoscaling and placement decisions. |

The `TARIT_CONFIG` TOML schema does not define an `[autoscale]` table. Configure autoscaling with the environment variables above.

## Networking

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `TARIT_ENABLE_NET` | bool | `false` | Enable per-VM tap devices, `/30` addressing, and NAT. Requires host networking privileges. |
| `TARIT_REQUIRE_POST_FORK_HOOK` | bool | `false` | Require a successful executable `/usr/libexec/tarit/post-fork` in every live restore, including forks, hibernation wakes and warm clones. Enable on every worker when guest credentials need repair. An installed hook must succeed in either mode. The hook runs before the guest has any network egress (a wake regains its saved allowlist only after repair succeeds), so it must not need the network. Managed restores require a VMM that acknowledges the requested policy. Required-hook mode also needs an updated guest agent in the saved image. To require the hook only for warm clones, set [`require_post_fork_hook`](#required-post-fork-hook-of-a-warm-class) on their class. |
| `TARIT_GUEST_DNS` | comma-separated IPs (at most 3) | unset | Resolvers written to networked guests' `/etc/resolv.conf` at boot and whenever a restored or forked guest's network is repaired. Requires `TARIT_ENABLE_NET=1`. Egress to them still needs an allowlist entry. An IPv4 resolver inside a range guests can never reach (the built-in ranges below or `TARIT_DENY_EGRESS_CIDRS`) is rejected at startup; that includes the Azure-provided resolver `168.63.129.16`, so use a resolver outside those ranges. |
| `TARIT_EGRESS_DNS_REFRESH_SECS` | integer, at least 5 | `30` | How often taritd resolves the host names in egress policies of running VMs again. The same resolvers as `TARIT_GUEST_DNS` are asked, or the host's resolver when that is unset. |
| `TARIT_EGRESS_DNS_HOLD_SECS` | integer, at least 5 | `3600` | How long an address stays allowed after a lookup of an egress host name last returned it. Must not be shorter than the refresh interval. |
| `TARIT_DENY_EGRESS_CIDRS` | comma-separated IPv4 CIDRs or addresses (at most 64) | unset | Infrastructure no guest may reach: the worker's own network, peered networks, management and storage endpoints. Every TAP drops these destinations, together with the built-in ranges (IPv4 link-local `169.254.0.0/16`, Azure WireServer `168.63.129.16`, the guest pool `172.16.0.0/16`), before routing or destination NAT, and no egress allowlist can open them. See [ISOLATION.md](ISOLATION.md#network-boundary). Each entry must be a network address (no host bits set); IPv6 is rejected because guests have no IPv6 path. Requires `TARIT_ENABLE_NET=1`. `TARIT_PRODUCTION=1` refuses to start when it is empty. |
| `TARIT_NET_STATE` | path | next to `TARIT_DB` with `.net.json` appended to the DB file name | Persistent per-VM tap/IP slot state. With the default DB, this is `~/.taritd/fleet.db.net.json`. `~/` is expanded when set. |

## Access / SSH gateway

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `TARIT_SSH_GATEWAY` | bool | `false` | Enable the embedded SSH gateway. |
| `TARIT_SSH_GATEWAY_ADDR` | socket address | `127.0.0.1:2222` | SSH gateway bind address. Invalid socket addresses are rejected. |
| `TARIT_SSH_GATEWAY_HOST_KEY` | path | `~/.taritd/ssh_host_ed25519` | OpenSSH Ed25519 host key path. `~/` is expanded. |

## Port shares

Port-share guest traffic is disabled unless `TARIT_SHARE_LISTEN` is set. The
share listener is distinct from `TARIT_LISTEN`: it is private to a trusted
Caddy or Envoy edge, and direct public access is unsupported and must be
firewalled. Disabling only this listener does not disable the `/v1/shares`
control routes on `TARIT_LISTEN`. The edge must terminate public TLS, preserve
the incoming `Host`, support WebSocket upgrades, and never route
`/internal/v1/*` from the public edge.

The edge must overwrite—not append—`Forwarded` and `X-Forwarded-*` headers.
Tarit accepts one
`X-Forwarded-Proto` value only when it is exactly lowercase `http` or `https`;
missing, repeated, comma-separated, or other values are treated as `http`.
Tarit then rebuilds the forwarding headers sent to the guest. The checked-in
Caddy example removes `X-API-Key` and `Proxy-Authorization`, resets the
forwarding chain to one edge value, and preserves `Host` for share routing;
Tarit removes those headers plus the private-share token after gateway
authorization. Guest applications needing an application credential must use
`Authorization` or a different non-reserved header, never `X-API-Key`.

Private shares of service tenants (an owner inside a service namespace, or a
VM created through a service key) also strip the client's `Authorization` and
`Cookie` headers by default. Other application headers still pass through when
the allowlist is unset, and other private shares forward `Authorization` and
`Cookie` as well. Set `TARIT_SHARE_PRIVATE_FORWARD_HEADERS` to decide exactly
which client headers every private share forwards. `Authorization` and `Cookie`
then reach the guest only when listed. For a fixed-port guest agent, set it to the headers the agent
needs, for example `X-InstaVM-Token,Content-Type`. Both the ingress and owner
gateways apply their lists. WebSocket subprotocol offers require
`Sec-WebSocket-Protocol` when a list is set. Public shares forward client headers
outside the control set.

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `TARIT_SHARE_LISTEN` | socket address | unset (disabled) | Bind address for the guest port-share gateway. It is required to be a valid socket address when set. Enabling it also requires `TARIT_SHARE_DOMAIN` and `TARIT_SHARE_TOKEN_KEY`. |
| `TARIT_SHARE_DOMAIN` | normalized DNS domain | unset | Base domain for guest hosts, so a share slug is served at `<slug>.<domain>`. Case is normalized to lowercase; a single trailing dot is removed. |
| `TARIT_SHARE_TOKEN_KEY` | canonical base64url | unset | Secret used to sign and verify private-share tokens. It must decode to exactly 32 bytes. Keep it out of source control and rotate it through the deployment secret mechanism. |
| `TARIT_SHARE_TOKEN_TTL_SECS` | positive integer seconds | `300` | Lifetime of an issued private-share token. |
| `TARIT_SHARE_CONNECT_TIMEOUT_MS` | positive integer milliseconds | `10000` | Maximum time to establish an upstream HTTP or WebSocket connection to the guest. |
| `TARIT_SHARE_IDLE_TIMEOUT_SECS` | positive integer seconds | `300` | Maximum idle period while proxying an HTTP body or WebSocket connection. |
| `TARIT_SHARE_PRIVATE_FORWARD_HEADERS` | comma-separated header names | unset | Allowlist of client request headers a private share forwards to the guest. Unset forwards every header outside the control set, except `Authorization` and `Cookie` for shares of service tenants. An explicit list permits only its entries. An empty list removes all client headers. The gateway still adds its own `Forwarded`/`X-Forwarded-*` values, and WebSocket handshake headers are generated by the gateway. Names are case-insensitive. |

Startup validation:

- `TARIT_SHARE_LISTEN` must parse as a socket address.
- When `TARIT_SHARE_LISTEN` is configured, `TARIT_SHARE_DOMAIN` must also be
  configured and normalized. A domain cannot be empty, contain whitespace,
  resolve syntactically as an IP address, exceed DNS label/domain limits, or
  contain labels other than lowercase ASCII letters, digits, and internal
  hyphens.
- When `TARIT_SHARE_LISTEN` is configured, `TARIT_SHARE_TOKEN_KEY` must be
  canonical unpadded base64url and decode to exactly 32 bytes.
- Each timeout and TTL setting must be a positive integer. The token TTL must
  also fit UTC timestamp arithmetic.
- `TARIT_SHARE_PRIVATE_FORWARD_HEADERS` entries must be valid header names and
  cannot name a header the gateway always strips or rebuilds (`Host`,
  `X-API-Key`, the share token, `X-Tarit-*`, `X-Peer-Secret`, proxy and
  hop-by-hop headers, `Forwarded`, `X-Forwarded-*`, `X-Real-IP`).

Use a wildcard DNS record and a wildcard certificate for
`*.${TARIT_SHARE_DOMAIN}`. The checked-in
[`deploy/Caddyfile.shares.example`](../deploy/Caddyfile.shares.example) accepts
certificate and key paths through environment variables, so no DNS-provider
credential is embedded in the example. The share listener is a guest data
plane; do not send it `/v1/*`, `/internal/v1/*`, or control-plane credentials.

## Usage stats and audit trail

See [USAGE-AND-AUDIT.md](USAGE-AND-AUDIT.md). The meter always runs. With
`TARIT_DATABASE_URL` set, events flush to PostgreSQL; without it, the query APIs
answer from the local outbox.

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `TARIT_USAGE_METER_INTERVAL_SECS` | u64 | `30` | How often the VM-runtime meter bills alive local VMs. |
| `TARIT_USAGE_FLUSH_INTERVAL_SECS` | u64 | `10` | How often the flusher pushes local usage/audit outboxes to PostgreSQL. |
| `TARIT_LOCAL_USAGE_RETENTION_DAYS` | u64 | `90` | Without a fleet database, days of local usage/audit rows to keep (`0` keeps them forever). |
| `TARIT_EXECUTION_RETENTION_HOURS` | u64 | `24` | Hours a finished command's record and captured output stay readable through `GET /v1/executions/{id}` (`0` keeps them forever). Pruned hourly in small batches. |
| `TARIT_STOPPED_VM_RETENTION_HOURS` | u64 | `24` | Hours the record of a deleted VM is kept (`0` keeps them forever). While it is kept, its id, and the child id of a fork that produced it, cannot be used for a new VM; after it, a create or fork that reuses the id makes a new VM. Records still named by a hibernation, volume attachment, private snapshot or unfinished fork are kept. Pruned hourly in small batches. Deleted VMs leave taritd's in-memory cache five minutes after deletion regardless. |
| `TARIT_MAX_CONCURRENT_SNAPSHOTS` | usize | half the CPUs, at least 2 | Snapshot and fork captures that run at once on this host; more wait their turn. Each capture writes and syncs guest RAM. With no limit, a burst of captures shares the disk so thinly that they all overrun the live pre-copy budget and pause their guests for longer. |

## TOML config reference

`TARIT_CONFIG` defaults to `~/.taritd/config.toml`. If the file is missing, startup continues with defaults and environment variables. If the file exists, it must parse as the schema below.

Supported top-level TOML sections are `[api_keys]` and `[warm_pool]`. Other daemon settings, including autoscaling, networking, paths, and cluster settings, are environment-only in `crates/taritd/src/config.rs`.

```toml
# Dynamic table. Each key is the plaintext API key string.
[api_keys]
"dev-admin-key" = { tenant = "default", role = "admin", max_vms = 0 }
"tenant-a-key" = { tenant = "tenant-a", role = "user", max_vms = 20 }
"backend-service-key" = { tenant = "svc", role = "service", max_vms = 5 } # max_vms per svc.* tenant

[warm_pool]
enabled = true                 # bool, default false
cpu_overcommit = 4.0           # f64, default 4.0
replenish_concurrency = 4      # usize, default 4; file value 0 becomes 1
prewarm_clones = false         # bool, default false; also prewarm each restored VM
refill_cgroup = "/sys/fs/cgroup/taritd-refill" # optional string path
refill_cpu_weight = 10         # u64, default 10, clamped to 1..=10000

[[warm_pool.class]]
vcpus = 1                      # u8, required
memory_mib = 256               # u64, required
target = 8                     # usize, required
hard_floor = 4                 # optional usize, derived when omitted
low_watermark = 6              # optional usize, derived when omitted
high_watermark = 10            # optional usize, derived when omitted
restore = true                 # optional bool, default true
image = "node20"               # optional registered image name[:tag]
# prewarm = "node -v"          # optional; run in the golden VM before its snapshot, default the image's
# egress = ["0.0.0.0/0"]       # optional; allowlist its waiting VMs have in force, default none
# require_post_fork_hook = true # optional bool, default false; pool only restored VMs whose hook succeeded
# rootfs = "/var/lib/taritd/rootfs.ext4" # optional path; do not set with image

[[warm_pool.class]]
vcpus = 2
memory_mib = 512
target = 4
restore = false
rootfs = "/var/lib/taritd/rootfs-512.ext4"
```

TOML and environment variables interact as follows:

- The file loads first.
- `[api_keys]`, `TARIT_API_KEYS`, and `TARIT_API_KEY` all add entries to the same registry. Duplicate plaintext keys are rejected.
- For warm pool settings, environment variables override the file after it is read.
- Class-specific warm-pool environment overrides apply only to the first class. Use TOML for multiple classes.
- `TARIT_WARM_POOL_TARGET`, `TARIT_WARM_POOL_HARD_FLOOR`, `TARIT_WARM_POOL_LOW_WATERMARK`, `TARIT_WARM_POOL_HIGH_WATERMARK`, `TARIT_WARM_POOL_RESTORE`, `TARIT_WARM_POOL_ROOTFS`, `TARIT_WARM_POOL_IMAGE`, and `TARIT_WARM_POOL_EGRESS` target the first class only.
- If `[warm_pool]` omits `class`, the built-in default class remains.
- A warm-pool class may set `image` or `rootfs`, not both. A class with `image` and no `prewarm` uses the image's prewarm command as it was when taritd started.

## Example environment blocks

### Single-node dev

```sh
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
```

### One node of a three-node cluster with PostgreSQL

```sh
export TARIT_API_KEY='replace-with-a-long-random-token'
export TARIT_PEER_SECRET='replace-with-a-long-random-peer-secret'
export TARIT_DATABASE_URL='postgres://user:password@postgres.example:5432/taritd?sslmode=require'
export TARIT_HOST_ID='node-a'
export TARIT_LISTEN='0.0.0.0:8080'
# Use this node's private IP, certificate and key.
export TARIT_PEER_LISTEN='10.0.1.10:8443'
export TARIT_RPC_ADDR='https://node-a.peer.example.com:8443'
export TARIT_PEER_TLS_CERT='/etc/taritd/peer/node-a.pem'
export TARIT_PEER_TLS_KEY='/etc/taritd/peer/node-a.key'
export TARIT_PEER_TLS_CLIENT_CA='/etc/taritd/peer/ca.pem'
export TARIT_VMM_BIN='/opt/taritd/bin/vmm'
export TARIT_KERNEL='/var/lib/taritd/vmlinux'
export TARIT_ROOTFS='/var/lib/taritd/rootfs.ext4'
export TARIT_SOCKET_DIR="$HOME/.taritd/node-a/sockets"
export TARIT_DB="$HOME/.taritd/node-a/fleet.db"
export TARIT_IMAGES_DIR="$HOME/.taritd/node-a/images"
export TARIT_MAX_VMS='32'
export TARIT_MAX_MEMORY_MIB='65536'
# Optional for PostgreSQL deployments that need an extra CA bundle:
# export TARIT_RDS_CA_FILE="$HOME/.taritd/rds-global-bundle.pem"
```

Nodes B and C should use the same API key, peer secret, database URL, peer CA
bundle, VMM binary, kernel, and rootfs, but distinct `TARIT_HOST_ID`,
`TARIT_PEER_LISTEN`, `TARIT_RPC_ADDR`, peer certificate and key, `TARIT_SOCKET_DIR`,
`TARIT_DB`, and usually `TARIT_IMAGES_DIR`.

`TARIT_PEER_LISTEN` serves only `/internal/v1/*`, and `TARIT_LISTEN` does not
serve those routes. Each peer request carries a request HMAC keyed by
`TARIT_PEER_SECRET` and must come over a TLS connection whose client certificate
is the one the sending node registered: at startup each node records the SHA-256
of its leaf certificate in the fleet registry. A new leaf certificate takes effect
when the node restarts. To rotate the CA, put the old and new CA in every node's
bundle, move each node to a certificate from the new CA, then remove the old CA.

For an isolated development cluster, omit the `TARIT_PEER_TLS_*` variables, use
private `http://` origins and a private `TARIT_PEER_LISTEN`, and set
`TARIT_ALLOW_INSECURE_PEER_HTTP=1` explicitly.

## Startup validation rules

`Config::from_env()` is called only for server mode. The following checks fail startup with hard errors:

- `TARIT_LISTEN` must parse as a socket address: `TARIT_LISTEN must be a valid socket address`.
- `TARIT_SSH_GATEWAY_ADDR` must parse as a socket address: `TARIT_SSH_GATEWAY_ADDR must be a valid socket address`.
- If `TARIT_CONFIG` exists, it must be readable and valid TOML. Error contexts are `read config file {path}` and `parse config file {path}`.
- At least one API key must be configured: `configure at least one API key with TARIT_API_KEY, TARIT_API_KEYS, or [api_keys] in TARIT_CONFIG`.
- `TARIT_API_KEY` must not be empty: `TARIT_API_KEY must not be empty`.
- Cluster peer origins must use HTTPS unless
  `TARIT_ALLOW_INSECURE_PEER_HTTP=1`; production mode always forbids insecure
  peer HTTP.
- Cluster mode requires `TARIT_PEER_LISTEN`: `fleet mode requires a dedicated TARIT_PEER_LISTEN`.
- The three `TARIT_PEER_TLS_*` variables must be set together, and only with
  `TARIT_PEER_LISTEN`. Cluster mode requires them unless
  `TARIT_ALLOW_INSECURE_PEER_HTTP=1`: `fleet peer RPC requires mutual TLS
  certificate, key, and client CA configuration`. `TARIT_PRODUCTION=1` always
  requires them, and insecure peer HTTP cannot be combined with them.
- With `TARIT_ALLOW_INSECURE_PEER_HTTP=1`, `TARIT_PEER_LISTEN` and an
  IP-literal `TARIT_RPC_ADDR` must be loopback or private (IPv4 RFC 1918, IPv6
  `fc00::/7`); a public or wildcard (`0.0.0.0`, `::`) address is refused with
  `TARIT_ALLOW_INSECURE_PEER_HTTP=1 requires ...`.
- PTY active-connection limits must be positive; the per-tenant limit must be
  less than the global limit, and the per-VM limit must not exceed the
  per-tenant limit.
- `TARIT_API_KEYS` must not be empty when set: `TARIT_API_KEYS must not be empty when set`.
- Each `TARIT_API_KEYS` entry must have three or four fields: `TARIT_API_KEYS entries must be key:tenant:role[:max_vms]`.
- `TARIT_API_KEYS` entries reject empty keys and tenants: `TARIT_API_KEYS entries must not contain empty keys` and `TARIT_API_KEYS entries must not contain empty tenants`.
- `TARIT_API_KEYS` `max_vms` must parse as `usize`: `TARIT_API_KEYS max_vms must be a non-negative integer`.
- `TARIT_API_KEYS` must include at least one non-empty entry: `TARIT_API_KEYS must include at least one entry`.
- API keys accept the roles `admin`, `user` and `service`.
- Service namespaces cannot nest or contain admin tenants. Their bare names are reserved.
- API keys from all sources must not be empty or duplicated: `API keys must not be empty` and `duplicate API key configured`.
- Tenant IDs must be non-empty and contain only ASCII letters, digits, `.`, `_`, or `-`: `tenant id must not be empty` and `tenant id may only contain ASCII letters, digits, '.', '_', or '-'`.
- Cluster mode requires a strong peer secret: `TARIT_PEER_SECRET must be set to a strong value when TARIT_DATABASE_URL is configured for a fleet`.
- `TARIT_PRODUCTION=1` requires the per-VM jail, PID namespace, network
  namespace, cgroup, and path-staging controls to be enabled together.
- `TARIT_PRODUCTION=1` requires a non-empty infrastructure deny list: `TARIT_PRODUCTION requires TARIT_DENY_EGRESS_CIDRS listing the worker network, peered networks and management/storage endpoints that guests must never reach`.
- `TARIT_DENY_EGRESS_CIDRS` entries must be IPv4 network addresses: `TARIT_DENY_EGRESS_CIDRS entry {entry} is not an IPv4 CIDR`, `... is IPv6; guests are IPv4-only`, `... has host bits set; write {network}`, `... would deny every destination` (for `0.0.0.0/0`), and `TARIT_DENY_EGRESS_CIDRS allows at most 64 entries`. It needs networking: `TARIT_DENY_EGRESS_CIDRS requires TARIT_ENABLE_NET=1`.
- A guest resolver must be reachable: `TARIT_GUEST_DNS resolver {address} is inside {cidr}, which guests can never reach; use a resolver outside the denied ranges`.
- Warm-pool watermarks must be ordered: `warm-pool watermarks for {vcpus} vCPU/{memory_mib} MiB must satisfy hard_floor <= low_watermark <= target <= high_watermark (got {hard_floor} <= {low_watermark} <= {target} <= {high_watermark})`.
- A warm-pool class cannot set both `image` and `rootfs`: `warm-pool class for {vcpus} vCPU/{memory_mib} MiB cannot set both image and rootfs`.
