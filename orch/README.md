# Tarit orchestrator (`taritd`)

`taritd` is the Tarit orchestrator and PaaS control plane for microVM sandboxes. Each sandbox is one rust-vmm based `vmm` process launched as `vmm serve --socket <uds>`. The `tarit-vmm-client` crate talks to that process over a Unix domain socket using 4 byte big-endian length-prefixed JSON.

In cluster mode `taritd` runs as a multi-node control plane. Any node can accept public API traffic, create sandboxes locally or on peers, and forward lifecycle operations to the owning host. A transparent L4/L7 load balancer can sit in front of all nodes.

## What runs where

- `taritd`: Axum/Tokio HTTP API, placement, peer forwarding, local VM supervision, warm pool, fleet heartbeat, and optional autoscaling loop.
- `vmm`: one child process per sandbox, controlled by `taritd` through a node-local UDS.
- SQLite: node-local records for VMs, executions, and a cached host roster.
- PostgreSQL, optional: authoritative distributed fleet registry for node membership, VM ownership, and autoscaler leader election.

Single-host mode is selected by omitting `TARIT_DATABASE_URL`. Cluster mode is selected by setting `TARIT_DATABASE_URL` and the same strong `TARIT_PEER_SECRET` on every node.

## Quickstart: single node

Build `taritd` and the `vmm` binary, both in this repository:

```sh
cd /path/to/tarit/orch
cargo build --release -p taritd

cd /path/to/tarit/vmm
cargo build --release --features "vmm-core/kvm vmm-core/boot vmm-memory-backend/kvm"

cd /path/to/tarit
sudo make guest
sudo install -d -m 0755 /var/lib/taritd
sudo install -m 0644 guest-assets/vmlinux guest-assets/rootfs.ext4 /var/lib/taritd/
```

`make guest` verifies the pinned release kernel checksum and falls back to the
same checksum-pinned source build if the artifact is unavailable.

Start one Linux/KVM host:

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

./target/release/taritd
```

Smoke test:

```sh
curl -sf http://127.0.0.1:8080/health
curl -sf -H "X-API-Key: $TARIT_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"memory_mib":256,"vcpus":1}' \
  http://127.0.0.1:8080/v1/vms
```

The same `taritd` binary also includes an ops CLI. Bare `taritd` still runs the
daemon; `taritd serve` is the explicit daemon form. Client commands use
`--base-url`/`TARIT_BASE_URL` and `--api-key`/`TARIT_API_KEY`:

```sh
taritd health
taritd image build --oci node:20-slim --name node20
taritd image ls
taritd vm create --vcpus 1 --memory-mib 256
taritd vm create --image node20 --vcpus 1 --memory-mib 256
taritd vm list
taritd metrics
```

## Quickstart: three-node cluster with shared PostgreSQL

Create one PostgreSQL database reachable from all nodes. The schema is created automatically on startup. Every node must use the same `TARIT_DATABASE_URL`, same strong `TARIT_PEER_SECRET`, the same peer CA bundle, and distinct host identity, peer listener, advertised RPC address, peer certificate, socket directory, and SQLite path. Peer requests use a dedicated mutual-TLS listener; see [Configuration](docs/CONFIGURATION.md#cluster-and-durability).

Node A:

```sh
export TARIT_API_KEY='replace-with-a-long-random-token'
export TARIT_PEER_SECRET='replace-with-a-long-random-peer-secret'
export TARIT_DATABASE_URL='postgres://taritd:password@postgres.example:5432/taritd?sslmode=require'
export TARIT_HOST_ID='node-a'
export TARIT_LISTEN='0.0.0.0:8080'
export TARIT_PEER_LISTEN='10.0.1.10:8443'
export TARIT_RPC_ADDR='https://node-a.peer.example.com:8443'
export TARIT_PEER_TLS_CERT='/etc/taritd/peer/node-a.pem'
export TARIT_PEER_TLS_KEY='/etc/taritd/peer/node-a.key'
export TARIT_PEER_TLS_CLIENT_CA='/etc/taritd/peer/ca.pem'
export TARIT_SOCKET_DIR="$HOME/.taritd/node-a/sockets"
export TARIT_DB="$HOME/.taritd/node-a/fleet.db"
./target/release/taritd
```

Node B and C use the same API key, peer secret, database URL, peer CA bundle, kernel, rootfs, and VMM binary, but change:

```sh
# node-b
export TARIT_HOST_ID='node-b'
export TARIT_LISTEN='0.0.0.0:8080'
export TARIT_PEER_LISTEN='10.0.1.11:8443'
export TARIT_RPC_ADDR='https://node-b.peer.example.com:8443'
export TARIT_PEER_TLS_CERT='/etc/taritd/peer/node-b.pem'
export TARIT_PEER_TLS_KEY='/etc/taritd/peer/node-b.key'
export TARIT_SOCKET_DIR="$HOME/.taritd/node-b/sockets"
export TARIT_DB="$HOME/.taritd/node-b/fleet.db"

# node-c
export TARIT_HOST_ID='node-c'
export TARIT_LISTEN='0.0.0.0:8080'
export TARIT_PEER_LISTEN='10.0.1.12:8443'
export TARIT_RPC_ADDR='https://node-c.peer.example.com:8443'
export TARIT_PEER_TLS_CERT='/etc/taritd/peer/node-c.pem'
export TARIT_PEER_TLS_KEY='/etc/taritd/peer/node-c.key'
export TARIT_SOCKET_DIR="$HOME/.taritd/node-c/sockets"
export TARIT_DB="$HOME/.taritd/node-c/fleet.db"
```

Put a load balancer in front of `/health` on each node. Public API clients use `X-API-Key`; each key resolves to a tenant and role. Peer calls go to `TARIT_PEER_LISTEN` over mutual TLS and carry a request HMAC keyed by `TARIT_PEER_SECRET`; the secret itself is never sent. Keep the peer listener on a private network.

## Placement and routing at a glance

- Create is exhaustive: try local warm/cold capacity first, then every healthy peer with capacity, best-first by least sandbox count and most free memory.
- A 429 on create means the whole visible cluster stayed full for `TARIT_ADMISSION_TIMEOUT_MS`; the response includes `Retry-After`.
- VM ownership comes from PostgreSQL `fleet_vms` in cluster mode. Gossip is not used.
- Get, delete, pause, resume, snapshot, execute, and egress update resolve the VM owner and forward to `/internal/v1/*` on that node.
- Snapshot files are node-local. Snapshot responses include `host_id`; restore routes to that host. No cross-node snapshot file copy occurs.

## API at a glance

Unauthenticated endpoints:

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Load balancer health check, returns `{"status":"ok"}`. |
| GET | `/metrics` | Prometheus text-format operational metrics (no API key). |
| GET | `/openapi.yaml` | Served OpenAPI document, with server URL rewritten from `Host`. |
| GET | `/docs` | Swagger UI for the served OpenAPI document. |

Public endpoints require `X-API-Key`. User keys are tenant-scoped; admin keys can call admin-only routes such as `/v1/cluster`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/v1/vms` | List VM records visible to the caller's tenant. |
| POST | `/v1/vms` | Create a tenant-owned VM locally or on any peer with capacity, subject to that tenant's VM quota. |
| GET | `/v1/vms/{id}` | Resolve owner and return the VM record. |
| GET | `/v1/vms/{id}/status` | Resolve owner and return live VMM runtime status. |
| DELETE | `/v1/vms/{id}` | Resolve owner, stop the VM, mark it stopped locally, clear fleet ownership. |
| POST | `/v1/vms/{id}/pause` | Resolve owner and pause. |
| POST | `/v1/vms/{id}/resume` | Resolve owner and resume. |
| POST | `/v1/vms/{id}/snapshot` | Resolve owner and snapshot, returning an opaque `snapshot_id`. |
| GET | `/v1/snapshots` | List the tenant's snapshots on this node. |
| DELETE | `/v1/snapshots/{id}` | Delete a snapshot no branch, hibernated VM, or fork still needs. |
| POST | `/v1/restore` | Restore from a `snapshot_id`, routed to the node that holds it. |
| POST | `/v1/execute` | Resolve owner and run a command synchronously, returning the finished record. |
| POST | `/v1/execute_async` | Resolve owner and run a command asynchronously. |
| GET | `/v1/executions/{id}` | Get an execution record stored on the API node that accepted it. |
| PATCH | `/v1/egress/vm/{id}` | Resolve owner and update live egress policy. |
| POST/GET/DELETE | `/v1/ssh-keys[/{key_id}]` | Register, list, and deactivate caller-scoped OpenSSH public keys. |
| POST/GET/DELETE | `/v1/vms/{id}/pty/sessions[/{pty_id}]` | Manage local PTY session records for a VM. |
| POST | `/v1/vms/{id}/pty/sessions/{pty_id}/resize` | Update a PTY session's recorded dimensions. |
| WS | `/v1/vms/{id}/pty/{pty_id}/connect?token=<connect_token>` | Bridge WebSocket PTY bytes to the owning local VMM stream. One connection is active per session; the session can reconnect after disconnect. |
| GET | `/v1/cluster` | Admin-only cluster capacity and health summary. |
| GET | `/v1/usage` | Per-key usage stats from the primary store or local outbox (admin: all keys; user: own). |
| GET | `/v1/audit` | Per-key audit trail from the primary store or local outbox (admin: all keys; user: own). |

Full request and response schemas are in [docs/API.md](docs/API.md).

API request admission is per API node. `TARIT_API_REQUESTS_PER_SECOND` (default
5,000) is a token-bucket rate per configured tenant; all keys for a tenant share
the bucket. Invalid credentials and PTY WebSocket connects without an API key
share a separate fixed bucket and cannot spend authenticated tenants' capacity.
`TARIT_API_MAX_IN_FLIGHT` (default 1,024) caps authenticated handlers globally;
a sole configured tenant can use the full budget, even with multiple keys.
With multiple tenants each may hold at most half (minimum one). The unauthenticated
budget has its own half-sized concurrency cap. Total admitted handlers are thus
bounded by the global authenticated cap plus the unauthenticated cap. A global
cap of one cannot reserve simultaneous capacity for another tenant.

During an exec, `GET /v1/vms/{id}/status` reads the current uptime and vCPU
health directly from the VMM. If it observes a guest shutdown, it takes the
operation gate and confirms the shutdown on the same runtime before recording it.
Balloon, snapshot/fork, pause/suspend/resume, hibernate and
egress-policy updates wait briefly for the local VM's operation gate (up to
100 ms or a quarter of the API request timeout, whichever is shorter). If
the gate stays busy they return 409. Retry after the current operation
finishes. DELETE requests cancellation of an active local exec and waits
for its worker before teardown. Other operations holding the gate can cause
DELETE to return 409. Operations already performing lifecycle
publication or rollback continue after an HTTP timeout; only admission to a
busy VM is rejected. Lifecycle recovery and shutdown keep waiting for their
existing work to finish safely.

Asynchronous execution admission lasts until the command reaches a terminal state.
Set `TARIT_MAX_ASYNC_EXECUTIONS` (default 128) to cap unfinished commands per
API node. The global cap is also bounded by `TARIT_API_MAX_IN_FLIGHT`.
Admission checks the tenant first (`TARIT_MAX_ASYNC_EXECUTIONS_PER_TENANT`,
default 32, capped at half the effective global budget with a minimum of one),
then the VM (`TARIT_MAX_ASYNC_EXECUTIONS_PER_VM`, default 4), then the node.
Excess submissions return 429 with `Retry-After: 1`. These limits apply to
administrators too and are per API node; a global budget of one cannot reserve
concurrent capacity for a second tenant. Waiting behind another operation on a
local VM is bounded by `TARIT_API_REQUEST_TIMEOUT_MS`, separately from the
command's runtime timeout.

The execution polling cache is limited to 1,024 records and 64 MiB; evicted
records remain readable from durable storage. `TARIT_EXECUTION_RETENTION_HOURS`
(default 24; zero disables expiry) applies to terminal records in PostgreSQL,
SQLite and memory, based on `updated_at`. Reads reject expired output immediately,
even before the hourly bounded cleanup runs. Pending/running work is retained.
Execution output belongs to the submitting tenant permanently, even after VM
deletion or UUID reuse. New records also retain the authorized VM creation time.
Legacy SQLite executions without an owner binding are admin-only: inferring an
owner from a possibly reused VM UUID would expose another tenant's output.

For PostgreSQL integration tests, use a disposable database and set
`TARIT_TEST_DATABASE_URL`; set `TARIT_REQUIRE_TEST_DATABASE=1` in CI to fail instead
of skipping the execution regressions when the database URL is missing.
Run `cargo test --locked -p tarit-fleet -p taritd -- --test-threads=1`.

Shares are revoked when their VM is deleted, including when retention frees its
UUID. Recreating that UUID requires new shares. SSH public-key registrations are
matched within the target VM's tenant, so the same public key can be registered
by multiple tenants independently.

## CLI reference

The client subcommands share three global flags: `--base-url <URL>` (env `TARIT_BASE_URL`, default `http://127.0.0.1:8080`), `--api-key <KEY>` (env `TARIT_API_KEY`), and `--json` to print raw JSON responses.

| Command | Purpose |
| --- | --- |
| `taritd` or `taritd serve` | Run the API daemon. |
| `taritd health` | Check API health. |
| `taritd cluster` | Show cluster capacity and health (admin key). |
| `taritd metrics` | Print Prometheus metrics. |
| `taritd vm create [--memory-mib <N>] [--vcpus <N>] [--rootfs <PATH> \| --image <NAME[:TAG]>]` | Create a VM. `--rootfs` and `--image` conflict. |
| `taritd vm list` | List VM records. |
| `taritd vm get <id>` | Show one VM record. |
| `taritd vm delete <id>` | Stop and remove a VM. |
| `taritd vm pause <id>`, `taritd vm resume <id>` | Pause or resume a VM. |
| `taritd vm snapshot <id> [--diff]` | Snapshot a VM; prints the opaque `snapshot_id`. |
| `taritd restore <snapshot_id>` | Restore a VM from a snapshot handle. |
| `taritd exec <id> <command...>` | Run a command in the VM over `POST /v1/execute`; exits with the command's exit code. |
| `taritd image build --oci <OCI_REF> --name <NAME[:TAG]> [--size <MIB>]` | Build and register a rootfs image; size defaults to 1024 MiB and bounds OCI unpack work. |
| `taritd image ls` | List registered images. |
| `taritd image rm <NAME[:TAG]>` | Remove an unreferenced image. |
| `taritd image gc [--older-than-days <DAYS>] [--pattern <PATTERN>] [--dry-run]` | Remove unreferenced images older than a threshold (default 7 days). |
| `taritd ssh-key add <FILE\|->` | Register an OpenSSH public key from a file, or from stdin with `-`. |
| `taritd ssh-key list` | List active SSH keys. |
| `taritd ssh-key rm <key_id>` | Remove an SSH key. |
| `taritd pty <id> [--shell <S>]` | Attach an interactive PTY over WebSocket. |
| `taritd ssh <id> [--ssh-host <HOST>] [--ssh-port <PORT>] [ssh options...] [command...]` | Open the VM through the SSH gateway. Host and port default from `TARIT_SSH_GATEWAY_ADDR` (`127.0.0.1:2222`). Options go before the destination; the first other word (or anything after `--`) is the remote command. With `-i`, only that key is offered. |

## Environment variable reference

| Variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `TARIT_API_KEY` | Required if no multi-key config | none | Backward-compatible single public API key. It maps to tenant `default`, role `admin`, and unlimited VMs. Empty values are rejected. |
| `TARIT_API_KEYS` | Required if no `TARIT_API_KEY` or TOML keys | none | Comma-separated multi-key config: `key:tenant:role:max_vms`. Roles are `admin` or `user`; `max_vms=0` means unlimited. Example: `key1:tenantA:user:20,key2:tenantB:admin:0`. |
| `TARIT_LISTEN` | No | `0.0.0.0:8080` | Socket address the HTTP server binds. |
| `TARIT_HOST_ID` | No | `hostname` or `localhost` | Stable node identity used in local records and fleet ownership. |
| `TARIT_VMM_BIN` | No | `vmm` (looked up on `PATH`) | Path to the rust-vmm based `vmm` binary. |
| `TARIT_KERNEL` | No | `/tmp/vmlinux.microvm` | Default guest kernel path used when create omits `kernel_path`. |
| `TARIT_ROOTFS` | No | `/tmp/debian-rootfs.ext4` | Default rootfs path used when create omits `rootfs_path`. |
| `TARIT_SOCKET_DIR` | No | `~/.taritd/sockets` | Directory for one VMM UDS per VM. |
| `TARIT_DB` | No | `~/.taritd/fleet.db` | Node-local SQLite database path. |
| `TARIT_NET_STATE` | No | `<TARIT_DB>.net.json` | Persistent per-VM tap/IP slot map used when `TARIT_ENABLE_NET=true` so restarts reuse/free `/30` slots safely. |
| `TARIT_IMAGES_DIR` | No | `~/.taritd/images` | Directory for registered immutable rootfs images built by `taritd image build`. |
| `TARIT_MAX_VMS` | No | vCPU ceiling, at least `32` | Max concurrent local VM slots, including warm pool reservations. |
| `TARIT_MAX_VCPUS` | No | `64`, or physical cores times `TARIT_CPU_OVERCOMMIT` when warm pool is enabled | Advertised local vCPU ceiling. |
| `TARIT_MAX_MEMORY_MIB` | No | `65536` | Advertised local memory ceiling in MiB. |
| `TARIT_PEER_SECRET` | Cluster: yes | random local-only value | Key for peer request HMACs; never sent on the wire. Explicit values must be at least 32 characters and cannot use the development default. |
| `TARIT_DATABASE_URL` | No | unset | PostgreSQL fleet registry URL. Set to enable distributed cluster mode. |
| `TARIT_RDS_CA_FILE` | No | unset | Extra CA bundle loaded for PostgreSQL TLS, used by RDS deployments. |
| `TARIT_RPC_ADDR` | Cluster: yes | `http://<listen-ip>:<listen-port>` | HTTPS origin advertised to peers in the fleet registry. Must reach this node's `TARIT_PEER_LISTEN`. |
| `TARIT_PEER_LISTEN` | Cluster: yes | unset | Dedicated listener for peer routes (`/internal/v1/*`). |
| `TARIT_PEER_TLS_CERT` / `TARIT_PEER_TLS_KEY` / `TARIT_PEER_TLS_CLIENT_CA` | Cluster: yes | unset | Mutual TLS on the peer listener: this node's certificate and key, and the CA bundle trusted for peers. Optional only with `TARIT_ALLOW_INSECURE_PEER_HTTP=1` on an isolated development network. |
| `TARIT_ENABLE_NET` | No | `false` | Enable per-VM TAP, IPv4 `/30` addressing, nftables NAT, and fail-closed TAP ingress filtering. Requires `CAP_NET_ADMIN`. |
| `TARIT_ROOTFS_READONLY` | No | `false` | Attach rootfs read-only and rewrite `root=/dev/vda rw` to `ro`. Use for shared immutable images. |
| `TARIT_ADMISSION_TIMEOUT_MS` | No | `60000` | How long create waits and retries when the cluster is full before returning 429. |
| `TARIT_REAP_ON_SHUTDOWN` | No | `true` | On SIGTERM/SIGINT, stop all local `vmm serve` children and remove their sockets/overlays after HTTP drain. Set `false` only for debugging. |
| `TARIT_VM_CGROUP_PARENT` | No | unset | Dedicated cgroup v2 parent for per-VM CPU, memory, PID, and optional I/O enforcement. |
| `TARIT_VM_CGROUP_PIDS_MAX` | No | `1024` | Per-VM `pids.max` when cgroup enforcement is enabled. |
| `TARIT_VM_IO_READ_BPS_MAX` / `TARIT_VM_IO_WRITE_BPS_MAX` | No | unset | Rootfs and overlay block bandwidth limits. Requires `TARIT_VM_CGROUP_PARENT`. |
| `TARIT_VM_IO_READ_IOPS_MAX` / `TARIT_VM_IO_WRITE_IOPS_MAX` | No | unset | Rootfs and overlay block IOPS limits. Requires `TARIT_VM_CGROUP_PARENT`. |
| `TARIT_VM_NET_INGRESS_BPS_MAX` / `TARIT_VM_NET_EGRESS_BPS_MAX` | No | unset | Per-TAP guest ingress and egress limits. Requires `TARIT_ENABLE_NET=true`. |
| `TARIT_DISK_BYTES_HIGH_WATERMARK` / `TARIT_DISK_BYTES_LOW_WATERMARK` | No | unset | Absolute used-byte thresholds for pressure entry and recovery. Both must be set together. |
| `TARIT_DISK_INODES_HIGH_WATERMARK` / `TARIT_DISK_INODES_LOW_WATERMARK` | No | unset | Absolute used-inode thresholds for pressure entry and recovery. Both must be set together. |
| `TARIT_ARTIFACT_GC_INTERVAL_SECS` | No | `30` | Disk-pressure refresh and owned-artifact sweep interval. |
| `TARIT_ARTIFACT_GC_MIN_AGE_SECS` | No | `300` | Minimum age for collection of unreferenced Tarit-owned artifacts. |
| `TARIT_CONFIG` | No | `~/.taritd/config.toml` | Optional TOML file for warm-pool configuration. Missing file is allowed. |
| `TARIT_WARM_POOL` | No | `true` | Warm-pool replenishment. `1` or `true` keeps it on; any other value turns it off. |
| `TARIT_WARM_POOL_TARGET` | No | `8` for the default class | Override target count for the first warm-pool class. If watermarks are unset, effective hard/low/high watermarks derive from this target. |
| `TARIT_WARM_POOL_HARD_FLOOR` | No | derived from target | Override the emergency minimum for the first warm-pool class. Must be `<= low_watermark`. |
| `TARIT_WARM_POOL_LOW_WATERMARK` | No | derived from target | Refill the first warm-pool class only after depth drops below this watermark. Must be `<= target`. |
| `TARIT_WARM_POOL_HIGH_WATERMARK` | No | derived from target | Safety ceiling for the first warm-pool class. Must be `>= target`. |
| `TARIT_WARM_POOL_RESTORE` | No | `true` | Restore-from-golden replenishment for the first warm-pool class. Any value other than `1` or `true` refills by cold boot; use TOML for multiple classes. |
| `TARIT_REFILL_CGROUP` | No | unset | Optional cgroup v2 directory for refill-spawned `vmm serve` children, e.g. `/sys/fs/cgroup/taritd-refill`. If unset or unavailable, refill continues without cgroup placement. |
| `TARIT_REFILL_CPU_WEIGHT` | No | `10` | Low cgroup v2 `cpu.weight` assigned to the refill cgroup; live-created VMs keep the default cgroup weight. |
| `TARIT_CPU_OVERCOMMIT` | No | `4.0` | Warm-pool CPU overcommit ratio. |
| `TARIT_WARM_POOL_ROOTFS` | No | unset | Override rootfs for the first warm-pool class. |
| `TARIT_WARM_POOL_IMAGE` | No | unset | Override rootfs for the first warm-pool class by registered image `name[:tag]`. |
| `TARIT_WARM_POOL_LEARN_CLASSES` | No | `4` | Most warm classes learned for registered images and shapes in demand; `0` turns learning off. |
| `TARIT_WARM_POOL_LEARN_TARGET` | No | `8` | Warm VMs kept ready per learned class. |
| `TARIT_WARM_POOL_LEARN_IDLE_SECS` | No | `1800` | Retire a learned class after this long without a create. |
| `TARIT_WARM_POOL_PREWARM` | No | unset | Command the first warm-pool class's golden VM runs before its snapshot, e.g. `node -e 0` for a Node image. |
| `TARIT_REGION` | No | `local` | Topology label included in autoscaler decisions. |
| `TARIT_ZONE` | No | same as `TARIT_REGION` | Topology label included in autoscaler decisions. |
| `TARIT_CLOUD` | No | `onprem` | Topology label included in autoscaler decisions. |
| `TARIT_AUTOSCALE` | No | `false` | Enable leader-elected autoscaler. Accepts `1` or `true`. |
| `TARIT_AUTOSCALE_MIN` | No | `1` | Minimum healthy node count. |
| `TARIT_AUTOSCALE_MAX` | No | `10` | Maximum healthy node count. |
| `TARIT_AUTOSCALE_OUT_FREE_VCPUS` | No | `2` | Scale out when aggregate free vCPUs falls below this. |
| `TARIT_AUTOSCALE_IN_FREE_VCPUS` | No | `64` | Scale in when aggregate free vCPUs is above this. |
| `TARIT_AUTOSCALE_PROVIDER_CMD` | No | unset | Shell command invoked by the autoscaler. The decision JSON is available as `$1` in the shell command. |
| `TARIT_SSH_GATEWAY` | No | `false` | Enable the embedded SSH gateway. Accepts `1` or `true`. |
| `TARIT_SSH_GATEWAY_ADDR` | No | `127.0.0.1:2222` | Socket address for `ssh <vm_id>@<host> -p <port>` PTY access. |
| `TARIT_SSH_GATEWAY_HOST_KEY` | No | `~/.taritd/ssh_host_ed25519` | OpenSSH Ed25519 host key path. Generated with `0600` permissions if missing. |

## SSH gateway

When enabled, the embedded gateway authenticates registered OpenSSH public keys
for supported algorithms (RSA client keys are not supported), treats the SSH
username as the target VM UUID, verifies that the key owner created/restored
that VM, and bridges the SSH channel to the same PTY stream used by the WebSocket
PTY API:

```sh
export TARIT_SSH_GATEWAY=1
export TARIT_SSH_GATEWAY_ADDR='0.0.0.0:2222'
./target/release/taritd

ssh -p 2222 -i ~/.ssh/tarit -o IdentitiesOnly=yes <vm_id>@<taritd-host>
```

The gateway answers every offered key the same way and checks a key against
the registry only after the client has signed with it, so which keys are
registered cannot be probed without holding them. A wrong key is rejected
without delay; a client that tries several agent keys first signs once with
each. Offering only the registered key (`-i ... -o IdentitiesOnly=yes`) avoids
that; `taritd ssh <id> -i KEY [ssh options] [command]` adds `IdentitiesOnly`
for you.

Optional warm-pool TOML shape:

```toml
[api_keys]
"key1" = { tenant = "tenantA", role = "user", max_vms = 20 }
"key2" = { tenant = "tenantB", role = "admin", max_vms = 0 } # unlimited

[warm_pool]
enabled = true
cpu_overcommit = 4.0
replenish_concurrency = 4
refill_cgroup = "/sys/fs/cgroup/taritd-refill"
refill_cpu_weight = 10

[[warm_pool.class]]
vcpus = 1
memory_mib = 256
hard_floor = 4
low_watermark = 6
target = 8
high_watermark = 10
restore = true
rootfs = "/var/lib/taritd/rootfs.ext4"
# or: image = "node20"
# prewarm = "node -e 0"
```

With `restore = true`, `taritd` cold-boots one ready golden VM for the class,
takes a snapshot, tears down the builder, then refills that class by restoring
clones from the golden. Before its snapshot the golden runs `true`, so clones
start with the guest shell in their page cache, or the class's `prewarm`
command, which can do the same for an image's runtime; a failing command fails
the golden. Each restored clone receives its own writable CoW overlay; `restore = false` keeps the bounded cold-boot refill path. Refill starts
only below `low_watermark`, fills back to `target`, and uses the optional
low-weight refill cgroup when `TARIT_REFILL_CGROUP`/`refill_cgroup` is set.

Configured classes are not the only ones. taritd keeps a pool for each
registered image (the newest few at startup, and any registered later), and
learns any other shape creates ask for: the first such create boots cold, the
following ones come from a pool built for it. A learned class that goes
unused for `TARIT_WARM_POOL_LEARN_IDLE_SECS` is retired and its golden
snapshot deleted. `GET /v1/warm-pool` lists learned classes with
`"learned": true`.

## Image registry

`taritd image build --oci <ref> --name <name>[:tag]` uses
`$TARIT_VMM_BIN pull --agent <ref> <out.ext4>`, runs `e2fsck -fy`, stores the
rootfs under `TARIT_IMAGES_DIR`, and registers it in the node-local SQLite DB.
Create requests can use `--image <name>[:tag]` (or JSON `image`) instead of a raw
`rootfs_path`; warm-pool classes can set `image = "name[:tag]"`.

An image can carry a prewarm command, which the golden VM of that image's
warm pool runs before its snapshot. Sandboxes then start with the runtime
already in their page cache: on the reference host the first `node -v` in a
fresh `node:22` sandbox dropped from about 45 ms (22 MiB read from disk) to
13 ms (no reads). Set it at build time with `--prewarm`, or later with
`taritd image prewarm`; a running taritd rebuilds that image's golden within
seconds.

```sh
taritd image build --oci node:20-slim --name node20 --size 2048 --prewarm 'node -e 0'
taritd image prewarm node20 'node -e 0'   # or with no command, to clear it
taritd image ls
taritd vm create --image node20 --vcpus 1 --memory-mib 256
taritd image rm node20
taritd image gc --older-than-days 7 --dry-run
```

Image build verifies OCI descriptor size and SHA-256 before extraction. Layer,
compressed-byte, expanded-byte, entry-count, file-size, and path-length limits
are derived from `--size`; a rejected image is not registered or published.

## More documentation

- [Quickstart](docs/QUICKSTART.md)
- [Configuration reference](docs/CONFIGURATION.md)
- [Architecture](docs/ARCHITECTURE.md)
- [API](docs/API.md)
- [Operations](docs/OPERATIONS.md)
- [Resilience and scale scenarios](docs/RESILIENCE.md)
- [Usage stats and audit trail](docs/USAGE-AND-AUDIT.md)
- [Autoscaling](docs/AUTOSCALING.md)
- [Warm pool replenishment](docs/REPLENISHMENT.md)
- [VM isolation](docs/ISOLATION.md)
