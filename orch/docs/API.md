# API reference

This document reflects the Rust handlers in `crates/taritd/src/api.rs` and `crates/taritd/src/internal.rs`. The [OpenAPI contract](../openapi.yaml) lists public operations and wire schemas. This guide explains selected endpoints and fleet behavior.

## Authentication

| Surface | Header | Applies to |
| --- | --- | --- |
| Public API | `X-API-Key: <api key>` | All `/v1/*` routes. Keys resolve to a tenant and role. |
| PTY WebSocket | `?token=<connect_token>` | `/v1/vms/{id}/pty/{pty_id}/connect`. The session token comes from the create-session response and expires after 5 minutes without a connection. |
| Peer API | target-bound request HMAC derived from `TARIT_PEER_SECRET` | All `/internal/v1/*` routes. The shared key is never sent. |
| Unauthenticated | none | `/health`, `/livez`, `/startupz`, `/readyz`, `/openapi.yaml`, `/docs`. |

Error responses from public handlers use:

```json
{ "error": "message" }
```

Some errors add a machine-readable `code` next to `error`. Clients should
ignore codes they do not recognise; a body without `code` is the plain error
above. The codes so far are `busy`, described below, and `no_warm_vm`, for a
create with [`warm_only`](#warm-vms-only):

```json
{ "error": "conflict: VM <id> is busy with another operation", "code": "busy" }
```

### Busy VM

Each VM has one operation gate. Snapshot, fork (on the source VM), balloon
reads and updates, pause, suspend, resume, hibernate, egress-policy updates
and the live `/status` probe wait for it briefly: up to 100 ms or a quarter
of the API request timeout, whichever is shorter. A synchronous execute waits
until it would outlive the API request deadline. If another operation still
holds the gate, the request returns `409` with `"code": "busy"` and leaves the
VM unchanged. Retry after the current operation finishes. A snapshot or fork
holds the source's gate for its whole capture, typically hundreds of
milliseconds, so concurrent snapshots or forks of one VM get this answer.
`DELETE /v1/vms/{id}` returns it too when an operation other than an exec
holds the gate. The `error` text is unchanged from earlier releases; match on
`code`, not on the text.

The peer HMAC middleware returns a bare `401 Unauthorized` with no JSON body.
If a peer rejects the forwarding worker's session, the public API returns
`503`. The caller can retry through another healthy worker with the same key.

API keys are configured either with legacy `TARIT_API_KEY` (tenant `default`,
role `admin`, unlimited VMs), `TARIT_API_KEYS="key:tenant:role:max_vms,..."`,
or `[api_keys]` in `TARIT_CONFIG`:

```toml
[api_keys]
"key1" = { tenant = "tenantA", role = "user", max_vms = 20 }
"key2" = { tenant = "tenantB", role = "admin", max_vms = 0 }
```

Roles are `admin`, `user` or `service`. A `max_vms` of zero means unlimited.
Taritd hashes raw keys in memory before comparison. User keys see and act on
their tenant's VMs. Admin keys can call admin-only routes such as `/v1/cluster`.

A service key must send `X-Tarit-On-Behalf-Of: <namespace>.<name>` on each
authenticated request. The key's configured tenant supplies the namespace.
Taritd checks the asserted tenant's ownership and VM quota. For a tenant
without a direct key it uses the service key's quota. A missing or
out-of-namespace assertion returns `403`. A repeated or malformed assertion,
or one longer than 256 bytes, returns `400`. Admin and user keys ignore this
header.

Service requests to `/v1/execute`, `/v1/execute_async`, PTY routes and
`POST /v1/ssh-keys` return `403` unless `TARIT_SERVICE_SHELL_ACCESS=1`.
See [Service keys](CONFIGURATION.md#service-keys).

## Common data types

### `VmRecord`

```json
{
  "id": "uuid",
  "status": "creating|running|paused|suspended|hibernated|stopped|error",
  "revision": 3,
  "startup_path": "cold|warm|snapshot_restore",
  "memory_mib": 256,
  "vcpus": 1,
  "created_at": "2026-07-02T00:00:00Z",
  "updated_at": "2026-07-02T00:00:01Z",
  "labels": { "user": "u-123" }
}
```

`labels` is in the answers to a create, a list and a read of one VM, if the VM
has any. This public representation deliberately omits the physical host id, tenant
ownership metadata, kernel/rootfs/socket paths, kernel command line, and VMM
process id. Those fields exist only in node persistence and authenticated peer
RPC. Successfully deleted records are not returned by list or get.

### `LiveVmStatus`

Returned by the public status endpoint after sanitizing the owning VMM's live
status. It is not the stored record returned by `GET /v1/vms/{id}`.

```json
{
  "state": "created|running|paused|suspended|stopped",
  "uptime_ms": 1037,
  "vcpus": 1,
  "mem_mib": 256,
  "vcpu_alive": true
}
```

### `ExecutionRecord`

```json
{
  "id": "uuid",
  "vm_id": "uuid",
  "command": "echo hello",
  "timeout_ms": 30000,
  "status": "pending|running|completed|failed",
  "exit_code": 0,
  "stdout": "hello\n",
  "stderr": "",
  "duration_ms": 42,
  "error": null,
  "created_at": "2026-07-02T00:00:00Z",
  "updated_at": "2026-07-02T00:00:01Z"
}
```

When pending or running, result fields are usually `null`.

## Public endpoints

### `GET /health`

No authentication. Used by load balancers.

Response `200`:

```json
{ "status": "ok" }
```

### `GET /metrics`

Requires an admin API key. Returns Prometheus text exposition metrics for the
local `taritd` process. Includes `taritd_tenant_vms{tenant="..."}` for local
active VM counts by tenant, plus bounded PTY metrics for active connections,
configured global/tenant/VM limits, and admission rejections by scope. The
`tenant` and per-VM `vm_id` labels are a stable short hash by default so scraping
cannot enumerate tenant or VM identities; set
`TARIT_METRICS_EXPOSE_TENANT_LABELS=1` to expose raw values on a trusted network.
PTY samples are `taritd_pty_active_connections`,
`taritd_pty_connection_limit{scope="..."}`, and
`taritd_pty_admission_rejections_total{scope="..."}`; their scope label is one
of `global`, `tenant`, or `vm` and never contains an identity.

Response `200`: `text/plain; version=0.0.4`.

### `GET /openapi.yaml`

No authentication. Returns the bundled OpenAPI YAML with `http://localhost:8080` rewritten from the request `Host` header.

Response `200`: `application/yaml`.

### `GET /docs`

No authentication. Returns Swagger UI HTML that loads `/openapi.yaml`.

Response `200`: `text/html`.

### Port shares

Port-share control routes use `X-API-Key` and are separate from the guest
gateway. The gateway listener requires `TARIT_SHARE_LISTEN`,
`TARIT_SHARE_DOMAIN`, and `TARIT_SHARE_TOKEN_KEY`; it accepts requests for
`<slug>.<TARIT_SHARE_DOMAIN>` and is not an API-key route. Disabling only
`TARIT_SHARE_LISTEN` leaves the control routes below available on the normal
API listener. See [CONFIGURATION.md](CONFIGURATION.md) and
`deploy/Caddyfile.shares.example`.

`ShareRecord`:

```json
{
  "id": "uuid",
  "slug": "lowercase-dns-label",
  "owner_key": "tenant-a",
  "vm_id": "uuid",
  "guest_port": 8080,
  "visibility": "private",
  "token_version": 0,
  "revoked_at": null,
  "created_at": "2026-07-12T00:00:00Z",
  "updated_at": "2026-07-12T00:00:00Z"
}
```

Visibility is `private` or `public`; omitted create visibility defaults to
`private`, while omitted update visibility preserves the existing value.
`guest_port` must be in `1..=65535`. Create and update bodies reject unknown
fields.

| Method | Path | Success | Behavior |
| --- | --- | --- | --- |
| `POST` | `/v1/shares` | `201 ShareRecord` | Create a share for a running VM the caller can access. |
| `GET` | `/v1/shares` | `200 ShareRecord[]` | List shares owned by the caller's tenant. |
| `GET` | `/v1/shares/{id}` | `200 ShareRecord` | Get a share owned by the caller's tenant, or any share with an `admin` API key. |
| `PATCH` | `/v1/shares/{id}` | `200 ShareRecord` | Update the VM, guest port, and/or visibility. |
| `DELETE` | `/v1/shares/{id}` | `204` | Revoke a share. |
| `POST` | `/v1/shares/{id}/tokens` | `200 ShareTokenResponse` | Issue a private-share gateway token. |

User API keys can access only their tenant's existing shares. An `admin` API
key can get, update, revoke, or issue a token for an existing share in any
tenant; listing remains scoped to the caller's tenant.

Create request:

```json
{
  "vm_id": "uuid",
  "guest_port": 8080,
  "visibility": "private"
}
```

Update request fields are all optional:

```json
{
  "guest_port": 3000,
  "visibility": "public"
}
```

The replacement `vm_id`, when supplied, must identify a running VM accessible
to the caller and owned by the same tenant as the share. A revoked share cannot
be updated. Changing `vm_id`, `guest_port`, or `visibility` increments
`token_version` and invalidates all previously issued private-share tokens.
Revocation also increments `token_version`, sets `revoked_at`, removes the
share from the gateway, and is idempotent for an authorized caller.

Only active private shares can issue tokens:

```json
{
  "token": "base64url-payload.base64url-signature",
  "expires_at": "2026-07-12T00:05:00Z"
}
```

Use the token only in the guest request header:

```text
X-Tarit-Share-Token: <token>
```

The gateway rejects absent, malformed, duplicate, expired, or
token-version-mismatched private tokens with `401`; revoked shares return
`404` before token verification. Tokens expire at
`expires_at`, which is issuance time plus `TARIT_SHARE_TOKEN_TTL_SECS`. Public
shares do not need a token; share tokens are not accepted in query parameters.
For `POST /v1/shares/{id}/tokens`, `400` means an invalid identifier or a
request for a public or revoked share; an unknown share is `404`.

The gateway bounds concurrent share work on each node: at most 256 requests in
flight (including unknown-slug lookups), 32 per share-owning tenant and 8 per
share. A request over any of these limits gets `429 Too Many Requests` with
`{ "error": "too many share requests" }` and is not queued; retry later. HTTP
responses hold their slot until the body is finished, and WebSocket
connections hold it for the life of the connection. A request forwarded to the
VM's owner node also counts against the owner node's limits; when the owner
node is full the client still gets `429`. Share authorization that takes longer than 10
seconds returns `503`. See
[share-gateway-admission.md](share-gateway-admission.md).

Share control error bodies are JSON: `{ "error": "..." }`. Across the six
control operations, `400` means an invalid identifier or request body (plus
the public/revoked token cases above), `401`
means a missing or invalid API key, `403` means another tenant's share or VM,
`404` means an unknown share or VM, `409` means a revoked share, non-running VM,
or mutation conflict, and `503` means the share owner, share service, or audit
service is unavailable. `GET /v1/shares` can return `200`, `401`, or `503`;
other statuses apply only where their operation can produce that condition.

### `POST /v1/vms`

Create a VM owned by the caller's tenant. The receiving node tries local warm or cold capacity first, then all healthy peers with capacity. If the tenant is at its configured VM quota, the response is `403 Forbidden`. If the whole visible cluster remains full for the admission window, it returns `429 Too Many Requests` with `Retry-After: <seconds>`.

Request:

```json
{
  "memory_mib": 256,
  "vcpus": 1,
  "image": "registered-image:tag",
  "egress": { "allowlist": ["0.0.0.0/0:443/tcp", "10.0.0.2/32:53/udp"], "allow_existing": false },
  "idle_timeout_secs": 300,
  "volumes": [{ "volume_id": "uuid", "mode": "read_write" }]
}
```

Defaults from `tarit-types` and `Config`:

| Field | Default |
| --- | --- |
| `id` | generated UUID |
| `memory_mib` | `256` |
| `vcpus` | `1` |
| `kernel_path` | `TARIT_KERNEL`; admin-only override |
| `image` | unset; when present it resolves through the node-local image registry and cannot be combined with `rootfs_path` |
| `rootfs_path` | `TARIT_ROOTFS`; admin-only override; empty string disables rootfs |
| `cmdline` | default virtio block kernel cmdline when rootfs exists, otherwise `console=ttyS0 panic=1` |
| `idle_timeout_secs` | unset: never hibernated for being idle. See [Idle timeout](#idle-timeout-v1vmsididle-policy). |
| `volumes` | none. Up to 15 persistent volumes, each at most once. See [Volumes](#volumes-v1volumes). |
| `secrets` | none. Names of the tenant's secrets the egress proxy adds to the VM's HTTPS requests; see [Secrets](#secrets-v1secrets-and-v1vmsidsecrets). If they cannot be bound the new VM is removed and the create fails. |
| `egress_exit` | unset: the node's default address. A named egress exit the VM's traffic leaves from; see [Egress exits](#egress-exits-v1egress-exits-and-v1vmsidegress-exit). |
| `env` | none. Environment variables for every command and shell in the VM; see [Environment](#environment-v1vmsidenv). |
| `labels` | none. Labels to find the VM by; see [Labels](#labels-v1vmsidlabels). |
| `record` | `false`. Record the VM's commands, shells and file operations; see [Recordings](#recordings-v1vmsidrecordings). |
| `warm_only` | `false`. Take a VM that waits in this node's warm pool, or refuse at once; see [Warm VMs only](#warm-vms-only). |
| `egress` | unset. With `TARIT_ENABLE_NET=1` a VM can reach nothing until it has an egress policy; set one here (same form as `PATCH /v1/egress/vm/{id}`) to create the VM with it. An invalid policy is rejected with `400` before anything is created, and if it cannot be applied the new VM is removed and the create fails. |

A fork inherits its source's egress policy. Networked guests get the resolvers
in `TARIT_GUEST_DNS`; allow them in the egress policy (for example
`<resolver>/32:53/udp`) for name resolution to work.

Response `201`: `VmRecord`, with the VM's labels as they are stored. A caller
that lets taritd choose the VM can match the answer to its request by a label of
its own. While a fleet is upgraded, the answer has them only if both the node
that receives the create and the one that runs the VM have this release;
`GET /v1/vms/{id}` has them on either.

Status codes:

| Status | Meaning |
| --- | --- |
| `201` | VM created locally or on a peer. |
| `400` | Malformed request body or other bad request. |
| `401` | Missing or wrong `X-API-Key`. |
| `403` | Tenant VM quota reached. |
| `409` | Requested VM id already exists or another genuine state conflict occurred. |
| `429` | Cluster stayed at capacity until `TARIT_ADMISSION_TIMEOUT_MS`, or no VM in the warm pool fits a create with `warm_only` (code `no_warm_vm`); includes `Retry-After` in seconds. |
| `500` | VMM, peer, fleet, or internal failure. |

#### Warm VMs only

With `"warm_only": true` a create takes a VM that waits in the warm pool, or is
refused at once. Use it to ask the next of several nodes instead of waiting for
a cold start. The refusal is `429` with `Retry-After` and its own code:

```json
{ "error": "no warm VM: every warm VM of this shape is taken or still being prepared", "code": "no_warm_vm" }
```

- The answer is the same whatever the reason, and `error` names it: the node
  keeps no pool or none of this shape, its VMs are taken, still being prepared
  or fail to start, the node is cordoned, or the request has `id`, `volumes` or
  `egress_exit`, which a warm VM cannot be given. Egress, labels, environment,
  secrets, recording and an idle timeout are set as the VM is handed over and
  rule none out. Match on `code`, not on the text.
- Nothing is created: no VM, event or audit record, and
  `taritd_vm_create_errors_total` does not count it. No VM is booted or restored
  for the request, and a shape the node does not know is not learned from it.
  For a class already learned it counts as use. The pool refills as it always
  does.
- A refusal is not remembered. The same request may succeed later.
- `no_warm_vm` is only given when no VM was recorded or started. Any other
  failure keeps the error it has without the field, which can be another `429`.
- A request that is wrong for another reason too, such as an unknown image or a
  tenant at its quota, can get that error or `no_warm_vm`. Which of them comes
  first is not promised.
- A refused request can briefly hold a place in the tenant's quota.
- A refusal can show whether the node keeps a shape.
- In a fleet, `warm_only` asks the node that receives the request and no other.
  It is never forwarded to a peer. To try the others, send it to each.
- Releases without this field: 0.2.0 to 0.2.2 refuse the request with `422`
  and a plain-text body that names the unknown field `warm_only`. 0.1 releases
  ignore it and may boot a VM. A VM that came from the pool has
  `"startup_path": "warm"` in the answer. Any other value, or none, means that
  the field was ignored.

### `GET /v1/vms`

Return an array of public [VM records](#vmrecord). Fleet mode reads
PostgreSQL across nodes. Single-host mode reads the local cache. A user key
sees its tenant’s records and a service key sees those of the tenant named in
`X-Tarit-On-Behalf-Of`. Admin keys see all tenants. Stopped VMs are omitted.
Physical host IDs and paths stay private.

Status codes are `200`, `401` and `500`.

### `GET /v1/vms/{id}`

Resolve owner through the fleet registry and return the VM record from the owner.

User keys can only read VMs owned by their tenant; otherwise the response is
`403 Forbidden`. Admin keys can read any tenant's VM.

Response `200`: `VmRecord`.

Status codes:

| Status | Meaning |
| --- | --- |
| `200` | VM found. |
| `401` | Missing or wrong `X-API-Key`. |
| `403` | VM belongs to a different tenant. |
| `404` | No visible active VM with that ID. |
| `500` | Internal store or protocol failure. Details are not exposed. |
| `503` | The owning host is unhealthy, stale, or unavailable, or the VM is in a [lifecycle transition](#lifecycle-transition). |

#### Lifecycle transition

While the VM is hibernating, or its lifecycle is being reconciled after it
stopped or after a failed operation, the stored record is not a reliable
account of the VM, so the request returns `503` with
`{ "error": "service unavailable" }` and no `Retry-After` header. Nothing has
changed and the answer is retryable: retry after a short delay, and the record
is returned once the transition finishes, typically within a second or two.
Idle hibernation (see [Idle timeout](#idle-timeout-v1vmsididle-policy)) starts
on its own, so a client polling a VM that has an idle timeout can get this
answer without having asked for a transition. The body is the same as for
the other `503` answers and carries no `code`.

### `GET /v1/vms/{id}/status`

Resolve owner through the fleet registry and query the owning VMM over its Unix socket for live status.

Response `200`: `LiveVmStatus`.

This differs from `GET /v1/vms/{id}`: `/status` reports sanitized live state,
uptime, shape, and `vcpu_alive`; it does not expose the VMM's kernel path or
device configuration.

During a guest command, the probe reads fresh status directly from the VMM.
If the guest has shut down, Tarit takes the VM's operation lock and checks
the same runtime again before recording the shutdown and ending billing.
That confirmation can return `409` if the lock stays busy.

Status codes: `200`, `401`, `403`, `404`, `409` (runtime changed, VM outside a live state, or shutdown confirmation busy), `500`, `503`.

### SSH keys

All SSH key records are scoped to the caller's tenant.
RSA keys remain valid for guest authorized-key injection but cannot authenticate
to the SSH gateway.

`POST /v1/ssh-keys`

Request:

```json
{ "public_key": "ssh-ed25519 AAAA... comment" }
```

Response `201`:

```json
{
  "id": "uuid",
  "fingerprint": "SHA256:...",
  "key_type": "ssh-ed25519",
  "created_at": "2026-07-02T00:00:00Z"
}
```

`GET /v1/ssh-keys` response `200`:

```json
{ "keys": [] }
```

`DELETE /v1/ssh-keys/{key_id}` response `204`: no body.

Status codes: `200`, `201`, `204`, `400`, `401`, `404`, `500`.

### PTY sessions and WebSocket attach

PTY sessions live on the VM's owning node. In a fleet, any healthy node forwards session requests and WebSocket connections to the owner, so no load-balancer stickiness is needed. Nodes are upgraded from v0.2.0 all at once (see [Upgrading from v0.2.0](OPERATIONS.md#upgrading-from-v020)).

`POST /v1/vms/{id}/pty/sessions`

Request:

```json
{ "cols": 80, "rows": 24, "shell": "/bin/bash" }
```

Response `201`:

```json
{ "pty_id": "uuid", "cols": 80, "rows": 24, "connect_token": "..." }
```

`connect_token` is a per-session secret. Pass it as the `token` query parameter
when attaching over the WebSocket route below. It expires five minutes after
creation or the most recent disconnect.

Additional REST routes:

| Method | Path | Response |
| --- | --- | --- |
| `GET` | `/v1/vms/{id}/pty/sessions` | `{ "sessions": [...] }` |
| `GET` | `/v1/vms/{id}/pty/sessions/{pty_id}` | PTY session record |
| `DELETE` | `/v1/vms/{id}/pty/sessions/{pty_id}` | `204` no body |
| `POST` | `/v1/vms/{id}/pty/sessions/{pty_id}/resize` | `{ "pty_id": "uuid", "cols": N, "rows": N }` |

`WS /v1/vms/{id}/pty/{pty_id}/connect?token=<connect_token>` upgrades to a WebSocket. It authenticates with the session's `connect_token`, not the API key. One connection may be active for a session at a time; after disconnect, the same session may reconnect for another five minutes. Before upgrading, taritd reserves the configured global, authenticated-tenant, and VM active-connection capacity. Capacity rejection returns HTTP `429` without invalidating the token. Binary messages are raw PTY bytes. Text messages are JSON controls: client-to-server `{"type":"resize","cols":N,"rows":N}` and server-to-client `{"type":"exit","exit_code":N}`. VM teardown removes all of its pending and connected session records.

Status codes: `200`, `201`, `204`, `400`, `401`, `404`, `409`, `429`, `500`. A bad, missing, expired, or unknown connect token is rejected with HTTP `401` before upgrade. A second concurrent connection or deletion of a connected session returns `409`. Post-upgrade failures close the socket with `1013` when the VM is unavailable on this node and `1011` for attach or stream errors.

### `DELETE /v1/vms/{id}`

Resolve owner, stop the VM on its owner, mark the owner's local record as `stopped`, release the local scheduler slot, and remove the VM ownership row from `fleet_vms`.

If an exec owns the local VM gate, DELETE requests cancellation and waits for
the worker before teardown. DELETE returns `409` with `"code": "busy"` when
another operation still holds the gate or the worker fails to release it in
time (see [Busy VM](#busy-vm)).

Response `204`: no body.

Status codes: `204`, `401`, `403`, `404`, `409`, `500`.

Note: the local SQLite VM row is not deleted. On the owner, a later local `GET` can still find the stopped record. Other nodes generally cannot find it after `fleet_vms` is cleared.

`DELETE /v1/vms/{id}?checkpoint=true` checkpoints the VM first, as
`POST /v1/vms/{id}/snapshot` would with the name `before delete`, then stops
it, and answers `200` with `{"checkpoint": {"snapshot_id": "...", "name":
"before delete", "parent_snapshot_id": "..."}}`. `POST /v1/restore` starts a
new VM from it. If the checkpoint fails the VM is not deleted. Only the VM's
own tenant may ask for it. A fleet peer forwards the request to the owner.

### `POST /v1/vms/{id}/pause`

Resolve the owner, stop every vCPU, drain and park the block, network, and vsock
workers, then publish the paused state. The public handler does not require a
JSON body.

If a vCPU or device-worker transition fails and the VMM cannot confirm a safe
rollback, it fences the VM paused. The orchestrator observes and durably
records that state before returning the operation failure, allowing a later
explicit resume or delete instead of leaving the control plane marked running.

Response `200`: updated `VmRecord` with `status: "paused"`.

Status codes: `200`, `401`, `403`, `404`, `409` (invalid lifecycle
transition, or [busy](#busy-vm)), `500`.

### `POST /v1/vms/{id}/suspend`

Resolve the owner and capture a coherent in-process suspend image after every
vCPU and guest-memory-writing device worker acknowledges quiescence. Resident
guest RAM is released, but VM ownership, the VMM process, scheduler capacity,
and tenant quota remain reserved.

Response `200`: updated `VmRecord` with `status: "suspended"`.

Status codes: `200`, `401`, `403`, `404`, `409` (invalid lifecycle
transition, or [busy](#busy-vm)), `500`.

### `POST /v1/vms/{id}/hibernate`

Capture and authenticate a live RAM, device, and private-disk artifact, satisfy
the configured replication policy, stop the resident VMM, and release CPU,
memory, cgroup, network, and scheduler capacity. The logical VM and its tenant
ownership remain durable for later activation: the artifact and the records that
name it are synced to disk before the VMM is stopped, so that a reset of the
host does not lose them.

Response `200`: updated `VmRecord` with `status: "hibernated"`.

Status codes: `200`, `401`, `403`, `404`, `409` (VM is not running, or
[busy](#busy-vm)), `500`, `503` (durable artifact or peer lifecycle requirements are unavailable).

### Idle timeout: `/v1/vms/{id}/idle-policy`

A VM with an idle timeout is hibernated once nothing has used it for that long, and is woken by the next request that needs it: exec, files, a PTY or SSH connection, or a share. Hibernation keeps memory and disk, so the VM continues where it stopped. While hibernated it holds no RAM or CPU on the host.

Set the timeout when creating the VM (`"idle_timeout_secs": 300` in `POST /v1/vms`) or later:

```sh
curl -X PUT -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"idle_timeout_secs": 300}' http://127.0.0.1:8080/v1/vms/$VM/idle-policy
```

`idle_timeout_secs` is between `5` and `2592000` (30 days); `null` turns idle hibernation off. `GET` and `PUT` both return:

```json
{ "vm_id": "uuid", "idle_timeout_secs": 300, "in_use": false, "idle_secs": 42 }
```

What counts as use:

- a command (`/exec`, `/v1/execute`) or file transfer in progress,
- an open PTY or SSH connection,
- a share request or WebSocket being proxied to the VM,
- any request that reaches the VM, and setting the policy itself.

A process running inside the guest with none of those open does not keep the VM awake. It is frozen with the VM and continues when the VM wakes, so a long background job should be given a timeout longer than the job, or polled.

An idle VM is hibernated within about a second of its timeout passing. A request that arrives while it is being hibernated waits and then wakes it; it is never served by a VM that is going away. If hibernation fails (for example, no room for the snapshot) the VM keeps running and the attempt is retried after a minute. Each idle hibernation is recorded in the audit log as `hibernate` with `idle_secs` and `idle_timeout_secs` in the detail.

The timeout survives hibernation and wake, including a wake on another fleet node, and is inherited by a fork made on the node that runs the source. A VM restored from a snapshot or branch starts without one. A fleet peer forwards policy requests to the VM owner.

Status codes: `200`, `400` (out of range), `401`, `403`, `404`, `409`.

### `POST /v1/vms/{id}/resume`

Resolve the owner and resume a paused or suspended VM. A hibernated VM is
activated through the fenced single-flight restore path, including normal
placement, artifact verification, network repair, and policy restoration.
Device workers must leave their parked state before vCPUs restart, and the
operation returns only after guest readiness succeeds. The public handler does
not require a JSON body.

Once awake, the VM is a running VM again and, like any other, does not survive
a reset of its host: it is `error` after the reboot. The wake is synced to disk
before the artifact it came from is removed, so after a reset during the wake the
VM is either `error` too, or hibernated and able to wake. If that sync fails the
wake still succeeds, and the artifact stays until the VM is next used.

Response `200`: updated `VmRecord` with `status: "running"`.

Status codes: `200`, `401`, `403`, `404`, `409` (invalid lifecycle state, or
[busy](#busy-vm)), `429` (no placement capacity), `500`, `503` (owner or restore prerequisites are
unavailable).

### Balloon: `/v1/vms/{id}/balloon`

Ask a guest to hand memory back to the host. The target is how much guest RAM
the virtio-balloon driver should give up, not how much the guest keeps: a
512 MiB VM with a target of 128 MiB is left with 384 MiB to use. Setting the
target back to `0` returns the memory to the guest.

```sh
curl -sf -X PUT -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"target_mib": 128}' "$TARIT/v1/vms/$VM/balloon"
curl -sf -H "X-API-Key: $KEY" "$TARIT/v1/vms/$VM/balloon"
```

Both return the balloon state:

```json
{ "target_mib": 128, "actual_mib": 128, "target_pages": 32768, "actual_pages": 32768 }
```

`actual_*` is what the guest has given up so far. It follows the target as the
guest driver inflates or deflates, so read it again rather than assuming the
`PUT` response is final. A guest kernel without `CONFIG_VIRTIO_BALLOON` never
moves it. The guest decides which pages to give up; there is no free-page
reporting, so memory the guest frees later is not returned by itself.

The request is routed to the node that runs the VM, and a `PUT` is audited.

Status codes: `200`, `400` (target larger than the VM's `memory_mib`), `401`,
`403` (another tenant's VM), `404`, `409` (VM is not running or paused).

### `POST /v1/vms/{id}/snapshot`

Resolve the owner and publish an authenticated snapshot behind an opaque UUID.
Host paths, physical host identity, and artifact locators remain private.

The snapshot's files and records are synced to disk before the call answers, so
that a reset of the host does not lose them.

Every snapshot is a standalone full snapshot: it can be restored, forked or
deleted without any other snapshot. Capture is incremental anyway. After the
VM was restored or woken from a snapshot, or after its last snapshot on a node
without VM jails, the guest is paused only to write the memory pages it changed
since then; the rest is copied from that earlier snapshot after the guest
resumes. `diff: true` is accepted and behaves the same way.

Request:

```json
{ "name": "deps-installed" }
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `name` | string | none | A label, 1 to 64 bytes, no control characters. Names need not be unique. |
| `diff` | boolean | `false` | Accepted for compatibility; changes nothing. |

Response `200`:

```json
{
  "snapshot_id": "uuid",
  "parent_snapshot_id": "uuid",
  "name": "deps-installed"
}
```

`parent_snapshot_id` and `name` are omitted when there is none.

Status codes: `200`, `400` (bad `name`), `401`, `403`, `404`, `409` (the
lifecycle state does not support snapshots, the VM has data volumes
attached, or [busy](#busy-vm)), `429` (storage pressure or a busy disk; retry after
the specified delay), `500`.

#### Snapshots as checkpoints

Snapshots form a tree. Each VM has a head: the snapshot it currently descends
from. A new snapshot's parent is the VM's head, and the new snapshot becomes
the head. The head also moves when the VM is rolled back, and a VM restored or
forked from a snapshot starts with that snapshot as its head. So a task that
snapshots, tries something, rolls back and tries something else leaves a tree
with one branch per attempt:

```
clean ── deps-installed ─┬─ attempt-1
                         └─ attempt-2      <- head after the second attempt
```

Deleting a snapshot removes it from the tree: its children, and any VM whose
head it was, move up to its parent. The tree is kept on the node that stores
the snapshots. In a fleet, a parent on another node is not reported.

### `GET /v1/vms/{id}/snapshots`

List the snapshots a VM can be rolled back to, newest first: every snapshot
taken of this VM, plus the chain it descends from (the snapshot it was restored
or forked from, and that snapshot's ancestors). Snapshots a parent VM took
after the fork are not included.

Response `200`:

```json
{
  "vm_id": "uuid",
  "head_snapshot_id": "uuid",
  "snapshots": [
    {
      "snapshot_id": "uuid",
      "source_vm_id": "uuid",
      "created_at": "2026-12-02T10:15:00Z",
      "size_bytes": 268435456,
      "memory_mib": 256,
      "vcpus": 1,
      "parent_snapshot_id": "uuid",
      "name": "attempt-2",
      "allocated_bytes": 91226112
    }
  ]
}
```

`head_snapshot_id` is omitted for a VM that has no snapshot and was not
restored from one. The fields of a snapshot are described under
[`GET /v1/snapshots`](#get-v1snapshots).

A fleet peer forwards this request to the owner. A concurrent ownership change can return `409`.

### `POST /v1/vms/{id}/rollback`

Return a running VM to one of its snapshots, in place. The VM's memory and
disk become those of the snapshot. It keeps its id, egress policy, shares and
idle timeout, so everything that addresses the VM keeps working.

Request:

```json
{ "snapshot_id": "uuid" }
```

`snapshot_id` must be one of the snapshots listed by
`GET /v1/vms/{id}/snapshots`. Response `200` is the `VmRecord`, running.

What to expect:

- Everything the VM did since the snapshot is discarded. Take a snapshot first
  to be able to return to the present state.
- Commands, file transfers, PTY and SSH sessions in progress end. Requests
  that arrive during the rollback wait and are then served by the rolled-back
  VM.
- The snapshot is not consumed. A VM can be rolled back to it any number of
  times, and it can still be restored into new VMs.
- The snapshot becomes the VM's head, so the next snapshot branches from it.
- A rollback stops the VM and starts it from the snapshot. If the start fails
  the request fails, and the VM is left hibernated on the snapshot: it starts
  from it on its next use. The pre-rollback state is gone either way once the
  VM has been stopped.

Not available for a VM with data volumes attached (`409`), or on a node that
is part of a fleet (`422`); there, restore the snapshot into a new VM with
`POST /v1/restore`.

Status codes: `200`, `401`, `403`, `404` (unknown VM, or the snapshot is not
one this VM can be rolled back to), `409` (not running, data volumes attached,
or the VM runs on another node), `422`.

### `POST /v1/vms/{id}/fork`

Copy a running VM into new, isolated VMs that continue from the same instant:
same memory, same processes, same disk contents. The source keeps running.

Request (every field optional):

```json
{ "count": 4, "keep_snapshot": false }
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `id` | UUID | generated | Id for the child of a single fork. Repeating the request with the same `id` returns the same child (`200`). Not allowed with `count` or `keep_snapshot`. |
| `count` | integer | `1` | 1 to 16 children from one capture of the source. |
| `keep_snapshot` | boolean | `false` | Keep the capture as a snapshot of the source, returned as `snapshot_id`. |

Response `201`:

```json
{
  "source_vm_id": "uuid",
  "vm": { "id": "uuid", "status": "running" },
  "vms": [
    { "id": "uuid", "status": "running" }
  ],
  "snapshot_id": "uuid"
}
```

`vms` holds every child as a `VmRecord`; `vm` is the first. `snapshot_id` is
present only when the snapshot the children started from still exists. A
single fork that this request executed also returns `metrics`: `path` (`local`
or `cross_node`) and the phase timings `source_resolution_us`,
`operation_claim_us`, `snapshot_artifact_us`, `child_ready_us`,
`operation_commit_us` and `total_us`, plus `live_snapshot` with the pre-copy
rounds, pages copied and guest downtime.

A child has its own id, network address and writable disk; nothing it does
reaches the source or its siblings. It inherits the source's egress policy
and, when forked on the node that runs the source, its idle timeout. Shares
belong to one VM and are not inherited. Each child counts against the tenant's
VM quota.

A single fork (no `count`, no `keep_snapshot`) uses a private capture that is
deleted with the child. In a fleet it can be sent to any node: a node that does
not run the source snapshots it over the peer channel and starts the child
locally.

A fork with `count` or `keep_snapshot` takes one snapshot of the source and
restores every child from it:

- All children are identical when they start.
- All or nothing: if any child cannot be started, the ones that were are
  deleted and the request fails.
- The snapshot is deleted once the children run. With `keep_snapshot` it stays,
  is listed, and becomes the head of the source and of every child, so any of
  them can later be rolled back to the fork point. If the snapshot could not be
  deleted, `snapshot_id` is returned so the caller can delete it.
- A fleet peer forwards the request to the source owner. Repeating the request can create more children.
  The owner holds the children against the caller's VM limit as its own API key
  configuration gives it, so every worker needs the same keys; an owner without
  the caller's key answers `503`.

A VM with data volumes attached cannot be forked.

Status codes: `200` (replay of a single fork), `201`, `400` (`count` out of
range, or `id` combined with `count` or `keep_snapshot`), `401`, `403`
(another tenant's VM, or the VM quota is reached), `404`, `409` (source not
running, child id taken, volumes attached),
`429` (no host capacity, or the source's storage was too busy to pause in
time; retry after `Retry-After`), `503`.

### `GET /v1/snapshots`

List the caller's snapshots, oldest first. Snapshots owned
by a fork or used as a hibernated VM's wake image are managed by that VM and
are not listed.

Snapshots are always scoped to the caller's own tenant, for `admin` keys too:
unlike VMs and shares, an admin key cannot list another tenant's snapshots
(owner decision, 2026-11-13).

Response `200`:

```json
[
  {
    "snapshot_id": "uuid",
    "source_vm_id": "uuid",
    "created_at": "2026-11-06T07:52:00Z",
    "size_bytes": 41943040,
    "memory_mib": 256,
    "vcpus": 1,
    "parent_snapshot_id": "uuid",
    "name": "deps-installed",
    "allocated_bytes": 14680064
  }
]
```

`parent_snapshot_id` and `name` are omitted when there is none; see
[Snapshots as checkpoints](#snapshots-as-checkpoints).

`size_bytes` is the length of the snapshot's files, `allocated_bytes` the space
they take on disk. The two differ because the files can be sparse: a disk keeps
each block at its own position, so one small write near the end of a large disk
makes a long file that takes little space.

- `allocated_bytes` is measured once, when the snapshot is complete, for the
  files on the node that lists it.
- On a file system where files share blocks (reflink on XFS or btrfs), a shared
  block counts in full for each file. The sum over several snapshots can
  therefore be more than the disk space they use together.
- It is omitted for snapshots taken before this field existed, and when the file
  system does not report it. Omitted means not known, not zero.

In cluster mode the list covers every node that holds one of the caller's
snapshots. A node that cannot answer (down, unhealthy, stale, deregistered,
running a version without the peer snapshot route, or silent for 10 seconds)
does not fail the request:
the response is still `200` with the snapshots every other node returned, and
carries the header `X-Tarit-Unavailable-Hosts: <n>`, the number of nodes holding
some of the caller's snapshots that could not be asked. The header is absent
when the list is complete, so a client that needs the full list should retry
while it is present. It counts only nodes that hold the caller's own snapshots,
and node ids are not exposed (the server log names them). The body stays a
plain array so existing clients keep working.
A node that is retired for good (its `fleet_hosts` row removed) is not
counted: its snapshot locators are dropped within about a minute, see
[AUTOSCALING.md](AUTOSCALING.md#drain-and-scale-in-safety).

Status codes: `200` (complete, or partial with `X-Tarit-Unavailable-Hosts`),
`401`, `503` (fleet store unavailable).

### `DELETE /v1/snapshots/{id}`

Delete a snapshot and its files. Snapshots are kept until deleted, so a client
that checkpoints often should delete the ones it no longer needs; otherwise
the node eventually reaches disk pressure and refuses new snapshots with `429`.
A snapshot that a branch head references, a hibernated VM would wake from, or
a fork owns is refused. Delete the branch first to release a branch head.

Like listing, deletion is scoped to the caller's own tenant for `admin` keys
too. Another tenant's snapshot answers exactly like one that does not exist.

Status codes: `204`, `401`, `404` (unknown, or another tenant's), `409`
(still referenced), `422` (held by another node), `500` (the deletion could not
be synced to disk), `503` (fleet store unavailable).

### `POST /v1/restore`

Restore a VM from an opaque tenant-owned snapshot handle. The control plane
resolves its private locator, verifies the authenticated artifact, and routes
the restore to the node that holds it. Clients cannot provide a host, path, or
storage locator.

Request:

```json
{
  "snapshot_id": "5746f422-d767-4f01-82cf-20e71d76c57a"
}
```

The server generates the new VM ID unless you supply `id`. Eligible live
snapshots can grow within their reserved maximum using `target_memory_mib`.
[Memory growth requirements](../../docs/memory-growth.md)

Response `201`: `VmRecord`.

Status codes:

| Status | Meaning |
| --- | --- |
| `201` | VM restored and ready. |
| `401` | Missing or wrong `X-API-Key`. |
| `403` | Tenant VM quota is reached. |
| `404` | Snapshot handle not found or belongs to another tenant. |
| `409` | Requested VM id already exists. |
| `429` | The snapshot-owning node has no capacity; includes `Retry-After` in seconds. |
| `500` | Internal restore failure. |
| `503` | The snapshot-owning node is unhealthy, stale, or unavailable. |

### Branches: `/v1/branches`

A branch is a named pointer to a snapshot that can be moved. Snapshots are
immutable and identified by UUID; a branch gives one a stable name ("main",
"after-setup") and lets a client advance that name to a newer snapshot without
changing what it restores from. `head_artifact_id` is a `snapshot_id` of a VM
that was created from an `image`. A snapshot of a VM booted from a plain rootfs
has no replicated artifact record, and a branch at it is refused with `404`.

| Method and path | Does |
| --- | --- |
| `POST /v1/branches` | Create a branch at a snapshot. |
| `GET /v1/branches` | List the tenant's branches. |
| `GET /v1/branches/{id}` | Read one. |
| `PUT /v1/branches/{id}` | Move the head to another snapshot, compare-and-swap on `revision`. |
| `DELETE /v1/branches/{id}` | Delete the branch. The snapshot it pointed at stays. |
| `POST /v1/branches/{id}/restore` | Start a new VM from the head. |
| `POST /v1/branches/{id}/fork` | The same operation under another name. |

Create:

```json
{
  "name": "after-setup",
  "head_artifact_id": "snapshot uuid",
  "branch_id": "optional uuid, makes an identical replay idempotent",
  "source_vm_id": "optional uuid, recorded as provenance",
  "source_branch_id": "optional uuid, recorded as provenance"
}
```

Response `201` (or `200` for an identical replay with the same `branch_id`):

```json
{
  "branch_id": "uuid",
  "name": "after-setup",
  "head_artifact_id": "snapshot uuid",
  "source_vm_id": "uuid",
  "revision": 1,
  "created_at": "2026-01-01T00:00:00Z",
  "updated_at": "2026-01-01T00:00:00Z"
}
```

Move the head:

```json
{ "expected_revision": 1, "head_artifact_id": "newer snapshot uuid" }
```

`409` means another writer moved it first: read the branch and retry with its
current `revision`.

Restore and fork take `{"id": "optional new vm uuid"}` and answer `201` with a
`VmRecord`. The new VM is independent of the branch and of every other VM
restored from it. In a fleet, a node that does not hold the snapshot copies it
from a peer and verifies it before booting.

While a branch points at a snapshot, `DELETE /v1/snapshots/{id}` refuses it
with `409`. Move or delete the branch first.

Branches and the snapshot tree are separate. The tree
(`GET /v1/vms/{id}/snapshots`, `parent_snapshot_id`) records where each
snapshot came from and is what rollback uses; a branch is a label a client
manages. A VM restored from a branch starts without an idle timeout.

Status codes: `200`, `201`, `204`, `400` (invalid name or revision), `401`,
`404` (branch or snapshot unknown, or another tenant's), `409` (branch id or
name already used, stale `expected_revision`, or the requested VM id exists),
`429` (tenant quota or node disk pressure on restore), `503` (no healthy,
verified copy of the snapshot is reachable).

### Volumes: `/v1/volumes`

A volume is a block device that outlives the VMs it is attached to. The default root
overlay is removed with the VM. To keep the root, boot from a volume. Both
root and data volumes have their own identities and deletion requests.

| Method and path | Does |
| --- | --- |
| `POST /v1/volumes` | Create a volume. |
| `GET /v1/volumes` | List the tenant's volumes. |
| `GET /v1/volumes/{id}` | Read one. |
| `POST /v1/volumes/{id}/rollback` | Replace a detached, writable volume from a second detached volume. |
| `DELETE /v1/volumes/{id}` | Delete a volume that is not attached. |

Create:

```json
{
  "name": "workspace",
  "size_bytes": 10737418240,
  "id": "optional uuid, makes an identical replay idempotent",
  "provider": "local_block"
}
```

`name` is 1 to 128 characters from `A-Z a-z 0-9 . _ -`. `size_bytes` is at
least 1 MiB and at most the provider's limit: 1 TiB for `local_block`, and
`TARIT_SHARED_BLOCK_MAX_BYTES` (1 TiB by default) for `nfs_v4_1_block`.
`local_block` is the default provider. A node configured with the shared block
provider (`TARIT_SHARED_BLOCK_PROVIDER=nfs_v4_1_block`) also accepts
`nfs_v4_1_block`; a provider the node is not configured for is refused with
`422`.

Response `201` (or `200` for an identical replay with the same `id`):

```json
{
  "id": "uuid",
  "name": "workspace",
  "provider": "local_block",
  "storage_class": "block",
  "size_bytes": 10737418240,
  "status": "available",
  "capabilities": {
    "read_only_many": true,
    "read_write_once": true,
    "read_write_many": false,
    "snapshots": true,
    "clones": true
  },
  "region": null,
  "zone": null,
  "generation": 1,
  "revision": 1,
  "created_at": "2026-01-01T00:00:00Z",
  "updated_at": "2026-01-01T00:00:00Z"
}
```

`status` is `creating`, `available`, `copying` (being copied into another volume), `deleting` or `error`. `capabilities` is
what the provider allows; the values above are an example. Host identity,
device paths and provider locators are never returned.

A volume that v0.2.0 left `creating` or `error` is not finished by a later
create with its `id`: an otherwise valid create of that `id` answers `409`
asking you to delete the volume and create it again. A create is bound to the
volume it records or joins. A create is checked in order, so when its
`source_volume_id` or `source_vm_id` no longer exists it answers `404` for that
first. Either way, `DELETE /v1/volumes/{id}` removes such a volume.

Attach volumes when creating the VM:

```json
{ "memory_mib": 512, "volumes": [{ "volume_id": "uuid", "mode": "read_write" }] }
```

`mode` is `read_only` or `read_write`. The guest sees each volume as a virtio
block device after the root disk, in the order given: `/dev/vdb` for the
first on the default image. A new volume is raw. Give `mount_path` to have it
mounted there once the VM runs, and `"format": "ext4"` to have a filesystem
made first when the volume has none (a volume that has one is mounted as it
is):

```json
{ "volumes": [{ "volume_id": "uuid", "mode": "read_write", "mount_path": "/workspace", "format": "ext4" }] }
```

taritd mounts through the guest agent (`blkid`, `mkfs.ext4` and `mount` in
the guest), read-only for a `read_only` attachment. A VM is stopped without
unmounting its volumes, so an ext4 volume it wrote may still need its journal
replayed; a read-only mount of such a volume reads it as of the last journal
commit, which can miss writes made just before the VM stopped. If a mount fails the VM is
removed and the create fails. The mount lives in the guest, so a hibernated VM
has it again when it wakes.

There is no attach or detach for a running VM: the VMM has no device hotplug.
Deleting the VM releases its attachments and leaves the volumes.

#### Persistent root and disk checkpoints

1. Create a volume with `POST /v1/volumes` and
   `{"name":"root","source_image":"@default"}`. A registered image name can
   replace `@default`. The disk takes the image size. Only blank disks require
   `size_bytes`. A size supplied for a copy must equal the source size.
2. Put the volume first in `POST /v1/vms`, for example
   `{"volumes":[{"volume_id":"<root>","mode":"read_write","mount_path":"/"}]}`.
   The kernel uses it as `/dev/vda`. Omit `format`, `image` and `rootfs_path`.
   Nodes requiring signed images or a read-only root refuse writable boot
   volumes. Other disks still start at `/dev/vdb`.
3. Quiesce applications, run `sync` in the guest and pause the VM. Then send
   `POST /v1/volumes` with
   `{"name":"saved","source_volume_id":"<root>","source_vm_id":"<vm>","snapshot":true}`.
   Keep the VM paused while copying any other disks. Resume it even if a copy
   fails. Each disk is published separately. For a detached source omit
   `source_vm_id`. A snapshot can be read, cloned or deleted. Both write
   capabilities are false.
4. For a cold fork, create a writable copy with
   `{"name":"branch","source_volume_id":"<saved>"}` and boot it as in step 2.
   Processes, RAM and tmpfs files start fresh. A copy without `snapshot`
   is writable, including a copy made directly from a paused VM.
5. For in-place disk rollback, delete the VM to release the root. Read its
   current volume `revision` and send `POST /v1/volumes/<root>/rollback` with
   `{"source_volume_id":"<saved>","expected_revision":3}`, substituting that
   revision. The root keeps its ID. Reattach it to a new VM. A stale revision,
   an attached disk or a read-only destination returns `409`. Each writable
   attachment advances the revision, so a revision read before a VM used the
   disk is stale. The audit log
   records the rollback as `rollback` without a `vm_id`, with `volume_id` and
   `source_volume_id` in the detail.

Use the same provider for every copy and rollback. A fleet peer forwards
operations on host-local disks to their owner. Both local disks in a rollback
must reside on that host. A v0.2.0 node's writes do not advance a disk's
revision, so after [upgrading from v0.2.0](OPERATIONS.md#upgrading-from-v020)
re-read each disk's revision before using disk rollback. For shared storage, configure the same NFS export on
each eligible node and pass `"provider":"nfs_v4_1_block"` on every create.
The operator must provide working locks, stable writes and atomic directory
operations. A hard NFS mount can block I/O while the server is unreachable.

The VMM holds an exclusive file lock for a writer, or a shared lock for a
reader. A detached copy reserves the source until completion. The copying
node releases unfinished reservations at startup. Copies use filesystem
reflinks when available and otherwise copy data extents. Publication syncs
the staged file and containing directory. For rollback an atomic rename
replaces the destination. Use a stable destination ID for create retries.

VMs with persistent roots boot cold. On a single node they can also
hibernate and resume. A local disk pins the VM to its host. Fleet recovery
from a replicated RAM snapshot requires an admitted image. Use a disk
checkpoint for a cold boot from a persistent root. Live VM snapshots,
live forks and RAM rollback reject attached volumes.

Status codes: `200`, `201`, `204`, `400` (invalid name or size), `401`, `404`
(unknown, or another tenant's), `409` (id or name already used, the volume is
attached or being deleted, or it is pinned to another host), `422` (the
provider is not configured on this node).

### `POST /v1/execute`

Resolve the VM owner and run a command synchronously: one request returns the finished execution record, no polling. Use this for low-latency request/response exec; use `POST /v1/execute_async` plus `GET /v1/executions/{id}` when you would rather poll.

Request:

```json
{
  "vm_id": "uuid",
  "command": "echo hello",
  "timeout_ms": 30000
}
```

`timeout_ms` defaults to `30000` and must not exceed `3600000` or the server's API request deadline (`TARIT_API_REQUEST_TIMEOUT_MS`, default `180000`); use `POST /v1/execute_async` for longer commands. A request that cannot start its command in time because another operation holds the VM returns `409` instead of outliving that deadline.

Response `200`: final `ExecutionRecord` with `status: "completed"` (result fields `exit_code`, `stdout`, `stderr`, `duration_ms` set) or `status: "failed"` (`error` set). A command that runs but exits non-zero is still `completed`; check `exit_code`. An exec that could not run at all (for example, guest agent unavailable) returns `200` with `status: "failed"`, not an HTTP error.

A command that exited in the guest returns `200` with its completed record even if the server could not save that record (for example, the fleet store became unavailable while the command ran). Its usage and audit events are queued as usual, through the local store, so they can still be lost if that store stays unwritable; the server logs the execution ID and counts it in `taritd_execution_records_unsaved_total`, and a later `GET /v1/executions/{id}` for that ID may return `404`. A command that timed out (the server stopped waiting at `timeout_ms`) is returned as `200` with `status: "completed"`, `exit_code: -1` and the output so far when its record is saved; only if saving that record also fails does it answer as before (`503` or `500`). On the serial console, and over vsock with a guest agent that does not announce framed exec, the exit code is read from the command's own output stream, so a command that prints a line `VMM_EXEC_EXIT=<n>` ends the wait with that code. If the API request deadline passes while the record is being saved, as for a command that ends just before the deadline, the request answers `504` and the result is lost: the fleet store write waits up to 5 seconds, and the local store write after it waits for the store lock and up to 5 seconds more.

Status codes:

| Status | Meaning |
| --- | --- |
| `200` | Execution finished; the record carries the outcome (completed or failed). |
| `400` | `timeout_ms` is above `3600000` or the API request deadline. |
| `401` | Missing or wrong `X-API-Key`. |
| `403` | VM belongs to a different tenant. |
| `404` | VM not found. |
| `409` | VM is not running, or stayed busy with another operation for too long (`"code": "busy"`, see [Busy VM](#busy-vm)). |
| `500` | Owner resolution, peer, or internal failure. |
| `503` | The owner or the fleet store is unavailable; a fleet store outage includes `Retry-After` in seconds. Returned before the command starts, or after an exec that failed or a command that timed out whose record could not be saved. A command that exited in the guest is returned as `200` instead. |

### `POST /v1/execute_async`

Run a command asynchronously on the VM owner and return an execution ID.

Request:

```json
{
  "vm_id": "uuid",
  "command": "echo hello",
  "timeout_ms": 30000
}
```

`timeout_ms` defaults to `30000` and must not exceed `3600000`.

Response `202`: initial `ExecutionRecord` with `status: "pending"`.

Status codes:

| Status | Meaning |
| --- | --- |
| `202` | Execution accepted. |
| `400` | `timeout_ms` is above `3600000`. |
| `401` | Missing or wrong `X-API-Key`. |
| `403` | VM belongs to a different tenant. |
| `404` | VM not found. |
| `500` | Store, peer, or VMM failure. |

### `GET /v1/executions/{id}`

In fleet mode, any healthy API node can read the execution record from PostgreSQL. A standalone node reads its local record.

Response `200`: `ExecutionRecord`.

Status codes: `200`, `401`, `403`, `404`, `500`.

### `POST /v1/vms/{id}/exec`

Run a command in a VM and return its output, or stream it. This is the endpoint to use for new integrations; `POST /v1/execute` remains for callers that depend on execution records.

Differences from `/v1/execute`: the command takes an environment, a working directory, a user and standard input; standard output and error are separate; output can be streamed; a command can be started in the background; any number of commands run in one VM at once (up to `TARIT_AGENT_SESSIONS_PER_VM`, default 32); and a running command does not block a snapshot, fork or hibernate of the VM. A hibernated VM is woken first. taritd stores no execution record; the guest keeps one for a background command.

Request. Every field is optional except that exactly one of `command` and `argv` is given:

```json
{
  "command": "npm test",
  "env": { "CI": "1" },
  "cwd": "/work",
  "stdin": "text",
  "timeout_ms": 30000,
  "uid": 1000,
  "gid": 1000,
  "background": false,
  "log_path": "/tmp/server.log",
  "stream": false
}
```

- `command` is run with `sh -c`. `argv`, such as `["python3", "-c", "print(1)"]`, is run as given, without a shell, with `argv[0]` looked up in `PATH`.
- `stdin` is text; `stdin_base64` carries bytes that are not text. Give at most one. Without either, standard input is `/dev/null`.
- `cwd` and `log_path` are absolute paths. Unknown fields are rejected with `422`.
- `timeout_ms` defaults to `30000`, at most `3600000`. A buffered request must also fit the API request deadline (`TARIT_API_REQUEST_TIMEOUT_MS`, default `180000`); a streamed or background one need not.
- The command leads its own process group. The whole group is killed on timeout, or when a streaming client disconnects.
- After the command exits, output from processes it left running is collected until they are quiet for 250 ms, at most 2 s. `server &` therefore returns, but the server is killed with the group when the request ends. To leave a process running, set `background`.
- `background: true` returns as soon as the command has started, with `pid` and `exec_id` set and `exit_code: null`. It takes no standard input, is not subject to `timeout_ms`, and is not counted against the per-VM limit once started. The guest keeps its exit code and the newest 1 MiB of each output stream; read them with [background commands](#background-commands-v1vmsidexecexec_id). `log_path` also appends its output to that file. With a guest agent that predates tracked commands, the command runs untracked and `exec_id` is `null`.

Response `200`, buffered:

```json
{
  "exit_code": 0,
  "stdout": "…",
  "stderr": "",
  "stdout_truncated": false,
  "stderr_truncated": false,
  "duration_ms": 412,
  "pid": 1287,
  "timed_out": false
}
```

Each stream is returned up to 4 MiB; beyond that the rest is dropped and the `_truncated` flag is set. Bytes that are not UTF-8 are replaced with U+FFFD. A command that timed out returns `200` with `timed_out: true`, `exit_code: null`, and the output it produced.

Response `200`, streamed (`"stream": true` or `Accept: text/event-stream`): server-sent events, each with a JSON object as data.

| Event | Data |
| --- | --- |
| `start` | `{"pid": 1287}` |
| `stdout`, `stderr` | `{"data": "text"}`, as the command writes it |
| `exit` | `{"exit_code": 0, "timed_out": false, "duration_ms": 412}`; `exit_code` is `null` on timeout |
| `error` | `{"error": "message"}` if the session failed after it started |

The stream ends after `exit` or `error`. A command that cannot be started is an ordinary HTTP error in both modes.

```sh
curl -N -H "X-API-Key: $KEY" -H 'Accept: text/event-stream' \
  -d '{"command":"for i in 1 2 3; do echo $i; sleep 1; done"}' \
  http://127.0.0.1:8080/v1/vms/$VM/exec
```

Status codes:

| Status | Meaning |
| --- | --- |
| `200` | The command ran (whatever its exit status), timed out, or was started in the background. |
| `400` | Invalid request, or a buffered `timeout_ms` above the API request deadline. |
| `401` | Missing or wrong `X-API-Key`. |
| `403` | VM belongs to a different tenant; `uid`/`gid` refused by the guest; or native shell access is disabled for a service tenant. |
| `404` | VM not found, or `cwd` does not exist. |
| `409` | VM could not be woken or ownership changed during the request. |
| `422` | The image's guest agent predates this endpoint. |
| `429` | The VM already runs its limit of concurrent commands and file transfers, or a background command would exceed the 256 records the guest keeps. |

Any healthy fleet node can forward exec, file transfers, PTY sessions and terminal WebSockets to the owner. Streaming responses and binary file bodies pass through the peer.

### Background commands: `/v1/vms/{id}/exec/{exec_id}`

A command started with `background: true` is tracked by the guest agent under its `exec_id`. The record lives in the guest's `/run` (tmpfs), not in taritd, so it survives a taritd restart and a hibernation and wake, and a fork of the VM gets its own copy of the record and of the running command. A reboot of the guest clears it. The guest keeps every running command and the 64 most recently finished ones.

| Request | Does |
| --- | --- |
| `GET /v1/vms/{id}/exec` | `{"commands": [ExecInfo, ...]}`, oldest first. |
| `GET /v1/vms/{id}/exec/{exec_id}?wait_ms=` | `ExecInfo`. With `wait_ms` (at most `60000`), answers once the command ends or the wait is over. |
| `GET /v1/vms/{id}/exec/{exec_id}/output?stdout_offset=&stderr_offset=&max_bytes=&wait_ms=` | Output from byte offsets, at most `max_bytes` (default 1 MiB, at most 4 MiB) of each stream. With `wait_ms`, waits for output past the offsets or for the end. |
| `POST /v1/vms/{id}/exec/{exec_id}/kill` | Signal the command's process group: `{"signal": "TERM"}` or a number; `KILL` when the body is empty. `204`; `409` once the command has ended. |
| `DELETE /v1/vms/{id}/exec/{exec_id}` | Kill the group if the command runs, then remove the record. `204`. |

`ExecInfo`:

```json
{
  "exec_id": "4f0c…",
  "pid": 1287,
  "status": "exited",
  "exit_code": 0,
  "started_at": "2026-12-04T10:00:00.120Z",
  "ended_at": "2026-12-04T10:03:12.004Z",
  "command": "npm test",
  "argv": null,
  "stdout_bytes": 48211,
  "stderr_bytes": 0
}
```

`status` is `running`, `exited`, or `lost` when the guest process that watched the command died without recording its end (for example, killed by the guest's OOM killer). Times are by the guest's clock.

The output response carries `exec` (an `ExecInfo`), `stdout` and `stderr`, and for each stream `*_offset` (where the returned text starts) and `*_next_offset` (the offset to ask for next). `complete` is true once the command has ended and the response reaches the end of both streams. Each stream keeps its newest 1 MiB; older bytes are dropped but offsets do not move, so a read from a dropped offset starts at the oldest kept byte and says so in `*_offset`. While the command runs, a UTF-8 character cut at the end is left for the next read.

To follow a command, call the output endpoint with `wait_ms` and the previous `*_next_offset` values until `complete` is true:

```sh
curl -H "X-API-Key: $KEY" \
  "http://127.0.0.1:8080/v1/vms/$VM/exec/$EXEC/output?stdout_offset=0&stderr_offset=0&wait_ms=30000"
```

A wait holds an API request slot and ends 5 s before the API request deadline. These requests wake a hibernated VM, count as use of the VM for the idle timeout while they run, are forwarded to the owner, and need a guest agent with tracked commands (`422` otherwise). A command running in the guest does not by itself count as use: a VM whose only activity is a background command can still hibernate when idle, and the command resumes on wake.

### Files: `/v1/vms/{id}/files`

Paths are absolute paths in the guest, passed as the `path` query parameter (URL-encoded). All of these wake a hibernated VM, share the per-VM concurrency limit with exec, and return the exec status codes above, with `404` for a missing path, `400` for a path of the wrong kind, `403` when the guest denies access, and `409` for a conflict such as a non-empty directory.

| Request | Does |
| --- | --- |
| `GET /v1/vms/{id}/files?path=` | Returns the bytes of a regular file as `application/octet-stream`. `offset` and `length` select a range. Streamed; no size limit. |
| `PUT /v1/vms/{id}/files?path=` | Replaces the file with the request body. `mode` (octal, such as `0644`), `uid`, `gid`, `parents=true` to create missing directories. Returns `{"path", "bytes_written"}`. |
| `DELETE /v1/vms/{id}/files?path=` | Removes a file or empty directory; `recursive=true` removes a tree without crossing mount points. `/` is refused. `204`. |
| `GET /v1/vms/{id}/files/list?path=` | Returns `{"path", "entries": [FileEntry]}` sorted by name. |
| `GET /v1/vms/{id}/files/stat?path=` | Returns one `FileEntry` with an empty `name`. A symbolic link is described, not followed. |
| `POST /v1/vms/{id}/files/mkdir` | Body `{"path", "parents": false, "mode": "0755"}`. `204`. |
| `POST /v1/vms/{id}/files/move` | Body `{"from", "to"}`. A `rename(2)`: replaces an existing file, fails across filesystems. `204`. |

`FileEntry`:

```json
{ "name": "main.py", "type": "file", "size": 1204, "mode": "0644", "uid": 0, "gid": 0, "modified_at": "2026-01-01T00:00:00Z" }
```

`type` is `file`, `dir`, `symlink` or `other`.

A write is streamed to a temporary file beside the target and renamed over it when the body is complete. Readers see the old content or the new, and an upload that fails or is cut off leaves the old file. An existing file keeps its mode and owner unless the request sets them. The body is not subject to `TARIT_API_MAX_BODY_BYTES`; it is bounded by `TARIT_FILE_MAX_BYTES` (default 512 MiB), and a larger body returns `422`. A read that fails after the first byte cannot change its status code; the connection is cut short instead, which clients report as an incomplete transfer.

```sh
curl -H "X-API-Key: $KEY" -T ./app.tar.gz "http://127.0.0.1:8080/v1/vms/$VM/files?path=/work/app.tar.gz&parents=true"
curl -H "X-API-Key: $KEY" "http://127.0.0.1:8080/v1/vms/$VM/files?path=/work/out.json" -o out.json
```

File reads, writes and removals are recorded in the audit log as `read_file`, `write_file` and `delete_file` with the path as detail; `mkdir` and `move` are recorded as `write_file`.

### `PATCH /v1/egress/vm/{id}`

Replace the VM's egress allowlist. A networked VM can reach only what its
allowlist names; without one it can reach nothing. taritd enforces the policy
on the host with nftables, outside the guest.

Request:

```json
{
  "allowlist": ["api.github.com:443", "pypi.org:443", "1.1.1.1:53/udp", "10.0.0.0/8:443/tcp"],
  "allow_existing": true
}
```

Each entry is a destination, optionally followed by `:port` and `/tcp` or
`/udp` (TCP when only a port is given; every port and protocol when there is
no port):

| Destination | Example | Notes |
|---|---|---|
| IPv4 address or CIDR | `10.0.0.0/8:443/tcp` | Entries entirely inside link-local `169.254.0.0/16` are rejected with `400`: the host always drops that range. |
| Host name | `api.github.com:443` | Fully qualified ASCII name. No wildcards. At most 16 per policy. |

A policy holds at most 256 rules, and a host name counts as 12. `allow_existing`
(default `false`) keeps connections that are already established.

The host also always drops Azure WireServer `168.63.129.16`, the guest pool
`172.16.0.0/16` and the operator's `TARIT_DENY_EGRESS_CIDRS` ranges. An entry
that covers them is accepted but opens nothing inside them, and a host name
never opens them whatever it resolves to (see
[ISOLATION.md](ISOLATION.md#network-boundary)).

Response `200`:

```json
{ "rules_applied": 4 }
```

Status codes: `200`, `400` (bad rule, or no host networking), `401`, `403`,
`404`, `409` (VM is stopped, or [busy](#busy-vm)), `500`.

The same policy can be given as `egress` on `POST /v1/vms`, and read or
replaced with compare-and-swap at `GET`/`PUT /v1/vms/{id}/egress-policy`. It
survives hibernation and is inherited by forks.

A changed policy is synced to disk before the call answers, so that after a reset
of the host the previous one does not apply again. If the sync fails the answer is
`500` and the new policy stays in force.

#### Host names

taritd resolves each host name and allows the public IPv4 addresses it
resolves to. The stored policy keeps the name; the addresses follow it.

- Names are resolved with the resolvers the guests are given
  (`TARIT_GUEST_DNS`), or the host's resolver when none are configured, when
  the policy is set, when the VM wakes, and every
  `TARIT_EGRESS_DNS_REFRESH_SECS` (default 30) while it runs.
- An address stays allowed for `TARIT_EGRESS_DNS_HOLD_SECS` (default 3600)
  after a lookup last returned it, and at most the 12 most recently seen
  addresses of a name are kept.
- A name never opens a private, loopback, link-local or other special-purpose
  address, whatever its DNS zone answers. Allow those by CIDR.
- A name that does not resolve allows nothing.
- The guest resolves names itself, so the policy must also let it reach its
  resolver, for example `1.1.1.1:53/udp`.
- When a name's addresses change, the VM's rules are replaced, which holds its
  traffic for a moment.

The guest and taritd resolve independently. A name served from a large
rotating address pool can give the guest an address taritd has not seen yet,
and that connection is refused until the next refresh. For such destinations
allow the provider's published CIDRs. Connections are matched by address, so a
name also opens any other site hosted on the same address and port.

### `GET /v1/vms/{id}/egress-policy/resolved`

Show what the VM's policy allows right now. Use it to find out why a
connection from a VM is refused.

Response `200`:

```json
{
  "vm_id": "uuid",
  "revision": 2,
  "allow_existing": true,
  "rules": [
    { "rule": "1.1.1.1:53/udp", "kind": "address" },
    {
      "rule": "api.github.com:443/tcp",
      "kind": "domain",
      "addresses": ["140.82.112.5", "140.82.113.6"],
      "resolved_at": "2026-12-02T10:15:00Z"
    },
    {
      "rule": "internal.example.com:443/tcp",
      "kind": "domain",
      "addresses": [],
      "error": "resolved to no public IPv4 address"
    }
  ],
  "applied": ["1.1.1.1:53/udp", "140.82.112.5:443/tcp", "140.82.113.6:443/tcp"],
  "refresh_interval_secs": 30,
  "hold_secs": 3600
}
```

`applied` lists the address rules installed on the host and is present only
while the VM runs with host networking. `error` is the last lookup failure of
a name; addresses from earlier lookups stay listed until they expire.

Status codes: `200`, `401`, `403`, `404`, `409` (the VM runs on another node;
this request is not forwarded between nodes).

### Secrets: `/v1/secrets` and `/v1/vms/{id}/secrets`

A secret is a value the egress proxy adds to a VM's HTTPS requests to the
secret's own hosts, so the guest uses it without ever holding it. Secrets
belong to the caller's tenant and need `TARIT_SECRETS_KEY_FILE` on the node
(`422` otherwise) and `TARIT_ENABLE_NET=1`.

| Request | Effect |
| --- | --- |
| `PUT /v1/secrets/{name}` | Store or replace a secret. `200` with its metadata. |
| `GET /v1/secrets` | The tenant's secrets, by name, without values. |
| `GET /v1/secrets/{name}` | One secret, without its value. `404` if there is none. |
| `DELETE /v1/secrets/{name}` | `204`. Bound VMs keep the name and stop receiving the secret. |
| `PUT /v1/vms/{id}/secrets` | Replace the VM's bound secrets; `[]` removes them. |
| `GET /v1/vms/{id}/secrets` | The VM's bound secrets. |

```json
PUT /v1/secrets/openai
{ "value": "sk-...", "hosts": ["api.openai.com"] }

PUT /v1/secrets/github
{ "value": "ghp_...", "hosts": ["api.github.com"], "format": "token {value}" }

PUT /v1/secrets/anthropic
{ "value": "sk-ant-...", "hosts": ["api.anthropic.com"], "header": "x-api-key" }

PUT /v1/vms/{id}/secrets
{ "secrets": ["openai", "github"] }
```

`header` is `Authorization` when absent. `format` places the value in the
header with exactly one `{value}`; when absent it is `Bearer {value}` for
`Authorization` and `{value}` for any other header. Names are 1-64 letters,
digits, `_`, `-` or `.`. A secret has 1-8 hosts, which are DNS names without
scheme, port or wildcard; its value is printable ASCII of at most 8 KiB. A VM
can be bound to at most 16 secrets, of its own tenant, and no two of them may
share a host. A fork inherits its source's bindings. Responses carry a
`version` that starts at 1 and goes up with every replacement; no response
contains a value, and audit events name secrets without their values.

Like a policy, a stored, replaced or deleted secret and a VM's changed bindings are
synced to disk before the call answers. If the sync fails the answer is `500` and
the change stays in force.

How it works, for a running VM bound to secrets:

- taritd listens on the VM's TAP host address, port 443. The socket is bound to
  the TAP and marked, and the TAP's input chain accepts guest connections on
  that port only to a socket with that mark, so no other host service becomes
  reachable from the guest.
- taritd writes the guest's `/etc/hosts` so the secrets' hosts resolve to that
  address, and adds the node's egress CA to `/etc/tarit/egress-ca.pem`, to the
  CA bundles under `/etc/ssl` and `/etc/pki`, and to
  `/usr/local/share/ca-certificates`. Clients with their own CA list need it
  pointed out, for example `NODE_EXTRA_CA_CERTS=/etc/tarit/egress-ca.pem` for
  Node.js, or `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt` for Python's
  `httpx` and `requests`. `PUT /v1/vms/{id}/secrets` returns once this is done;
  a hibernated VM gets it when it next runs, and a restored or forked one
  within a second of running.
- The proxy terminates TLS only for a bound host, with a certificate the egress
  CA issues for it. It refuses a request that names another host (`421`) and
  protocol upgrades such as WebSocket (`501`). It removes any header of the
  secret's name the guest sent, adds the secret, and sends the request over
  HTTP/1.1 to the real host, verified against public roots, at a public IPv4
  address outside `TARIT_DENY_EGRESS_CIDRS`. Redirects are returned to the
  guest, not followed.
- The proxy sends `Accept-Encoding: identity` upstream and refuses (`502`) a
  response with any other `Content-Encoding`, which it could not search. The
  secret's exact value is replaced with `[redacted by tarit]` in response
  headers and bodies. Only the exact value is: a host that returns it in
  another form, such as base64 or URL-encoded, passes it to the guest. Bind a
  secret only to hosts trusted not to echo it.
- Upstream addresses are checked against the same denies as the VM's TAP,
  built-in ones included, and a host name the URL parser would read as an
  IPv4 address is refused.
- A bound host must also be in the VM's egress policy for HTTPS (`host`,
  `host:443` or `host:443/tcp`); the egress policy stays the one place that
  says what a VM may reach. On every request the proxy checks the stored
  secret still lists the host, the VM is still bound to it, and the policy
  still allows it, so a rotation, unbinding or policy change applies to the
  next request (`403` otherwise). A guest that ignores `/etc/hosts` reaches a
  host directly, without the secret, as its egress policy allows.

Values are encrypted with AES-256-GCM under a key derived from the key file,
which holds 32 bytes (raw, hex or base64) and must not be readable by group or
others. A copy of the database does not reveal a value without the key file;
anyone in control of the taritd process or host can read every secret. The CA
key is sealed the same way, so every taritd on the node issues certificates
the node's guests already trust.

Limits: secrets and bindings live on the node that stores them, and requests
for a VM on another node get `409`. A create with `secrets` runs on the node
that received it, the one whose secrets were named: it is never placed on a
peer, so it waits for room there and then gets `429`, and one whose volumes
are on another host gets `409`. A binding change that cannot be applied to a
running VM leaves its previous bindings in place. Two secrets bound to one VM
never share a host: a binding that names two such secrets gets `400`, and a
secret change that would give a bound secret another bound secret's host gets
`409`. A VM whose network was set up by a taritd
from before the egress proxy gets `409` until it is hibernated and resumed.

### Egress exits: `/v1/egress-exits` and `/v1/vms/{id}/egress-exit`

An operator can give a node extra IPv4 addresses on its uplink and name them:

```sh
TARIT_EGRESS_EXITS="static-a=203.0.113.7,static-b=203.0.113.8"
```

A VM on an exit sends its traffic from that address, so a customer can give a
third party one stable address to allowlist.

```sh
api "$TARIT_URL/v1/egress-exits"        # {"exits":[{"name":"static-a","address":"203.0.113.7"}, ...]}
api -X PUT -d '{"exit":"static-a"}' "$TARIT_URL/v1/vms/$VM/egress-exit"
api -X PUT -d '{"exit":null}' "$TARIT_URL/v1/vms/$VM/egress-exit"   # back to the default
```

- Choose one at create with `egress_exit`, or later with `PUT`. A VM created
  with an exit, and a fork of a VM on one, has it before it boots, so its
  first packet leaves from it; such a create is never served from the warm
  pool. A running VM's new connections leave from a new exit once the request
  returns; connections already open keep the address they started with. A
  hibernated VM uses it when it wakes.
- The VM's NAT rule becomes `snat to <address>` instead of `masquerade`.
  Routing, the uplink and the egress policy are unchanged: an exit decides
  where traffic comes from, not what it may reach.
- The egress proxy opens a VM's credentialed connections from the same exit
  address, so a vendor sees one address for both kinds of call.
- taritd refuses to start if an exit's address is not on the uplink, and
  checks it while the networks of VMs that survived the restart are still
  contained, so none of them forwards meanwhile. A VM that names an exit the
  node no longer has gets no network, rather than the default address, until
  it is given an exit the node has. taritd also refuses to start while a VM
  that survived the restart still leaves from an exit removed from the
  configuration, and names it: its network and every other stays contained
  and nothing is stopped. Configure the exit again, move the VM to another
  exit or the default (or hibernate it), then remove the exit.
  `orch/tests/e2e_exit_recovery.sh` checks this on KVM.
- Names are 1-32 lower-case letters, digits and `-`. Exits are per node, and
  requests for a VM on another node get `409`.

### Events: `GET /v1/events`

Every status a tenant's VM takes on this node, in order, each exactly once:
the store records an event in the same write that changes the status. Use it
to learn that a VM finished starting, hibernated on its idle timeout, woke on
a request, or stopped, without polling each VM.

```sh
api "$TARIT_URL/v1/events?after=0"                          # from the oldest kept
api "$TARIT_URL/v1/events?after=41&wait_secs=25"            # wait for the next one
api -H 'Accept: text/event-stream' "$TARIT_URL/v1/events"   # a stream, from now
```

```json
{
  "events": [
    { "cursor": 42, "type": "vm.status", "vm_id": "uuid", "status": "creating", "at": "..." },
    { "cursor": 43, "type": "vm.status", "vm_id": "uuid", "status": "running",
      "previous_status": "creating", "at": "..." }
  ],
  "cursor": 43,
  "truncated": false,
  "node": "worker-1"
}
```

- Read on with `after=<cursor>`. Without `after` the feed starts now;
  `after=0` starts at the oldest event kept. `vm_id` keeps one VM's events;
  `limit` is 1-1000 (100).
- `wait_secs` (at most 30, and 5 s under the request deadline) holds a JSON
  request until an event arrives.
- With `Accept: text/event-stream` the response stays open. Each event is an
  SSE event of type `vm.status` with the cursor as its `id`, so a client that
  reconnects with `Last-Event-ID` misses nothing. A stream that starts after
  dropped events first sends one `truncated` event.
- `previous_status` is absent for the first status the tenant sees. A warm VM
  appears when the tenant gets it, already `running`.
- `type` is `vm.status` for now; skip types you do not know.
- Events are kept for 7 days and at most 1,000,000 per node, and `truncated`
  says when a cursor is older than that; the SDKs raise `EventsTruncated`
  rather than carry on past the gap.
- Each page names its `node`. Cursors belong to that node's feed: pass `node`
  back with the cursor and another node answers `409` rather than read a
  different feed. An admin key reads every tenant's
  VMs. Each node has its own feed, so a VM that moves to another node
  continues in that node's feed.

### Environment: `/v1/vms/{id}/env`

Variables given to every command started with `POST /v1/vms/{id}/exec` and to
every PTY and SSH shell. A command's own `env` wins over the VM's.

```json
PUT /v1/vms/{id}/env
{ "env": { "CI": "1", "PIP_INDEX_URL": "https://pypi.internal/simple" } }
```

- `GET` returns them, `PUT` replaces them, `{}` removes them. Set them at
  create with `env`. A fork gets its source's variables.
- Commands and shells started afterwards get the new values; running ones keep
  theirs. Setting them does not wake a hibernated VM.
- Names are letters, digits and `_`, not starting with a digit. At most 64,
  and the `export` statements they make, quoting included, total at most
  3 KiB.
- taritd keeps them and adds them to each request; nothing is written into
  the guest. A shell gets them as `export` statements run ahead of it, so a
  PTY's `shell` and the variables together must fit in 4096 bytes. The older
  `POST /v1/execute` does not apply them.
- They are not secret: the guest sees them and the API returns them.

Status codes: `200`, `400`, `401`, `403`, `404`, `409` (the VM runs on another
node; this request is not forwarded between nodes).

### Labels: `/v1/vms/{id}/labels`

Key/value pairs a caller puts on a VM to find it again, for example the user
or session it serves.

```sh
api -X PUT -d '{"labels":{"user":"u-123","session":"s-9"}}' "$TARIT_URL/v1/vms/$VM/labels"
api "$TARIT_URL/v1/vms?label=user=u-123"                    # VMs with that value
api "$TARIT_URL/v1/vms?label=user=u-123&label=session"      # all selectors must match
```

- `GET` returns them, `PUT` replaces them, `{}` removes them; set them at
  create with `labels`. The answer to a create, `GET /v1/vms` and
  `GET /v1/vms/{id}` include them.
- A fork gets its source's labels. A deleted VM keeps them in its record until
  the record is pruned.
- At most 16. Keys are 1-63 lower-case letters, digits, `.`, `_`, `/` or `-`,
  starting with a letter or digit; values at most 255 bytes without control
  characters.
- They are kept by the node that runs the VM and, in a fleet, in its database,
  so every node lists and filters by the same labels. `GET` and `PUT` here still
  need the node that runs the VM.

### Recordings: `/v1/vms/{id}/recordings`

A record of what was done in a VM through taritd, for audit and replay.
Off by default; turn it on with `PUT /v1/vms/{id}/recording`
`{"enabled": true}` or `record: true` at create. A fork inherits the
setting.

While it is on, each of these becomes one recording:

| `kind` | What | Content |
| --- | --- | --- |
| `exec` | A command started with `POST /v1/vms/{id}/exec` | NDJSON: a header with the command, argv, cwd and the names (not values) of its environment variables; `{"t": secs, "stdout": text}` and `"stderr"` lines as output arrives; then `{"t": ..., "exit_code": n}` |
| `pty` | A PTY or SSH session | asciicast v2: output (`"o"`), resizes (`"r"`), the exit code as a marker (`"m"`), and input (`"i"`) only with `pty_input` |
| `file` | A write, move, removal or mkdir through `/v1/vms/{id}/files` | One JSON document: operation, path and size. Not the content. |

```sh
api -X PUT -d '{"enabled":true}' "$TARIT_URL/v1/vms/$VM/recording"
api "$TARIT_URL/v1/vms/$VM/recordings?kind=pty"            # newest first
api "$TARIT_URL/v1/vms/$VM/recordings/$REC" > session.cast  # asciinema play session.cast
```

- Input typed into a shell is recorded only with `{"enabled": true,
  "pty_input": true}`: it includes what is typed while the terminal does not
  echo, such as passwords.
- A background command's recording ends when it starts; its output goes to
  the guest.
- What the guest does on its own, outside taritd's API, is not recorded.
- Each recording is cut at 16 MiB (`truncated`). Recordings are kept for 7
  days and at most 1,000 per VM, and stay readable after the VM is deleted
  until they expire. `DELETE /v1/vms/{id}/recordings/{rid}` removes one; if
  its file cannot be removed the recording stays listed and the request fails
  with `500`.
- Recording is best effort: a recording that cannot be written is logged and
  the operation goes on.
- Recordings are kept by the node that runs the VM, next to its database.
  They are text transcripts of what passed through taritd, not screen video.

### `GET /v1/cluster`

Admin-only. Return cluster capacity and health. In cluster mode, data comes from PostgreSQL `fleet_hosts`. In single-host mode, data comes from the local SQLite host roster.

Response `200`:

```json
{
  "this_host": "node-a",
  "clustered": true,
  "total_nodes": 3,
  "healthy_nodes": 2,
  "cluster_free_vcpus": 10,
  "cluster_free_memory_mib": 24576,
  "nodes": [
    {
      "host_id": "node-a",
      "rpc_addr": "http://10.0.1.10:8080",
      "sandbox_count": 4,
      "free_vcpus": 12,
      "free_memory_mib": 32768,
      "up": true,
      "last_heartbeat": "2026-07-02T00:00:00Z"
    }
  ]
}
```

`healthy_nodes`, `cluster_free_vcpus`, and `cluster_free_memory_mib` include only nodes with `healthy = true` and a heartbeat fresher than about 15 seconds.

Status codes: `200`, `401`, `403`, `500`.

### `GET /v1/usage`

Aggregated per-key usage stats from the primary store, or from the node's local outbox when no fleet database is configured. Admins see every key; a non-admin key sees only its own. Query parameters: `from`, `to` (RFC3339; default last 30 days), `api_key_id` (admin only), `group_by` (`key`, the default, or `vm`) and `vm_id` (one VM; implies `group_by=vm`).

Usage belongs to the key that caused it: a VM's runtime to the key that created it, a command to the key that ran it. With `group_by=vm` there is one row per key and VM, each with `vm_id`, so usage can be charged per sandbox. A VM that two keys used, such as one an admin ran a command in, has a row for each key, and the VM's usage is their sum. Every runtime window records the VM's vCPU count and configured memory when it is written, and each row sums them: `vcpu_seconds` and `memory_mib_seconds`, which stay correct after the VM is deleted or its shape changed. Runtime written before shapes were recorded is in `unshaped_runtime_seconds` and not in those sums. Usage is written as each metering window closes, so a running VM's current window is not counted yet.

```json
[
  { "api_key_id": "a9842b8c...c385aa", "owner_key": "default", "vm_runtime_seconds": 11.05, "exec_count": 1, "exec_duration_ms": 1 }
]
```

`GET /v1/usage?group_by=vm`:

```json
[
  { "api_key_id": "a9842b8c...c385aa", "owner_key": "default", "vm_id": "uuid", "vm_runtime_seconds": 8.0, "exec_count": 1, "exec_duration_ms": 1 },
  { "api_key_id": "a9842b8c...c385aa", "owner_key": "default", "vm_id": "uuid", "vm_runtime_seconds": 3.05, "exec_count": 0, "exec_duration_ms": 0 }
]
```

Status codes: `200`, `401`, `500`.

### `GET /v1/audit`

Recent audit trail, newest first, from the primary store or, without a fleet database, the node's local outbox. Admins see every key; a non-admin key sees only its own. Query parameters: `api_key_id` (admin only), `vm_id`, `limit` (default 100, max 1000).

```json
[
  { "id": "…", "api_key_id": "a9842b8c...c385aa", "owner_key": "default", "host_id": "node-a", "vm_id": "33827851-…", "action": "exec", "outcome": "ok", "detail": null, "created_at": "2026-07-03T00:00:00Z" }
]
```

Both endpoints record raw stats only. See [USAGE-AND-AUDIT.md](USAGE-AND-AUDIT.md).

Status codes: `200`, `401`, `500`.

## Internal peer API

Internal routes are served only on the dedicated peer listener,
`TARIT_PEER_LISTEN`, never on `TARIT_LISTEN`. In cluster mode that listener
requires mutual TLS unless `TARIT_ALLOW_INSECURE_PEER_HTTP=1` is set for
development. Each request uses a short-lived HMAC bound to method, path, body
hash, nonce, source host, and target host; caller identity is signed separately
and replay protected. The shared key is never transmitted, and the legacy
`X-Peer-Secret` header is rejected. The client certificate must match the leaf
certificate the source node registered for its current boot session. Keep the
peer listener unreachable from public networks.

### Selected internal endpoints

| Method | Path | Body | Success | Purpose |
| --- | --- | --- | --- | --- |
| POST | `/internal/v1/vms` | `CreateVmRequest` | `201 VmRecord` | Create on this node only. Returns 429 + `Retry-After` if this node is full. |
| POST | `/internal/v1/restore` | Private restore request | `201 VmRecord` | Restore on this node only. |
| GET | `/internal/v1/vms/{id}` | none | `200 VmRecord` | Get from this node's local store. |
| GET | `/internal/v1/vms/{id}/status` | none | `200 LiveVmStatus` | Query live status from this node's local VMM. |
| DELETE | `/internal/v1/vms/{id}` | none | `204` | Stop on this node and clear local/fleet ownership. |
| POST | `/internal/v1/vms/{id}/exec` | `{"command":"...","timeout_ms":30000}` | `200 {exit_code,stdout,stderr,duration_ms}` | Execute on this node's VM. |
| POST | `/internal/v1/vms/{id}/pause` | none | `200 VmRecord` | Pause local VM. |
| POST | `/internal/v1/vms/{id}/resume` | none | `200 VmRecord` | Resume local VM. |
| POST | `/internal/v1/vms/{id}/snapshot` | `{"diff":false}` | `200 {snapshot_id,live_snapshot?}` | Snapshot local VM. |
| PATCH | `/internal/v1/vms/{id}/egress` | `EgressUpdateRequest` | `200 {rules_applied}` | Update local VM egress. |

Internal handlers call the same `ops::*_local` functions as public handlers, so local behavior is shared. Peer-forwarded public requests carry the resolved caller identity in the `X-Tarit-Tenant`, `X-Tarit-Role`, and `X-Tarit-Api-Key-Id` headers so the owner node can enforce tenant access before local VM operations. Requests without a valid tenant and role are rejected with `401`; `X-Tarit-Api-Key-Id` may be empty. They intentionally do not perform owner resolution.

## Status code summary

| Status | Meaning |
| --- | --- |
| `200` | Successful read, pause, resume, snapshot, egress update, synchronous execute, or cluster status. |
| `201` | Successful create or restore. |
| `202` | Execution accepted. |
| `204` | Successful delete/stop. |
| `400` | Bad request. Usually malformed JSON or invalid payload shape. |
| `401` | Missing or invalid API credentials or peer request signature. |
| `403` | Authenticated caller is not allowed to access the tenant resource, lacks admin role, or exceeded tenant VM quota. |
| `404` | VM, execution, owner host, or snapshot owner not found. |
| `409` | Genuine state conflict, such as a duplicate requested VM id or an operation invalid for the current VM state, or a VM busy with another operation (`"code": "busy"`, see [Busy VM](#busy-vm)). |
| `429` | Capacity or overload backpressure. Create/restore responses include `Retry-After` in seconds. |
| `500` | Internal, VMM, peer, store, or fleet failure. |
