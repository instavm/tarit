mod auth {
    use axum::{
        body::Body,
        extract::State,
        http::{HeaderMap, Request, StatusCode},
        middleware::Next,
        response::{IntoResponse, Response},
        Json,
    };
    use tarit_types::ErrorBody;

    use super::AppState;
    use crate::config::{ApiIdentity, Config, ON_BEHALF_OF_HEADER};

    pub async fn require_api_key(
        State(state): State<AppState>,
        mut request: Request<Body>,
        next: Next,
    ) -> Response {
        match resolve_identity_from_headers(&state.config, request.headers()) {
            Ok(identity) => {
                request.extensions_mut().insert(identity);
                next.run(request).await
            }
            Err(tarit_types::OrchError::Unauthorized) => unauthorized_response(),
            Err(error) => super::ApiError::from(error).into_response(),
        }
    }

    pub(crate) fn resolve_identity_from_headers(
        config: &Config,
        headers: &HeaderMap,
    ) -> Result<ApiIdentity, tarit_types::OrchError> {
        let key = headers
            .get("X-API-Key")
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
            .ok_or(tarit_types::OrchError::Unauthorized)?;
        let on_behalf_of: Vec<&[u8]> = headers
            .get_all(ON_BEHALF_OF_HEADER)
            .iter()
            .map(|value| value.as_bytes())
            .collect();
        config.api_keys.resolve_acting(key, &on_behalf_of)
    }

    pub(crate) fn unauthorized_response() -> Response {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorBody {
                error: "unauthorized".into(),
                code: None,
            }),
        )
            .into_response()
    }
}

use auth::require_api_key;
use axum::{
    body::to_bytes,
    extract::{DefaultBodyLimit, Extension, Path, Query, Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
    Json, Router,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, RwLock};
use tarit_store::{Store, VolumeTransition};
use tarit_types::Timestamp;
use tarit_types::{
    AuditEvent, BranchRecord, CreateBranchRequest, CreateShareRequest, CreateVmRequest,
    CreateVolumeRequest, EgressPolicyRecord, EgressUpdateRequest, ErrorBody, ExecuteRequest,
    ExecutionRecord, ExecutionStatus, ForkExecutionPath, ForkMetrics, ForkOperationRecord,
    ForkOperationStatus, ForkSnapshotMetrics, ForkSnapshotTermination, ForkVmRequest,
    ForkVmResponse, OrchError, PublicVmRecord, PublicVolumeRecord, PutEgressPolicyRequest,
    RestoreBranchRequest, ShareRecord, ShareTokenResponse, ShareVisibility, SnapshotRequest,
    SnapshotResponse, UpdateBranchHeadRequest, UpdateShareRequest, UsageEvent, UsageSummary,
    VmRecord, VmStatus, VolumeCapabilities, VolumeRecord, VolumeStatus, VolumeStorageClass,
    MAX_EXEC_TIMEOUT_MS,
};
use tarit_volume::{VolumeError, MIN_BLOCK_VOLUME_BYTES};
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::cluster::Owner;
use crate::config::{ApiIdentity, ApiRole, AsyncExecutionLimits, Config};
use crate::openapi;
use crate::peer::PeerClient;
use crate::scheduler::Scheduler;
use crate::shares::ShareRepository;
use crate::supervisor::{VmSpawnConfig, VmmSupervisor};
use crate::{audit, cluster, ops, usage};
use std::time::{Duration, Instant};
use tarit_types::RestoreRequest;
use tarit_types::{audit_action, audit_outcome};

/// A durability write applied by the bounded background store writer. VM
/// lifecycle transitions use the acknowledged variant because reservations and
/// fleet ownership must not advance ahead of SQLite durability. Outbox writes
/// retain their bounded write-behind behavior; executions are acknowledged before caching.
pub enum StoreWrite {
    /// A lifecycle transition that must reach SQLite before its resource
    /// reservation or fleet ownership may be released.
    VmDurable(
        VmRecord,
        tokio::sync::oneshot::Sender<Result<(), OrchError>>,
    ),
    Usage(UsageEvent),
    Audit(AuditEvent),
}

/// The only mutable lifecycle coordination record for a user VM. A record stays
/// here until every durable/externally-visible step has acknowledged; this makes
/// retry ownership explicit instead of inferring it from cache and supervisor
/// side effects.
#[derive(Clone, Debug)]
pub(crate) enum LifecycleState {
    Creating {
        record: VmRecord,
        phase: CreatingPhase,
    },
    Publishing {
        record: VmRecord,
        phase: PublicationPhase,
    },
    Running {
        record: VmRecord,
    },
    /// Owns the durable hibernation binding until stop, publication and resource
    /// release have all converged; retries must not resume the captured guest.
    Hibernating {
        record: VmRecord,
        stopped_at: Option<tarit_types::Timestamp>,
    },
    /// A live VMM transition could not be rolled back or observed. The record
    /// stays registered so the lifecycle sweeper retries VMM observation and
    /// fences the observed state through fleet, SQLite and cache.
    Reconciling {
        record: VmRecord,
        /// Only an explicit VMM Stopped state (not vcpu_alive=false) freezes
        /// usage and owns teardown, even if its control socket later disappears.
        stopped_at: Option<Timestamp>,
    },
    /// A legacy partial warm-registration rollback retained resources. Resources
    /// stay registered until DELETE/stop-all performs the normal terminal
    /// transition; request futures never own asynchronous lifecycle cleanup.
    Abandoned {
        record: VmRecord,
    },
    Terminal {
        record: VmRecord,
        phase: TerminalPhase,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CreatingPhase {
    CacheVisible,
    SQLitePersisted,
    FleetClaimed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PublicationPhase {
    NeedFleetUpdate,
    FleetUpdated,
    SQLitePersisted,
    CacheVisible,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TerminalPhase {
    PersistRecordAndRelease,
    PersistRecordOnly,
    ClearFleetOwnershipAndRelease,
    ClearFleetOwnershipOnly,
    /// A VM whose VMM died stays owned by this host as failed until DELETE,
    /// so the fleet keeps routing GET and DELETE to it.
    PublishFailedOwnership,
    CommitCacheAndRelease,
    CommitCacheOnly,
    /// A crash after which a process may still write the VM's disks: they
    /// stay attached in both stores until DELETE.
    CommitCacheKeepingDisks,
    ReleaseReservation,
    Complete,
    CompleteKeepingDisks,
}

impl LifecycleState {
    pub(crate) fn record(&self) -> &VmRecord {
        match self {
            Self::Creating { record, .. }
            | Self::Publishing { record, .. }
            | Self::Running { record }
            | Self::Hibernating { record, .. }
            | Self::Reconciling { record, .. }
            | Self::Abandoned { record }
            | Self::Terminal { record, .. } => record,
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LifecycleFault {
    /// The next release of a crashed VM's fleet volume attachments fails.
    FleetVolumeUnbind,
    SQLite,
    FleetClaim,
    FleetClear,
    CacheCommit,
    /// The next execution record write fails as in a fleet store outage.
    ExecutionRecord,
    /// The next removal of a create's journal entry fails.
    JournalClear,
    /// The next sync of the store's commits to disk fails.
    CommitSync,
    /// The next policy stored with a new VM's record fails.
    EgressPolicy,
    /// The next on-demand warm restore puts a VM into the pool.
    OnDemandRestored,
    /// The next on-demand warm restore finds the host full.
    OnDemandAtCapacity,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) enum LifecyclePause {
    Fleet,
    SQLite,
    Cache,
    VolumeCopy,
    VolumeCopyCheck,
    /// A create past its existence read, before it records the disk.
    VolumeRecord,
    /// A create past every check, before the provider writes the disk.
    VolumeInit,
    /// A delete past the provider, before it removes the records.
    VolumeDelete,
    /// A rollback that has released both disks, before its final read.
    VolumeRollbackRead,
    /// A copy that has written the disk and given back its source, before
    /// it publishes the disk.
    VolumePublish,
    /// A fleet create that has published the disk, before it publishes the
    /// node's copy of the record.
    VolumePublishLocal,
}

#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct LifecyclePauseControl {
    pub(crate) entered: Arc<tokio::sync::Notify>,
    pub(crate) release: Arc<tokio::sync::Notify>,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Config,
    pub store: Arc<Mutex<Store>>,
    /// In-memory execution status, updated write-through with the store. Lets the
    /// client's 15ms status polling scale to a 200-wide burst without serializing
    /// every poll on the single SQLite connection mutex.
    pub exec_cache: Arc<RwLock<HashMap<Uuid, ExecutionRecord>>>,
    /// In-memory VM records used for fast reads after lifecycle publication.
    /// Lifecycle writes reach SQLite through an acknowledged store operation
    /// before this cache becomes externally visible.
    pub vm_cache: Arc<RwLock<HashMap<Uuid, VmRecord>>>,
    /// Channel to the background store writer (durability, write-behind).
    pub store_tx: tokio::sync::mpsc::Sender<StoreWrite>,
    /// Registered user lifecycle state. The supervisor boot gate establishes
    /// Creating records before VMM work; this map then owns publication and
    /// terminal retry progress until reservations can be released.
    pub(crate) lifecycle: Arc<Mutex<HashMap<Uuid, LifecycleState>>>,
    /// One async mutex per logical VM serializes hibernation activation. All
    /// ingress paths share this gate so an HTTP/PTY/SSH burst starts exactly
    /// one replacement VMM and the remaining callers await its publication.
    pub(crate) activation_gates: Arc<Mutex<HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>>,
    #[cfg(test)]
    pub(crate) lifecycle_faults: Arc<Mutex<Vec<LifecycleFault>>>,
    #[cfg(test)]
    pub(crate) lifecycle_pauses: Arc<Mutex<HashMap<LifecyclePause, LifecyclePauseControl>>>,
    /// Serializes terminal transition retries so a second stop cannot repeat
    /// destructive teardown while the first stop awaits durable persistence.
    /// When both are needed, this gate is acquired before the supervisor boot
    /// gate; boot publication never acquires this gate.
    pub(crate) terminal_transition_gate: Arc<tokio::sync::Mutex<()>>,
    /// Durable audit outbox used by lifecycle operations that cannot rely on
    /// the best-effort background writer.
    pub(crate) audit_outbox: Arc<dyn audit::DurableAuditOutbox>,
    pub(crate) pty_registry: Arc<crate::pty::PtyRegistry>,
    /// Use of each VM: bounds its guest agent sessions and dates its last use.
    pub(crate) activity: Arc<crate::activity::VmActivity>,
    pub(crate) agent_limits: crate::config::AgentLimits,
    /// Resolves the host names in egress policies; see `crate::egress_names`.
    pub(crate) egress_names: Arc<crate::egress_names::EgressNames>,
    /// Tenant secrets; disabled unless `TARIT_SECRETS_KEY_FILE` is set.
    pub(crate) vault: Arc<crate::vault::Vault>,
    /// Adds bound secrets to VMs' HTTPS requests; see `crate::egress_proxy`.
    pub(crate) egress_proxy: Arc<crate::egress_proxy::EgressProxy>,
    /// Newest cursor of the VM event feed; see `crate::events`.
    pub(crate) events: Arc<crate::events::EventFeed>,
    pub supervisor: Arc<VmmSupervisor>,
    pub scheduler: Arc<Scheduler>,
    pub peer: Arc<PeerClient>,
    pub shares: ShareRepository,
    /// Global fleet registry (Postgres). `None` in single-host mode; when set,
    /// enables cross-node placement, VM->owner routing, and membership.
    pub fleet: Option<Arc<tarit_fleet::PostgresFleet>>,
    pub metrics: Arc<crate::metrics::Metrics>,
    pub(crate) share_runtime: Arc<crate::share_gateway::ShareRuntime>,
}

#[derive(Clone)]
pub(crate) struct ApiTrafficLimits {
    concurrency: Arc<tokio::sync::Semaphore>,
    unauthenticated: TrafficBudget,
    tenants: Arc<HashMap<String, TrafficBudget>>,
    service_tenants: Arc<Mutex<ServiceTrafficBudgets>>,
    config: Arc<Config>,
    tenant_isolation: bool,
    timeout: Duration,
}

// Only authenticated service tenants need dynamically allocated buckets.
struct ServiceTrafficBudgets {
    entries: HashMap<String, (Instant, TrafficBudget)>,
    last_sweep: Instant,
}

#[derive(Clone)]
struct TrafficBudget {
    concurrency: Arc<tokio::sync::Semaphore>,
    rate: Arc<Mutex<TokenBucket>>,
    requests_per_second: u64,
}

struct TokenBucket {
    tokens: f64,
    updated_at: Instant,
}

impl TrafficBudget {
    fn new(rate: u64, concurrency: usize) -> Self {
        Self {
            concurrency: Arc::new(tokio::sync::Semaphore::new(concurrency)),
            rate: Arc::new(Mutex::new(TokenBucket {
                tokens: rate as f64,
                updated_at: Instant::now(),
            })),
            requests_per_second: rate,
        }
    }

    fn take_rate_token(&self) -> bool {
        let Ok(mut bucket) = self.rate.lock() else {
            return false;
        };
        let now = Instant::now();
        let replenished = bucket.tokens
            + now.duration_since(bucket.updated_at).as_secs_f64() * self.requests_per_second as f64;
        bucket.tokens = replenished.min(self.requests_per_second as f64);
        bucket.updated_at = now;
        if bucket.tokens < 1.0 {
            false
        } else {
            bucket.tokens -= 1.0;
            true
        }
    }
}

impl ApiTrafficLimits {
    /// Peer requests use signed identities, not API keys. Preserve their fixed
    /// global admission budget; an X-API-Key header must not affect peer limits.
    pub(crate) fn new_peer(config: &Config) -> Self {
        let mut limits = Self::new(config);
        limits.tenant_isolation = false;
        limits.unauthenticated =
            TrafficBudget::new(config.api_requests_per_second, config.api_max_in_flight);
        limits
    }

    pub(crate) fn new(config: &Config) -> Self {
        let shared_cap = (config.api_max_in_flight / 2).max(1);
        let names: std::collections::BTreeSet<_> = config.api_keys.tenants().collect();
        let tenant_concurrency = if names.len() == 1 {
            config.api_max_in_flight
        } else {
            shared_cap
        };
        // Preallocate budgets for configured tenants. Multiple keys for one
        // tenant share its budget. Invalid credentials share a fixed budget.
        let tenants = names
            .into_iter()
            .map(|tenant| {
                (
                    tenant.to_owned(),
                    TrafficBudget::new(config.api_requests_per_second, tenant_concurrency),
                )
            })
            .collect();
        Self {
            concurrency: Arc::new(tokio::sync::Semaphore::new(config.api_max_in_flight)),
            unauthenticated: TrafficBudget::new(config.api_requests_per_second, shared_cap),
            tenants: Arc::new(tenants),
            service_tenants: Arc::new(Mutex::new(ServiceTrafficBudgets {
                entries: HashMap::new(),
                last_sweep: Instant::now(),
            })),
            config: Arc::new(config.clone()),
            tenant_isolation: true,
            timeout: Duration::from_millis(config.api_request_timeout_ms),
        }
    }

    fn budget(&self, identity: Option<&ApiIdentity>) -> Option<TrafficBudget> {
        let Some(identity) = identity else {
            return Some(self.unauthenticated.clone());
        };
        if let Some(budget) = self.tenants.get(&identity.tenant) {
            return Some(budget.clone());
        }
        if !identity.is_service() {
            return Some(self.unauthenticated.clone());
        }
        let mut tenants = self.service_tenants.lock().ok()?;
        let now = Instant::now();
        // After one second the rate bucket is full again. Active requests
        // hold the semaphore even if their caller has already timed out.
        let refill = Duration::from_secs(1);
        if now.duration_since(tenants.last_sweep) >= refill {
            tenants.entries.retain(|_, (used, budget)| {
                now.duration_since(*used) < refill || Arc::strong_count(&budget.concurrency) > 1
            });
            tenants.last_sweep = now;
        }
        let (used, budget) = tenants
            .entries
            .entry(identity.tenant.clone())
            .or_insert_with(|| {
                (
                    now,
                    TrafficBudget::new(
                        self.config.api_requests_per_second,
                        (self.config.api_max_in_flight / 2).max(1),
                    ),
                )
            });
        *used = now;
        Some(budget.clone())
    }
}

tokio::task_local! {
    // Only the HTTP handler observes disconnects. An accepted async job
    // runs in its own task and must outlive the response.
    static COMMAND_CALLER: tokio::sync::oneshot::Sender<()>;
}

/// A queued command can still be abandoned safely before dispatch. Once
/// submitted, let it finish so persistence and cleanup run to completion.
pub(crate) fn ensure_command_requested() -> Result<(), OrchError> {
    if COMMAND_CALLER
        .try_with(|caller| caller.is_closed())
        .unwrap_or(false)
    {
        return Err(OrchError::Unavailable(
            "command cancelled before dispatch".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn enforce_api_traffic(
    State(limits): State<ApiTrafficLimits>,
    request: Request,
    next: middleware::Next,
) -> Response {
    let identity = if limits.tenant_isolation {
        match request.extensions().get::<crate::pty::ConnectIdentity>() {
            Some(identity) => identity.0.clone(),
            None => auth::resolve_identity_from_headers(&limits.config, request.headers()).ok(),
        }
    } else {
        None
    };
    let Some(budget) = limits.budget(identity.as_ref()) else {
        return overloaded_response("API traffic budget unavailable");
    };
    if !budget.take_rate_token() {
        return overloaded_response("API rate limit exceeded");
    }
    let Ok(tenant_permit) = Arc::clone(&budget.concurrency).try_acquire_owned() else {
        return overloaded_response("API concurrency limit exceeded");
    };
    // Authenticated API keys and PTY tokens share their tenant budget.
    // Invalid credentials have a separate bounded admission domain.
    let permit = if identity.is_some() {
        match Arc::clone(&limits.concurrency).try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => return overloaded_response("API concurrency limit exceeded"),
        }
    } else {
        None
    };
    // Own the handler in a spawned task so the deadline cannot cancel a
    // mutating operation mid-flight: `spawn_blocking` VMM transitions would
    // otherwise keep running while their persistence and rollback logic is
    // dropped. On timeout the task runs to completion (holding its
    // concurrency permit) and only the response is abandoned.
    let (caller, _waiting) = tokio::sync::oneshot::channel();
    let mut handler = tokio::spawn(async move {
        let _permit = permit;
        let _tenant_permit = tenant_permit;
        COMMAND_CALLER.scope(caller, next.run(request)).await
    });
    match tokio::time::timeout(limits.timeout, &mut handler).await {
        Ok(Ok(response)) => response,
        Ok(Err(join_error)) => {
            tracing::error!(%join_error, "API handler task failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorBody {
                    error: "API handler failed".into(),
                    code: None,
                }),
            )
                .into_response()
        }
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(ErrorBody {
                error: "API request deadline exceeded".into(),
                code: None,
            }),
        )
            .into_response(),
    }
}

fn overloaded_response(message: &str) -> Response {
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(ErrorBody {
            error: message.to_string(),
            code: None,
        }),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

pub struct ApiError(pub OrchError);

impl From<OrchError> for ApiError {
    fn from(value: OrchError) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let err = self.0;
        let error = match &err {
            OrchError::Overloaded { message, .. } if message == "taritd is shutting down" => {
                message.clone()
            }
            OrchError::Unavailable(message) if message == cluster::HOOK_PEER_UNAVAILABLE => {
                message.clone()
            }
            OrchError::Unavailable(_) => "service unavailable".into(),
            OrchError::Internal(_) => "internal error".into(),
            OrchError::Vmm(_) | OrchError::ReflinkRequired(_) => "VM operation failed".into(),
            _ => err.to_string(),
        };
        // The response body hides internal detail; keep the full cause
        // observable server-side or failures become undiagnosable.
        if matches!(
            &err,
            OrchError::Unavailable(_)
                | OrchError::Internal(_)
                | OrchError::Vmm(_)
                | OrchError::ReflinkRequired(_)
        ) {
            tracing::error!(error = %err, "request failed");
        }
        let status =
            StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let code = err.code().map(str::to_owned);
        let mut response = (status, Json(ErrorBody { error, code })).into_response();
        let retry_after_secs = err.retry_after_secs().or_else(|| {
            cluster::is_fleet_outage(&err).then_some(cluster::FLEET_OUTAGE_RETRY_AFTER_SECS)
        });
        if let Some(retry_after_secs) = retry_after_secs {
            if let Ok(value) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
        }
        response
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct PublicVmRuntimeStatus {
    state: String,
    uptime_ms: u64,
    vcpus: u8,
    mem_mib: u64,
    vcpu_alive: bool,
}

fn public_vm_runtime_status(status: serde_json::Value) -> Result<PublicVmRuntimeStatus, OrchError> {
    serde_json::from_value(status)
        .map_err(|_| OrchError::Internal("invalid VMM status response".into()))
}

pub(crate) fn public_operation_error(error: &OrchError) -> String {
    match error {
        OrchError::Unavailable(_) => "service unavailable".into(),
        OrchError::Internal(_) => "internal error".into(),
        OrchError::Vmm(_) | OrchError::ReflinkRequired(_) => "VM operation failed".into(),
        _ => error.to_string(),
    }
}

enum ShareApiError {
    InvalidRequest,
    BadRequest,
    NotFound,
    Conflict,
    Forbidden,
    OwnerUnavailable,
    ServiceUnavailable,
    FleetUnavailable,
    AuditUnavailable,
}

impl ShareApiError {
    fn from_service(error: OrchError) -> Self {
        match error {
            error if cluster::is_fleet_outage(&error) => Self::FleetUnavailable,
            OrchError::BadRequest(error) | OrchError::Unprocessable(error) => {
                tracing::debug!(%error, "share request rejected");
                Self::BadRequest
            }
            OrchError::NotFound(error) => {
                tracing::debug!(%error, "share resource not found");
                Self::NotFound
            }
            error @ (OrchError::Conflict(_)
            | OrchError::SnapshotReferenced(_)
            | OrchError::ShareCollision(_)
            | OrchError::ShareTargetChanged) => {
                tracing::debug!(%error, "share request conflicted");
                Self::Conflict
            }
            // The public API key was already authenticated by middleware. A
            // share-service 401 can only be an internal peer authentication
            // failure, which must not be disclosed as a caller credential error.
            OrchError::Unauthorized => Self::OwnerUnavailable,
            OrchError::Forbidden(error) => {
                tracing::debug!(%error, "share request forbidden");
                Self::Forbidden
            }
            error @ (OrchError::Unavailable(_)
            | OrchError::Internal(_)
            | OrchError::Vmm(_)
            | OrchError::Overloaded { .. }
            | OrchError::HostCapacity { .. }
            | OrchError::NoWarmVm(_)
            | OrchError::ReflinkRequired(_)) => {
                tracing::warn!(error = %error, "share service unavailable");
                Self::ServiceUnavailable
            }
        }
    }

    fn audit_unavailable(action: &str) -> Self {
        tracing::error!(action, "share audit pipeline unavailable");
        Self::AuditUnavailable
    }
}

impl IntoResponse for ShareApiError {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Self::InvalidRequest | Self::BadRequest => {
                (StatusCode::BAD_REQUEST, "invalid share request")
            }
            Self::NotFound => (StatusCode::NOT_FOUND, "share not found"),
            Self::Conflict => (StatusCode::CONFLICT, "share conflict"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            Self::OwnerUnavailable => (StatusCode::SERVICE_UNAVAILABLE, "owner_unavailable"),
            Self::ServiceUnavailable | Self::FleetUnavailable => {
                (StatusCode::SERVICE_UNAVAILABLE, "share service unavailable")
            }
            Self::AuditUnavailable => (StatusCode::SERVICE_UNAVAILABLE, "share audit unavailable"),
        };
        let mut response = (
            status,
            Json(ErrorBody {
                error: error.into(),
                code: None,
            }),
        )
            .into_response();
        if matches!(self, Self::FleetUnavailable) {
            response.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from(cluster::FLEET_OUTAGE_RETRY_AFTER_SECS),
            );
        }
        response
    }
}

/// Detached work retains admission until terminal persistence, not just HTTP 202.
#[derive(Clone)]
struct AsyncExecutionAdmission {
    global: Arc<tokio::sync::Semaphore>,
    tenants: Arc<Mutex<HashMap<String, std::sync::Weak<tokio::sync::Semaphore>>>>,
    vms: Arc<Mutex<HashMap<Uuid, std::sync::Weak<tokio::sync::Semaphore>>>>,
    tenant_limit: usize,
    vm_limit: usize,
}

struct AsyncExecutionPermits {
    _tenant: tokio::sync::OwnedSemaphorePermit,
    _vm: tokio::sync::OwnedSemaphorePermit,
    _global: tokio::sync::OwnedSemaphorePermit,
}

/// The caller's tenant reservation, taken before the VM is resolved. VM and
/// global capacity are reserved only after the caller is authorised for the VM,
/// so a tenant cannot occupy another tenant's per-VM queue with requests that
/// will be refused.
struct TenantAsyncPermit(tokio::sync::OwnedSemaphorePermit);

impl AsyncExecutionAdmission {
    fn new(api_max: usize, limits: AsyncExecutionLimits) -> Self {
        let global_limit = api_max.min(limits.global);
        Self {
            global: Arc::new(tokio::sync::Semaphore::new(global_limit)),
            tenants: Default::default(),
            vms: Default::default(),
            tenant_limit: limits.per_tenant.min((global_limit / 2).max(1)),
            vm_limit: limits.per_vm,
        }
    }

    #[cfg(test)]
    fn acquire(&self, tenant: &str, vm_id: Uuid) -> Result<AsyncExecutionPermits, OrchError> {
        self.admit(self.acquire_tenant(tenant)?, vm_id)
    }

    fn acquire_tenant(&self, tenant: &str) -> Result<TenantAsyncPermit, OrchError> {
        Ok(TenantAsyncPermit(
            keyed(&self.tenants, tenant.to_owned(), self.tenant_limit)?
                .try_acquire_owned()
                .map_err(|_| overloaded())?,
        ))
    }

    /// Call only after the caller is authorised for `vm_id`.
    fn admit(
        &self,
        tenant: TenantAsyncPermit,
        vm_id: Uuid,
    ) -> Result<AsyncExecutionPermits, OrchError> {
        // RAII releases the tenant reservation on every later rejection/error path.
        let vm = keyed(&self.vms, vm_id, self.vm_limit)?
            .try_acquire_owned()
            .map_err(|_| overloaded())?;
        let global = self
            .global
            .clone()
            .try_acquire_owned()
            .map_err(|_| overloaded())?;
        Ok(AsyncExecutionPermits {
            _tenant: tenant.0,
            _vm: vm,
            _global: global,
        })
    }
}

fn keyed<K: Eq + std::hash::Hash>(
    map: &Mutex<HashMap<K, std::sync::Weak<tokio::sync::Semaphore>>>,
    key: K,
    limit: usize,
) -> Result<Arc<tokio::sync::Semaphore>, OrchError> {
    let mut map = map
        .lock()
        .map_err(|_| OrchError::Internal("execution admission lock".into()))?;
    // Weak references let idle keys disappear rather than growing with
    // every tenant/VM ever seen. Live permits keep their semaphore alive.
    map.retain(|_, value| value.strong_count() > 0);
    if let Some(semaphore) = map.get(&key).and_then(std::sync::Weak::upgrade) {
        return Ok(semaphore);
    }
    let semaphore = Arc::new(tokio::sync::Semaphore::new(limit));
    map.insert(key, Arc::downgrade(&semaphore));
    Ok(semaphore)
}

fn overloaded() -> OrchError {
    OrchError::Overloaded {
        message: "asynchronous execution capacity exhausted".into(),
        retry_after_secs: 1,
    }
}

// Install exactly the same handlers on the authenticated peer listener. Only
// the public router can forward, so a stale owner cannot create a proxy loop.
pub(crate) fn owner_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/vms/{id}/pty/sessions",
            post(crate::pty::create_session).get(crate::pty::list_sessions),
        )
        .route(
            "/v1/vms/{id}/pty/sessions/{pty_id}",
            get(crate::pty::get_session).delete(crate::pty::delete_session),
        )
        .route(
            "/v1/vms/{id}/pty/sessions/{pty_id}/resize",
            post(crate::pty::resize_session),
        )
        .route(
            "/v1/vms/{id}/idle-policy",
            get(crate::idle::get_idle_policy).put(crate::idle::put_idle_policy),
        )
        .route(
            "/v1/vms/{id}/exec",
            post(crate::sandbox_api::exec_vm).get(crate::tracked_exec::list_commands),
        )
        .route(
            "/v1/vms/{id}/exec/{exec_id}",
            get(crate::tracked_exec::get_command).delete(crate::tracked_exec::remove_command),
        )
        .route(
            "/v1/vms/{id}/exec/{exec_id}/output",
            get(crate::tracked_exec::command_output),
        )
        .route(
            "/v1/vms/{id}/exec/{exec_id}/kill",
            post(crate::tracked_exec::kill_command),
        )
        .route(
            "/v1/vms/{id}/files",
            get(crate::sandbox_api::read_file)
                .put(crate::sandbox_api::write_file)
                .delete(crate::sandbox_api::remove_file),
        )
        .route(
            "/v1/vms/{id}/files/list",
            get(crate::sandbox_api::list_files),
        )
        .route(
            "/v1/vms/{id}/files/stat",
            get(crate::sandbox_api::stat_file),
        )
        .route(
            "/v1/vms/{id}/files/mkdir",
            post(crate::sandbox_api::make_dir),
        )
        .route(
            "/v1/vms/{id}/files/move",
            post(crate::sandbox_api::move_file),
        )
        .route(
            "/v1/vms/{id}/snapshots",
            get(crate::checkpoints::list_vm_snapshots),
        )
        .route(
            "/v1/vms/{id}/rollback",
            post(crate::checkpoints::rollback_vm),
        )
}

async fn forward_to_owner(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(params): Path<HashMap<String, String>>,
    request: Request,
    next: middleware::Next,
) -> Result<Response, ApiError> {
    if state.fleet.is_some() {
        let id = params
            .get("id")
            .and_then(|raw| Uuid::parse_str(raw).ok())
            .ok_or_else(|| OrchError::BadRequest("invalid VM id".into()))?;
        // The handlers recheck ownership and can recover a hibernated VM
        // whose owner is stale. Preserve that path on an unavailable lookup.
        if !ops::serving_without_fleet(&state, id) {
            match cluster::resolve_owner(&state, id).await {
                // An owner without these routes (v0.2.0) is answered here, by
                // the handler, as before forwarding existed.
                Ok(Owner::Remote(peer)) if peer.serves_sandbox_routes => {
                    return state
                        .peer
                        .proxy_sandbox_http(
                            &peer,
                            &identity,
                            request,
                            state.config.api_max_body_bytes,
                        )
                        .await;
                }
                Ok(_) | Err(OrchError::Unavailable(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(next.run(request).await)
}

pub fn router(state: AppState) -> Router {
    let traffic_limits = ApiTrafficLimits::new(&state.config);
    let async_executions = AsyncExecutionAdmission::new(
        state.config.api_max_in_flight,
        state.config.async_execution_limits,
    );
    let max_body_bytes = state.config.api_max_body_bytes;
    let protected = Router::new()
        .route("/v1/vms", post(create_vm).get(list_vms))
        .route("/v1/vms/{id}", get(get_vm).delete(delete_vm))
        .route("/v1/vms/{id}/status", get(vm_status))
        .route("/v1/vms/{id}/balloon", get(get_balloon).put(set_balloon))
        .merge(owner_routes().route_layer(middleware::from_fn_with_state(
            state.clone(),
            forward_to_owner,
        )))
        .route("/v1/vms/{id}/pause", post(pause_vm))
        .route("/v1/vms/{id}/suspend", post(suspend_vm))
        .route("/v1/vms/{id}/hibernate", post(hibernate_vm))
        .route("/v1/vms/{id}/resume", post(resume_vm))
        .route("/v1/vms/{id}/snapshot", post(snapshot_vm))
        .route("/v1/snapshots", get(list_snapshots))
        .route("/v1/snapshots/{id}", delete(delete_snapshot))
        .route("/v1/vms/{id}/fork", post(fork_vm))
        .route("/v1/restore", post(restore_vm))
        .route("/v1/execute_async", post(execute_async))
        .route("/v1/execute", post(execute))
        .route("/v1/executions/{id}", get(get_execution))
        .route("/v1/volumes", post(create_volume_routed).get(list_volumes))
        .route("/v1/volumes/{id}/rollback", post(rollback_volume_routed))
        .route("/v1/volumes/{id}", get(get_volume).delete(delete_volume))
        .route("/v1/egress/vm/{id}", patch(update_egress))
        .route("/v1/branches", post(create_branch).get(list_branches))
        .route(
            "/v1/branches/{id}",
            get(get_branch)
                .put(update_branch_head)
                .delete(delete_branch),
        )
        .route("/v1/branches/{id}/restore", post(restore_branch))
        .route("/v1/branches/{id}/fork", post(restore_branch))
        .route(
            "/v1/vms/{id}/egress-policy",
            get(get_egress_policy).put(put_egress_policy),
        )
        .route(
            "/v1/vms/{id}/egress-policy/resolved",
            get(crate::egress_names::get_resolved_egress),
        )
        .route(
            "/v1/vms/{id}/secrets",
            get(crate::vault::get_vm_secrets).put(crate::vault::put_vm_secrets),
        )
        .route("/v1/secrets", get(crate::vault::list_secrets))
        .route(
            "/v1/secrets/{name}",
            get(crate::vault::get_secret)
                .put(crate::vault::put_secret)
                .delete(crate::vault::delete_secret),
        )
        .route(
            "/v1/vms/{id}/egress-exit",
            get(crate::egress_exits::get_exit).put(crate::egress_exits::put_exit),
        )
        .route("/v1/egress-exits", get(crate::egress_exits::list))
        .route("/v1/events", get(crate::events::list_events))
        .route(
            "/v1/vms/{id}/env",
            get(crate::vm_env::get_env).put(crate::vm_env::put_env),
        )
        .route(
            "/v1/vms/{id}/labels",
            get(crate::labels::get_labels).put(crate::labels::put_labels),
        )
        .route(
            "/v1/vms/{id}/recording",
            get(crate::recordings::get_policy).put(crate::recordings::put_policy),
        )
        .route("/v1/vms/{id}/recordings", get(crate::recordings::list))
        .route(
            "/v1/vms/{id}/recordings/{recording_id}",
            get(crate::recordings::download).delete(crate::recordings::delete),
        )
        .route("/v1/shares", post(create_share).get(list_shares))
        .route(
            "/v1/shares/{id}",
            get(get_share).patch(update_share).delete(revoke_share),
        )
        .route("/v1/shares/{id}/tokens", post(issue_share_token))
        .route(
            "/v1/ssh-keys",
            post(crate::ssh_keys::create_ssh_key).get(crate::ssh_keys::list_ssh_keys),
        )
        .route(
            "/v1/ssh-keys/{key_id}",
            delete(crate::ssh_keys::delete_ssh_key),
        )
        .route("/v1/cluster", get(cluster_status))
        .route("/v1/warm-pool", get(warm_pool_status))
        .route("/v1/usage", get(usage_stats))
        .route("/v1/audit", get(audit_log))
        .route("/metrics", get(metrics_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_api_key,
        ))
        .layer(Extension(async_executions))
        .layer(DefaultBodyLimit::max(max_body_bytes));
    let admitted = protected
        .layer(middleware::from_fn_with_state(
            traffic_limits.clone(),
            enforce_api_traffic,
        ))
        .merge(
            Router::new().route(
                "/v1/vms/{id}/pty/{pty_id}/connect",
                get(crate::pty::connect_ws)
                    .layer(middleware::from_fn_with_state(
                        traffic_limits,
                        enforce_api_traffic,
                    ))
                    .layer(middleware::from_fn_with_state(
                        state.clone(),
                        crate::pty::identify_connect,
                    )),
            ),
        );

    Router::new()
        .route("/health", get(health))
        .route("/livez", get(livez))
        .route("/startupz", get(startupz))
        .route("/readyz", get(readyz))
        .route("/openapi.yaml", get(openapi::spec))
        .route("/docs", get(openapi::docs))
        .merge(admitted)
        .fallback(not_found)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(ErrorBody {
            error: "not found".into(),
            code: None,
        }),
    )
        .into_response()
}

async fn health(State(state): State<AppState>) -> Response {
    live_health(&state)
}

async fn livez(State(state): State<AppState>) -> Response {
    live_health(&state)
}

async fn startupz(State(state): State<AppState>) -> Response {
    let mut checks = BTreeMap::new();
    checks.insert("configuration", "ok");
    checks.insert("local_store", local_store_health(&state));
    checks.insert(
        "persistence_queue",
        if state.store_tx.is_closed() {
            "closed"
        } else {
            "ok"
        },
    );
    health_response(checks)
}

async fn readyz(State(state): State<AppState>) -> Response {
    let mut checks = BTreeMap::new();
    checks.insert("local_store", local_store_health(&state));
    checks.insert(
        "persistence_queue",
        if state.store_tx.is_closed() {
            "closed"
        } else if state.store_tx.capacity() == 0 {
            "saturated"
        } else {
            "ok"
        },
    );
    let admission = state.supervisor.admission_gate();
    checks.insert(
        "admission",
        if admission.is_closed() {
            "closed"
        } else {
            "ok"
        },
    );
    checks.insert(
        "disk_pressure",
        if state.supervisor.disk_pressure_snapshot().pressured {
            "pressure"
        } else {
            "ok"
        },
    );
    if let Some(fleet) = &state.fleet {
        let fleet_status =
            match tokio::time::timeout(Duration::from_secs(2), fleet.healthcheck()).await {
                Ok(Ok(())) => "ok",
                Ok(Err(_)) => "error",
                Err(_) => "timeout",
            };
        checks.insert("fleet_store", fleet_status);
    }
    health_response(checks)
}

fn live_health(state: &AppState) -> Response {
    let mut checks = BTreeMap::new();
    checks.insert(
        "persistence_worker",
        if state.store_tx.is_closed() {
            "closed"
        } else {
            "ok"
        },
    );
    health_response(checks)
}

fn local_store_health(state: &AppState) -> &'static str {
    match state.store.try_lock() {
        Ok(store) if store.healthcheck().is_ok() => "ok",
        Ok(_) => "error",
        // A held mutex means the writer is actively using the single SQLite
        // connection, not that it is unhealthy. Avoid readiness flapping under
        // normal write load.
        Err(std::sync::TryLockError::WouldBlock) => "ok",
        Err(std::sync::TryLockError::Poisoned(_)) => "poisoned",
    }
}

fn health_response(checks: BTreeMap<&'static str, &'static str>) -> Response {
    let healthy = checks.values().all(|status| *status == "ok");
    let status = if healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(serde_json::json!({
            "status": if healthy { "ok" } else { "unhealthy" },
            "checks": checks,
        })),
    )
        .into_response()
}

async fn create_share(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    request: Request,
) -> Result<(StatusCode, Json<ShareRecord>), ShareApiError> {
    let request = parse_share_json::<CreateShareRequest>(request).await;
    let attempted = match &request {
        Ok(request) => ShareAuditFields::from_create_request(request),
        Err(fields) => *fields,
    };
    record_share_audit(
        &state,
        &identity,
        audit_action::CREATE_SHARE,
        attempted,
        audit_outcome::ATTEMPT,
    )?;
    let request = match request {
        Ok(request) => request,
        Err(_) => {
            record_share_audit(
                &state,
                &identity,
                audit_action::CREATE_SHARE,
                attempted,
                audit_outcome::ERROR,
            )?;
            return Err(ShareApiError::InvalidRequest);
        }
    };
    match crate::shares::create(&state, &identity, request).await {
        Ok(share) => {
            record_share_audit(
                &state,
                &identity,
                audit_action::CREATE_SHARE,
                ShareAuditFields::from(&share),
                audit_outcome::OK,
            )?;
            Ok((StatusCode::CREATED, Json(share)))
        }
        Err(error) => {
            record_share_audit(
                &state,
                &identity,
                audit_action::CREATE_SHARE,
                attempted,
                audit_outcome_for(&error),
            )?;
            Err(ShareApiError::from_service(error))
        }
    }
}

async fn list_shares(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
) -> Result<Json<Vec<ShareRecord>>, ShareApiError> {
    Ok(Json(
        crate::shares::list(&state, &identity)
            .await
            .map_err(ShareApiError::from_service)?,
    ))
}

async fn get_share(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<String>,
) -> Result<Json<ShareRecord>, ShareApiError> {
    let id = parse_share_id(id)?;
    Ok(Json(
        crate::shares::get(&state, &identity, id)
            .await
            .map_err(ShareApiError::from_service)?,
    ))
}

async fn update_share(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<String>,
    request: Request,
) -> Result<Json<ShareRecord>, ShareApiError> {
    let id = parse_lifecycle_share_id(&state, &identity, audit_action::UPDATE_SHARE, id)?;
    let pre_mutation = share_audit_fields(&state, &identity, id).await;
    let request = parse_share_json::<UpdateShareRequest>(request).await;
    let attempted = match &request {
        Ok(request) => pre_mutation.merge(ShareAuditFields::from_update_request(request)),
        Err(fields) => pre_mutation.merge(*fields),
    };
    record_share_audit(
        &state,
        &identity,
        audit_action::UPDATE_SHARE,
        attempted,
        audit_outcome::ATTEMPT,
    )?;
    let request = match request {
        Ok(request) => request,
        Err(_) => {
            record_share_audit(
                &state,
                &identity,
                audit_action::UPDATE_SHARE,
                attempted,
                audit_outcome::ERROR,
            )?;
            return Err(ShareApiError::InvalidRequest);
        }
    };
    match crate::shares::update(&state, &identity, id, request).await {
        Ok(share) => {
            record_share_audit(
                &state,
                &identity,
                audit_action::UPDATE_SHARE,
                ShareAuditFields::from(&share),
                audit_outcome::OK,
            )?;
            Ok(Json(share))
        }
        Err(error) => {
            record_share_audit(
                &state,
                &identity,
                audit_action::UPDATE_SHARE,
                attempted,
                audit_outcome_for(&error),
            )?;
            Err(ShareApiError::from_service(error))
        }
    }
}

async fn revoke_share(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<String>,
) -> Result<StatusCode, ShareApiError> {
    let id = parse_lifecycle_share_id(&state, &identity, audit_action::REVOKE_SHARE, id)?;
    let pre_mutation = share_audit_fields(&state, &identity, id).await;
    record_share_audit(
        &state,
        &identity,
        audit_action::REVOKE_SHARE,
        pre_mutation,
        audit_outcome::ATTEMPT,
    )?;
    match crate::shares::revoke(&state, &identity, id).await {
        Ok(share) => {
            record_share_audit(
                &state,
                &identity,
                audit_action::REVOKE_SHARE,
                ShareAuditFields::from(&share),
                audit_outcome::OK,
            )?;
            Ok(StatusCode::NO_CONTENT)
        }
        Err(error) => {
            record_share_audit(
                &state,
                &identity,
                audit_action::REVOKE_SHARE,
                pre_mutation,
                audit_outcome_for(&error),
            )?;
            Err(ShareApiError::from_service(error))
        }
    }
}

async fn issue_share_token(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<String>,
) -> Result<Json<ShareTokenResponse>, ShareApiError> {
    let id = parse_lifecycle_share_id(&state, &identity, audit_action::ISSUE_SHARE_TOKEN, id)?;
    let pre_mutation = share_audit_fields(&state, &identity, id).await;
    record_share_audit(
        &state,
        &identity,
        audit_action::ISSUE_SHARE_TOKEN,
        pre_mutation,
        audit_outcome::ATTEMPT,
    )?;
    match crate::shares::issue_token(&state, &identity, id, Timestamp::now()).await {
        Ok(token) => {
            record_share_audit(
                &state,
                &identity,
                audit_action::ISSUE_SHARE_TOKEN,
                pre_mutation,
                audit_outcome::OK,
            )?;
            Ok(Json(token))
        }
        Err(error) => {
            record_share_audit(
                &state,
                &identity,
                audit_action::ISSUE_SHARE_TOKEN,
                pre_mutation,
                audit_outcome_for(&error),
            )?;
            Err(ShareApiError::from_service(error))
        }
    }
}

#[derive(Clone, Copy, Default)]
struct ShareAuditFields {
    share_id: Option<Uuid>,
    vm_id: Option<Uuid>,
    guest_port: Option<u16>,
    attempted_guest_port: Option<i64>,
    visibility: Option<ShareVisibility>,
}

impl From<&ShareRecord> for ShareAuditFields {
    fn from(share: &ShareRecord) -> Self {
        Self {
            share_id: Some(share.id),
            vm_id: Some(share.vm_id),
            guest_port: Some(share.guest_port),
            attempted_guest_port: None,
            visibility: Some(share.visibility),
        }
    }
}

impl ShareAuditFields {
    fn from_create_request(request: &CreateShareRequest) -> Self {
        Self {
            vm_id: Some(request.vm_id),
            guest_port: Some(request.guest_port),
            visibility: Some(request.visibility),
            ..Default::default()
        }
    }

    fn from_update_request(request: &UpdateShareRequest) -> Self {
        Self {
            vm_id: request.vm_id,
            guest_port: request.guest_port,
            visibility: request.visibility,
            ..Default::default()
        }
    }

    fn from_malformed_json(body: &[u8]) -> Self {
        let Ok(serde_json::Value::Object(object)) = serde_json::from_slice(body) else {
            return Self::default();
        };
        let (guest_port, attempted_guest_port) = match object.get("guest_port") {
            Some(serde_json::Value::Number(port)) => match port.as_i64() {
                Some(port) => match u16::try_from(port).ok() {
                    Some(port) => (Some(port), None),
                    None => (None, Some(port)),
                },
                None => (None, None),
            },
            _ => (None, None),
        };
        Self {
            vm_id: object
                .get("vm_id")
                .and_then(serde_json::Value::as_str)
                .and_then(|id| Uuid::parse_str(id).ok()),
            guest_port,
            attempted_guest_port,
            visibility: object
                .get("visibility")
                .and_then(serde_json::Value::as_str)
                .and_then(|visibility| match visibility {
                    "public" => Some(ShareVisibility::Public),
                    "private" => Some(ShareVisibility::Private),
                    _ => None,
                }),
            ..Default::default()
        }
    }

    fn merge(self, attempted: Self) -> Self {
        Self {
            share_id: attempted.share_id.or(self.share_id),
            vm_id: attempted.vm_id.or(self.vm_id),
            guest_port: attempted.guest_port.or(self.guest_port),
            attempted_guest_port: attempted.attempted_guest_port.or(self.attempted_guest_port),
            visibility: attempted.visibility.or(self.visibility),
        }
    }
}

const MAX_SHARE_REQUEST_BYTES: usize = 1024 * 1024;

async fn parse_share_json<T: DeserializeOwned>(request: Request) -> Result<T, ShareAuditFields> {
    let (parts, body) = request.into_parts();
    let body = match to_bytes(body, MAX_SHARE_REQUEST_BYTES).await {
        Ok(body) => body,
        Err(error) => {
            tracing::debug!(%error, "invalid share request body");
            return Err(ShareAuditFields::default());
        }
    };
    let fields = ShareAuditFields::from_malformed_json(&body);
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type.is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"))
    }) {
        tracing::debug!("invalid share content type");
        return Err(fields);
    }
    serde_json::from_slice(&body).map_err(|error| {
        tracing::debug!(%error, "invalid share request");
        fields
    })
}

fn parse_share_id(id: String) -> Result<Uuid, ShareApiError> {
    Uuid::parse_str(&id).map_err(|error| {
        tracing::debug!(%error, "invalid share path");
        ShareApiError::InvalidRequest
    })
}

fn parse_lifecycle_share_id(
    state: &AppState,
    identity: &ApiIdentity,
    action: &str,
    id: String,
) -> Result<Uuid, ShareApiError> {
    match parse_share_id(id) {
        Ok(id) => Ok(id),
        Err(error) => {
            record_share_audit(
                state,
                identity,
                action,
                ShareAuditFields::default(),
                audit_outcome::ATTEMPT,
            )?;
            record_share_audit(
                state,
                identity,
                action,
                ShareAuditFields::default(),
                audit_outcome::ERROR,
            )?;
            Err(error)
        }
    }
}

async fn share_audit_fields(
    state: &AppState,
    identity: &ApiIdentity,
    id: Uuid,
) -> ShareAuditFields {
    match state.shares.get(id).await {
        // The caller can read its audit trail back, so it must only carry
        // metadata of shares the caller is allowed to see.
        Ok(Some(share)) if identity.is_admin() || share.owner_key == identity.tenant => {
            ShareAuditFields::from(&share)
        }
        Ok(_) | Err(_) => ShareAuditFields {
            share_id: Some(id),
            ..Default::default()
        },
    }
}

fn audit_outcome_for(error: &OrchError) -> &'static str {
    match error {
        OrchError::Forbidden(_) => audit_outcome::DENIED,
        _ => audit_outcome::ERROR,
    }
}

fn record_share_audit(
    state: &AppState,
    identity: &ApiIdentity,
    action: &str,
    fields: ShareAuditFields,
    outcome: &str,
) -> Result<(), ShareApiError> {
    let vm_id = fields.vm_id;
    let mut detail_fields = Vec::new();
    if let Some(share_id) = fields.share_id {
        detail_fields.push(format!("share_id={share_id}"));
    }
    if let Some(vm_id) = fields.vm_id {
        detail_fields.push(format!("vm_id={vm_id}"));
    }
    if let Some(guest_port) = fields.guest_port {
        detail_fields.push(format!("guest_port={guest_port}"));
    }
    if let Some(attempted_guest_port) = fields.attempted_guest_port {
        detail_fields.push(format!("attempted_guest_port={attempted_guest_port}"));
    }
    if let Some(visibility) = fields.visibility {
        let visibility = match visibility {
            ShareVisibility::Public => "public",
            ShareVisibility::Private => "private",
        };
        detail_fields.push(format!("visibility={visibility}"));
    }
    let detail = (!detail_fields.is_empty()).then(|| detail_fields.join("; "));
    audit::record_required(state, identity, action, vm_id, outcome, detail)
        .map_err(|_| ShareApiError::audit_unavailable(action))
}

fn validate_volume_name(name: &str) -> Result<(), OrchError> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(OrchError::BadRequest(
            "volume name must be 1..=128 ASCII [A-Za-z0-9._-] bytes".into(),
        ));
    }
    Ok(())
}

fn volume_provider_error(id: Uuid, error: VolumeError) -> OrchError {
    match error {
        VolumeError::Invalid(message) => OrchError::BadRequest(message),
        VolumeError::NotFound => OrchError::NotFound(format!("volume {id}")),
        VolumeError::Conflict => OrchError::Conflict(format!(
            "volume {id} has different immutable provider properties"
        )),
        VolumeError::Unsupported(message) => OrchError::Unprocessable(message),
        VolumeError::IdentityMismatch => {
            tracing::error!(volume_id = %id, "volume provider identity/generation mismatch");
            OrchError::Conflict(format!("volume {id} attachment identity changed"))
        }
        VolumeError::Busy => OrchError::Conflict(format!("volume {id} is busy")),
        VolumeError::Timeout => OrchError::Unavailable(format!("volume {id} provider timed out")),
        VolumeError::UnsafeObject | VolumeError::Io(_) => {
            tracing::error!(volume_id = %id, %error, "volume provider failed closed");
            OrchError::Internal("volume provider operation failed".into())
        }
    }
}

fn public_volume(record: VolumeRecord) -> PublicVolumeRecord {
    PublicVolumeRecord::from(record)
}

pub(crate) fn volume_fleet_err(error: tarit_fleet::FleetError) -> OrchError {
    match error {
        tarit_fleet::FleetError::NotFound => OrchError::NotFound("volume not found".into()),
        tarit_fleet::FleetError::Conflict(message) => OrchError::Conflict(message),
        other => crate::cluster::fleet_error("fleet volume operation", other),
    }
}

async fn read_volume(state: &AppState, owner: &str, id: Uuid) -> Result<VolumeRecord, OrchError> {
    let found = match &state.fleet {
        Some(fleet) => {
            crate::cluster::fleet_lookup("fleet get_volume", fleet.get_volume(owner, id))
                .await?
                .map_err(volume_fleet_err)?
        }
        None => state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock".into()))?
            .get_volume(owner, id)
            .map_err(store_err)?,
    };
    Ok(found)
}

/// On a single node `key` is the incarnation the request holds, and a row
/// with another key is not this disk. On a fleet worker the row is the
/// node's copy, transitioned as it is.
fn local_store_transition(
    state: &AppState,
    owner: &str,
    id: Uuid,
    key: Option<Uuid>,
    from: VolumeStatus,
    to: VolumeStatus,
) -> Result<bool, OrchError> {
    let store = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock".into()))?;
    let Ok(current) = store.get_volume(owner, id) else {
        return Ok(false);
    };
    if current.status != from || (state.fleet.is_none() && current.backing_key != key) {
        return Ok(false);
    }
    store
        .transition_volume(
            owner,
            id,
            VolumeTransition {
                expected_status: from,
                expected_revision: current.revision,
                expected_backing_key: current.backing_key,
                status: to,
                last_error: None,
                updated_at: Timestamp::now(),
            },
        )
        .map_err(store_err)?;
    Ok(true)
}

/// Mark a copy's source `copying`, in the fleet first when there is one.
/// Refused unless the source is `available` and still the incarnation `key`
/// the request read.
async fn reserve_copy_source(
    state: &AppState,
    owner: &str,
    id: Uuid,
    key: Option<Uuid>,
) -> Result<(), OrchError> {
    let busy = || {
        OrchError::Conflict(format!(
            "volume {id} is attached or being copied; try again later"
        ))
    };
    if let Some(fleet) = &state.fleet {
        let current = crate::cluster::fleet_lookup("fleet get_volume", fleet.get_volume(owner, id))
            .await?
            .map_err(volume_fleet_err)?;
        if current.status != VolumeStatus::Available || current.backing_key != key {
            return Err(busy());
        }
        fleet
            .transition_volume_on_host(
                owner,
                id,
                VolumeTransition {
                    expected_status: VolumeStatus::Available,
                    expected_revision: current.revision,
                    expected_backing_key: key,
                    status: VolumeStatus::Copying,
                    last_error: None,
                    updated_at: Timestamp::now(),
                },
                Some(&state.config.host_id),
            )
            .await
            .map_err(|error| match error {
                // Another request changed the volume since it was read.
                tarit_fleet::FleetError::Conflict(_) | tarit_fleet::FleetError::NotFound => busy(),
                error => volume_fleet_err(error),
            })?;
        // The node's own copy is what local attachment checks read.
        local_store_transition(
            state,
            owner,
            id,
            key,
            VolumeStatus::Available,
            VolumeStatus::Copying,
        )?;
        return Ok(());
    }
    if !local_store_transition(
        state,
        owner,
        id,
        key,
        VolumeStatus::Available,
        VolumeStatus::Copying,
    )? {
        return Err(busy());
    }
    Ok(())
}

/// Give back a source `reserve_copy_source` took; another incarnation of
/// the id is left alone.
async fn release_copy_source(
    state: &AppState,
    owner: &str,
    id: Uuid,
    key: Option<Uuid>,
) -> Result<(), OrchError> {
    local_store_transition(
        state,
        owner,
        id,
        key,
        VolumeStatus::Copying,
        VolumeStatus::Available,
    )?;
    if let Some(fleet) = &state.fleet {
        let current = crate::cluster::fleet_lookup("fleet get_volume", fleet.get_volume(owner, id))
            .await?
            .map_err(volume_fleet_err)?;
        if current.status == VolumeStatus::Copying && current.backing_key == key {
            fleet
                .transition_volume(
                    owner,
                    id,
                    VolumeTransition {
                        expected_status: VolumeStatus::Copying,
                        expected_revision: current.revision,
                        expected_backing_key: key,
                        status: VolumeStatus::Available,
                        last_error: None,
                        updated_at: Timestamp::now(),
                    },
                )
                .await
                .map_err(volume_fleet_err)?;
        }
    }
    Ok(())
}

/// Copies run in the taritd process: any source still `copying` at startup
/// belongs to a copy that ended with the previous process.
pub(crate) async fn release_unfinished_copies(state: &AppState) {
    let local = state.store.lock().map_err(|_| ()).and_then(|store| {
        store
            .release_copying_volumes(&state.config.host_id, Timestamp::now())
            .map_err(|_| ())
    });
    let fleet = match &state.fleet {
        Some(fleet) => fleet
            .release_copying_volumes(&state.config.host_id)
            .await
            .map(|count| count as usize)
            .map_err(|_| ()),
        None => Ok(0),
    };
    match (local, fleet) {
        (Ok(0), Ok(0)) => {}
        (Ok(local), Ok(fleet)) => {
            tracing::info!(
                local,
                fleet,
                "released volumes left copying by a stopped taritd"
            )
        }
        _ => tracing::warn!("volumes left copying by a stopped taritd could not be released"),
    }
}

/// Refuse when the volume row is definitely no longer `recorded`: missing
/// answers as a transition of a missing row does, any other change as a
/// stale transition. A store that cannot answer leaves the request to
/// today's path. `Some` is the row when another request that recorded or
/// joined the same disk has already published it.
async fn ensure_same_volume_row(
    state: &AppState,
    owner: &str,
    recorded: &VolumeRecord,
) -> Result<Option<VolumeRecord>, OrchError> {
    let current = match &state.fleet {
        Some(fleet) => match cluster::fleet_lookup_within(
            Duration::from_secs(1),
            "fleet get_volume",
            fleet.get_volume(owner, recorded.id),
        )
        .await
        {
            Ok(Ok(row)) => row,
            Ok(Err(tarit_fleet::FleetError::NotFound)) => {
                return Err(volume_fleet_err(tarit_fleet::FleetError::NotFound))
            }
            _ => return Ok(None),
        },
        None => match state
            .store
            .lock()
            .map(|store| store.get_volume(owner, recorded.id))
        {
            Ok(Ok(row)) => row,
            Ok(Err(tarit_store::StoreError::NotFound)) => {
                return Err(store_err(tarit_store::StoreError::NotFound))
            }
            _ => return Ok(None),
        },
    };
    // PostgreSQL keeps microseconds; the recorded row may carry more.
    let same = current.status == recorded.status
        && current.revision == recorded.revision
        && current.created_at.to_microsecond_precision()
            == recorded.created_at.to_microsecond_precision()
        && current.init_fingerprint == recorded.init_fingerprint
        && current.backing_key == recorded.backing_key;
    if same {
        Ok(None)
    } else if published_elsewhere(recorded, &current) {
        Ok(Some(current))
    } else {
        Err(OrchError::Conflict("stale volume transition".into()))
    }
}

/// Whether `current` is the disk `recorded` names, published by another
/// request that recorded or joined that same disk: the same incarnation,
/// now `available`. Only such a row lets a request that lost the race
/// answer as a replay.
fn published_elsewhere(recorded: &VolumeRecord, current: &VolumeRecord) -> bool {
    current.status == VolumeStatus::Available
        && current.backing_key.is_some()
        && current.backing_key == recorded.backing_key
        && current.init_fingerprint == recorded.init_fingerprint
        && current.created_at.to_microsecond_precision()
            == recorded.created_at.to_microsecond_precision()
}

/// After a create's publish of this node's copy of the record lost its
/// race: whether an identical request published that same copy.
fn local_published_elsewhere(state: &AppState, owner: &str, recorded: &VolumeRecord) -> bool {
    state
        .store
        .lock()
        .ok()
        .and_then(|store| store.get_volume(owner, recorded.id).ok())
        .is_some_and(|current| published_elsewhere(recorded, &current))
}

/// After a create's publish lost its race: the disk, if an identical
/// request published it.
async fn read_published_elsewhere(
    state: &AppState,
    owner: &str,
    recorded: &VolumeRecord,
) -> Option<VolumeRecord> {
    let current = match &state.fleet {
        Some(fleet) => {
            cluster::fleet_lookup("fleet get_volume", fleet.get_volume(owner, recorded.id))
                .await
                .ok()?
                .ok()?
        }
        None => state
            .store
            .lock()
            .ok()?
            .get_volume(owner, recorded.id)
            .ok()?,
    };
    published_elsewhere(recorded, &current).then_some(current)
}

/// A volume can be copied only while no VM has it attached.
async fn ensure_unattached(state: &AppState, owner: &str, id: Uuid) -> Result<(), OrchError> {
    let attachments = match &state.fleet {
        Some(fleet) => crate::cluster::fleet_lookup(
            "fleet volume_attachment_count",
            fleet.volume_attachment_count(owner, id),
        )
        .await?
        .map_err(volume_fleet_err)?,
        None => state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock".into()))?
            .volume_attachment_count(owner, id)
            .map_err(store_err)?,
    };
    if attachments > 0 {
        return Err(OrchError::Conflict(format!(
            "volume {id} is attached to a VM; delete the VM, or use a checkpoint of it, before copying it"
        )));
    }
    Ok(())
}

async fn boot_disk_image(state: &AppState, image: &str) -> Result<std::fs::File, OrchError> {
    let policy = &state.config.image_admission_policy;
    let path = if image == "@default" {
        if policy.require_signature {
            return Err(OrchError::Unprocessable(
                "this node requires a signed image".into(),
            ));
        }
        state.config.rootfs.clone()
    } else {
        let request: CreateVmRequest = serde_json::from_value(serde_json::json!({"image": image}))
            .map_err(|e| OrchError::BadRequest(e.to_string()))?;
        let resolved = crate::image::resolve_request_image(&state.store, &request, policy).await?;
        resolved
            .rootfs_path
            .ok_or_else(|| OrchError::Internal("image has no root disk".into()))?
            .into()
    };
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| OrchError::Unprocessable("cannot open boot image".into()))
}

/// Hold the operation gate in the copying worker, even when the HTTP caller disconnects.
async fn checkpoint_disk_gate(
    state: &AppState,
    owner: &str,
    vm_id: Uuid,
    source: &VolumeRecord,
) -> Result<tokio::sync::OwnedMutexGuard<()>, OrchError> {
    let gate = ops::lock_live_operation_gate(state, vm_id).await?;
    let vm = ops::get_local(state, vm_id)?;
    ensure_vm_ancestry_owner(owner, &vm)?;
    if vm.status != VmStatus::Paused
        || !matches!(cluster::resolve_owner(state, vm_id).await?, Owner::Local)
    {
        return Err(OrchError::Conflict(
            "pause the VM and request the disk checkpoint on its owner".into(),
        ));
    }
    let attachments = if let Some(fleet) = &state.fleet {
        cluster::fleet_lookup(
            "checkpoint attachments",
            fleet.list_vm_volume_attachments(owner, vm_id),
        )
        .await?
        .map_err(volume_fleet_err)?
    } else {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock".into()))?
            .list_vm_volume_attachments(owner, vm_id)
            .map_err(store_err)?
    };
    if !attachments.iter().any(|a| {
        a.volume_id == source.id
            && a.volume_generation == source.generation
            && a.backing_key == source.backing_key
    }) {
        return Err(OrchError::Conflict(
            "source disk is not attached to the paused VM".into(),
        ));
    }
    Ok(gate)
}

async fn disk_owner(
    state: &AppState,
    identity: &ApiIdentity,
    id: Uuid,
) -> Result<Option<cluster::PeerTarget>, OrchError> {
    if state.fleet.is_none() {
        return Ok(None);
    }
    let disk = read_volume(state, &identity.tenant, id).await?;
    match disk.host_id.as_deref() {
        Some(host) if host != state.config.host_id => cluster::peer_rpc(state, host).await,
        _ => Ok(None),
    }
}

async fn forward_disk_operation(
    state: &AppState,
    target: &cluster::PeerTarget,
    identity: &ApiIdentity,
    path: &str,
    body: &impl Serialize,
) -> Result<Response, ApiError> {
    let bytes = serde_json::to_vec(body).map_err(|e| OrchError::Internal(e.to_string()))?;
    let request = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(bytes))
        .map_err(|e| OrchError::Internal(e.to_string()))?;
    state
        .peer
        .proxy_sandbox_http(target, identity, request, state.config.api_max_body_bytes)
        .await
}

/// What a create request initialises its volume from:
/// `v1;kind=<blank|image|volume|vm_disk>;source=<image label, "@default" or
/// volume id>;vm=<VM id>;snapshot=<0|1>`. Derived from the request alone, so
/// a retry still matches after its source changed or went away. `None` for
/// a request that today's checks refuse.
fn volume_init_fingerprint(request: &CreateVolumeRequest) -> Option<String> {
    if validate_volume_name(&request.name).is_err()
        || (request.snapshot && request.source_volume_id.is_none())
        || (request.id.is_some() && request.source_volume_id == request.id)
    {
        return None;
    }
    let image = |raw: &str| match raw {
        "@default" => Some(raw.to_owned()),
        _ => crate::image::parse_image_ref(raw)
            .ok()
            .map(|image| image.label()),
    };
    let (kind, source, vm) = match (
        request.source_image.as_deref(),
        request.source_volume_id,
        request.source_vm_id,
    ) {
        (None, None, None) => ("blank", String::new(), String::new()),
        (Some(raw), None, None) => ("image", image(raw)?, String::new()),
        (None, Some(volume), None) => ("volume", volume.to_string(), String::new()),
        (None, Some(volume), Some(vm)) => ("vm_disk", volume.to_string(), vm.to_string()),
        _ => return None,
    };
    let snapshot = u8::from(request.snapshot);
    Some(format!(
        "v1;kind={kind};source={source};vm={vm};snapshot={snapshot}"
    ))
}

/// A stored fingerprint is evidence only in exactly the form written above;
/// anything else is treated as a row recorded before fingerprints.
fn definite_volume_init(stored: Option<&str>) -> Option<&str> {
    let stored = stored?;
    let (kind, rest) = stored.strip_prefix("v1;kind=")?.split_once(";source=")?;
    let (source, rest) = rest.split_once(";vm=")?;
    let (vm, snapshot) = rest.split_once(";snapshot=")?;
    let uuid = |raw: &str| Uuid::parse_str(raw).ok();
    let request = CreateVolumeRequest {
        id: None,
        name: "fingerprint".into(),
        size_bytes: None,
        provider: String::new(),
        snapshot: snapshot == "1",
        source_image: (kind == "image").then(|| source.to_owned()),
        source_volume_id: match kind {
            "volume" | "vm_disk" => Some(uuid(source)?),
            _ => None,
        },
        source_vm_id: if kind == "vm_disk" {
            Some(uuid(vm)?)
        } else {
            None
        },
    };
    (volume_init_fingerprint(&request)? == stored).then_some(stored)
}

/// Refuse a request whose fingerprint differs from the one its existing row
/// recorded. Rows without a definite fingerprint are never refused here.
fn ensure_same_volume_init(row: &VolumeRecord, init: Option<&str>) -> Result<(), OrchError> {
    match (definite_volume_init(row.init_fingerprint.as_deref()), init) {
        (Some(stored), Some(init)) if stored != init => Err(OrchError::Conflict(
            "volume id or name already exists with different immutable properties".into(),
        )),
        _ => Ok(()),
    }
}

async fn create_volume_routed(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Json(request): Json<CreateVolumeRequest>,
) -> Result<Response, ApiError> {
    let peer = if let Some(vm) = request.source_vm_id {
        match cluster::resolve_owner(&state, vm).await? {
            Owner::Remote(target) => Some(target),
            Owner::Local => None,
        }
    } else if let Some(source) = request.source_volume_id {
        disk_owner(&state, &identity, source).await?
    } else {
        None
    };
    if let Some(target) = peer {
        if target.serves_sandbox_routes {
            return forward_disk_operation(&state, &target, &identity, "/v1/volumes", &request)
                .await;
        }
        // The owner lacks the route (v0.2.0) and is not contacted. A copy
        // gets the local "is on host" 409 below, before anything is recorded.
        if let Some(vm) = request.source_vm_id {
            let visible = match &state.fleet {
                Some(fleet) => match cluster::fleet_lookup("fleet get_vm", fleet.get_vm(vm)).await?
                {
                    Ok(record) => record.owner_key.as_deref() == Some(identity.tenant.as_str()),
                    Err(tarit_fleet::FleetError::NotFound) => false,
                    Err(error) => return Err(cluster::fleet_error("fleet get_vm", error).into()),
                },
                None => true,
            };
            // Another tenant's VM answers as an unknown one does.
            if !visible {
                return Err(cluster::vm_not_found(&state, vm).into());
            }
            return Err(OrchError::Conflict(
                "this VM runs on another node, and a disk checkpoint is not forwarded \
                 between nodes yet; send the request to the node that owns it"
                    .into(),
            )
            .into());
        }
    }
    Ok(
        create_volume(State(state), Extension(identity), Json(request))
            .await?
            .into_response(),
    )
}

pub(crate) async fn create_volume(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Json(request): Json<CreateVolumeRequest>,
) -> Result<(StatusCode, Json<PublicVolumeRecord>), ApiError> {
    validate_volume_name(&request.name)?;
    let max_size_bytes = crate::volume_provider::max_size_bytes(&state.config, &request.provider)
        .ok_or_else(|| {
        OrchError::Unprocessable(format!(
            "volume provider {:?} is not configured on this host",
            request.provider
        ))
    })?;
    if request.snapshot && request.source_volume_id.is_none() {
        return Err(
            OrchError::BadRequest("a disk snapshot requires source_volume_id".into()).into(),
        );
    }
    if (request.source_image.is_some() && request.source_volume_id.is_some())
        || (request.source_vm_id.is_some() && request.source_volume_id.is_none())
    {
        return Err(OrchError::BadRequest(
            "choose one disk source; source_vm_id requires source_volume_id".into(),
        )
        .into());
    }
    let init_fingerprint = volume_init_fingerprint(&request);
    let mut size = request.size_bytes;
    let image = if let Some(name) = request.source_image.as_deref() {
        let file = boot_disk_image(&state, name).await?;
        let metadata = file
            .metadata()
            .map_err(|_| OrchError::Unprocessable("cannot inspect boot image".into()))?;
        if !metadata.is_file() || *size.get_or_insert(metadata.len()) != metadata.len() {
            return Err(OrchError::BadRequest("boot disk size must match its image".into()).into());
        }
        Some(file)
    } else {
        None
    };
    let mut checkpoint_gate = None;
    let mut source_name = None;
    let id = request.id.unwrap_or_else(Uuid::new_v4);
    // The source's own row would answer as an already finished copy.
    if request.source_volume_id == Some(id) {
        return Err(
            OrchError::BadRequest("a clone needs an id other than its source's".into()).into(),
        );
    }
    let source = match request.source_volume_id {
        Some(source_id) => {
            if source_id == id {
                return Err(OrchError::BadRequest("a disk cannot be its own clone".into()).into());
            }
            let source = read_volume(&state, &identity.tenant, source_id).await?;
            if source.provider != request.provider {
                return Err(OrchError::BadRequest(format!(
                    "a clone uses its source's provider, {:?}",
                    source.provider
                ))
                .into());
            }
            if source.size_bytes != *size.get_or_insert(source.size_bytes) {
                return Err(OrchError::BadRequest(format!(
                    "a clone has its source's size, {} bytes",
                    source.size_bytes
                ))
                .into());
            }
            if source.status != VolumeStatus::Available {
                return Err(OrchError::Conflict(format!(
                    "volume {source_id} is {}, not available",
                    source.status.as_str()
                ))
                .into());
            }
            if let Some(vm_id) = request.source_vm_id {
                checkpoint_gate =
                    Some(checkpoint_disk_gate(&state, &identity.tenant, vm_id, &source).await?);
            } else {
                ensure_unattached(&state, &identity.tenant, source_id).await?;
            }
            // The copy runs on this node with this node's provider. A
            // stale placement must fail before anything is recorded.
            if let Some(host) = crate::volume_provider::placement_target(&state.config, &source)? {
                if host != state.config.host_id {
                    return Err(OrchError::Conflict(format!(
                        "volume {source_id} is on host {host}; send the copy to that host"
                    ))
                    .into());
                }
            }
            source_name = Some(crate::volume_provider::backing_name(&source));
            Some(source_id)
        }
        None => None,
    };
    let source_key = source_name.and_then(|name| name.key);
    let size_bytes =
        size.ok_or_else(|| OrchError::BadRequest("a blank volume needs size_bytes".into()))?;
    if !(MIN_BLOCK_VOLUME_BYTES..=max_size_bytes).contains(&size_bytes) {
        return Err(OrchError::BadRequest(format!(
            "block volume size must be between {MIN_BLOCK_VOLUME_BYTES} and {max_size_bytes} bytes"
        ))
        .into());
    }
    let provider = crate::volume_provider::open(&state.config, &request.provider)?;
    let placement = crate::volume_provider::placement(&state.config, &request.provider)?;
    let capabilities = provider.capabilities();
    if request.snapshot && !capabilities.snapshots {
        return Err(
            OrchError::Unprocessable("provider does not support disk snapshots".into()).into(),
        );
    }
    let now = Timestamp::now();
    let desired = VolumeRecord {
        id,
        owner_key: identity.tenant.clone(),
        name: request.name,
        provider: provider.provider_name().into(),
        storage_class: VolumeStorageClass::Block,
        size_bytes,
        status: VolumeStatus::Creating,
        capabilities: VolumeCapabilities {
            read_only_many: capabilities.read_only_many,
            read_write_once: !request.snapshot && capabilities.read_write_once,
            read_write_many: !request.snapshot && capabilities.read_write_many,
            snapshots: capabilities.snapshots,
            clones: capabilities.clones,
        },
        host_id: placement.host_id,
        region: placement.region,
        zone: placement.zone,
        generation: 1,
        revision: 1,
        last_error: None,
        created_at: now,
        updated_at: now,
        init_fingerprint,
        // A new disk never starts from an existing file: its storage has a
        // name no earlier disk had.
        backing_key: Some(Uuid::new_v4()),
    };
    // Only a missing row means the volume is new; a store that cannot be
    // read must not turn into "absent".
    let fleet_existed = match &state.fleet {
        Some(fleet) => Some(
            match cluster::fleet_lookup("fleet get_volume", fleet.get_volume(&identity.tenant, id))
                .await?
            {
                Ok(_) => true,
                Err(tarit_fleet::FleetError::NotFound) => false,
                Err(error) => return Err(volume_fleet_err(error).into()),
            },
        ),
        None => None,
    };
    // A copy into a disk that does not exist yet takes its source before
    // recording the disk, so a copy that loses the source records nothing.
    // Until the source is released below, every failure releases it.
    let reserved = source.filter(|_| {
        checkpoint_gate.is_none()
            && fleet_existed.map_or_else(
                || {
                    state.store.lock().is_ok_and(|store| {
                        matches!(
                            store.get_volume(&identity.tenant, id),
                            Err(tarit_store::StoreError::NotFound)
                        )
                    })
                },
                |existed| !existed,
            )
    });
    if let Some(source) = reserved {
        reserve_copy_source(&state, &identity.tenant, source, source_key).await?;
    }
    #[cfg(test)]
    ops::wait_lifecycle_pause(&state, LifecyclePause::VolumeRecord).await;
    // A copy whose source is not held joins a disk it saw; it never records
    // one, since nothing would stop its source changing under it.
    let joins_only = source.is_some() && checkpoint_gate.is_none() && reserved.is_none();
    let vanished = || OrchError::Conflict(format!("volume {id} changed during the copy"));
    let recorded = async {
        if let Some(source) = reserved {
            ensure_unattached(&state, &identity.tenant, source).await?;
        }
        let fleet_persisted = if let Some(fleet) = &state.fleet {
            let persisted = if joins_only {
                let row = cluster::fleet_lookup(
                    "fleet get_volume",
                    fleet.get_volume(&identity.tenant, id),
                )
                .await?
                .map_err(|error| match error {
                    tarit_fleet::FleetError::NotFound => vanished(),
                    error => volume_fleet_err(error),
                })?;
                if !tarit_store::same_immutable_volume(&row, &desired) {
                    return Err(OrchError::Conflict(
                        "volume id or name already exists with different immutable properties"
                            .into(),
                    ));
                }
                row
            } else {
                cluster::fleet_lookup("fleet insert_volume", fleet.insert_volume(&desired))
                    .await?
                    .map_err(volume_fleet_err)?
            };
            ensure_same_volume_init(&persisted, desired.init_fingerprint.as_deref())?;
            Some(persisted)
        } else {
            None
        };
        // The node's copy records what the fleet row records.
        let local_desired = match &fleet_persisted {
            Some(row) => VolumeRecord {
                init_fingerprint: row.init_fingerprint.clone(),
                backing_key: row.backing_key,
                ..desired.clone()
            },
            None => desired.clone(),
        };
        let (local_persisted, local_existed) = {
            let store = state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock".into()))?;
            let existed = store.get_volume(&identity.tenant, id).is_ok();
            if joins_only && !existed && state.fleet.is_none() {
                return Err(vanished());
            }
            let persisted = store.insert_volume(&local_desired).map_err(store_err)?;
            (persisted, existed)
        };
        if state.fleet.is_none() {
            ensure_same_volume_init(&local_persisted, desired.init_fingerprint.as_deref())?;
        }
        let persisted = fleet_persisted.unwrap_or_else(|| local_persisted.clone());
        if matches!(
            persisted.status,
            VolumeStatus::Copying | VolumeStatus::Deleting
        ) {
            return Err(OrchError::Conflict(format!("volume {id} is busy")));
        }
        Ok((persisted, local_persisted, local_existed))
    }
    .await;
    let (persisted, local_persisted, local_existed) = match recorded {
        Ok(recorded) => recorded,
        Err(error) => {
            if let Some(source) = reserved {
                if let Err(error) =
                    release_copy_source(&state, &identity.tenant, source, source_key).await
                {
                    tracing::error!(volume = %source, %error, "volume copy source was not released; a restart releases it");
                }
            }
            return Err(error.into());
        }
    };
    let existed = fleet_existed.unwrap_or(local_existed);
    let replay = persisted.status == VolumeStatus::Available;
    let size_bytes = persisted.size_bytes;
    // While copying, the source is `copying`: it cannot be attached, so no VM
    // writes to it, and a second copy of it waits for this one to end.
    let detached = source.filter(|_| !replay && checkpoint_gate.is_none());
    match (reserved, detached) {
        // The disk was finished by another request meanwhile: a replay.
        (Some(source), None) => {
            release_copy_source(&state, &identity.tenant, source, source_key).await?
        }
        (None, Some(source)) => {
            #[cfg(test)]
            ops::wait_lifecycle_pause(&state, LifecyclePause::VolumeCopy).await;
            reserve_copy_source(&state, &identity.tenant, source, source_key).await?;
            if let Err(error) = ensure_unattached(&state, &identity.tenant, source).await {
                release_copy_source(&state, &identity.tenant, source, source_key).await?;
                return Err(error.into());
            }
        }
        _ => {}
    }
    // Just before copying, check that the disk is still the one this request
    // recorded or found: a disk deleted or recorded again since is left alone.
    // This is a check at one moment, not a lock; the disk can still change
    // after it.
    if let Some(source) = detached {
        #[cfg(test)]
        ops::wait_lifecycle_pause(&state, LifecyclePause::VolumeCopyCheck).await;
        let checked = ensure_same_volume_row(&state, &identity.tenant, &persisted).await;
        if !matches!(checked, Ok(None)) {
            if let Err(release) =
                release_copy_source(&state, &identity.tenant, source, source_key).await
            {
                tracing::error!(volume = %source, error = %release, "volume copy source was not released; a restart releases it");
            }
        }
        match checked {
            Ok(None) => {}
            // An identical request published this disk meanwhile.
            Ok(Some(published)) => {
                audit::record(
                    &state,
                    &identity,
                    audit_action::CREATE_VOLUME,
                    None,
                    audit_outcome::OK,
                    None,
                );
                let status = if existed {
                    StatusCode::OK
                } else {
                    StatusCode::CREATED
                };
                ops::sync_commits(&state).await?;
                return Ok((status, Json(public_volume(published))));
            }
            Err(error) => return Err(error.into()),
        }
    }
    #[cfg(test)]
    ops::wait_lifecycle_pause(&state, LifecyclePause::VolumeInit).await;
    // The disk this request recorded or joined, never one read later.
    let target = crate::volume_provider::backing_name(&persisted);
    // A disk an earlier release left unfinished has no storage of its own
    // to finish; it is marked failed below and its storage is not touched.
    let legacy_unfinished = !replay && target.key.is_none();
    let provider_result = tokio::task::spawn_blocking(move || {
        // A retry must never replace a missing published disk with blank
        // storage, or seed it again from a potentially changed source.
        if replay {
            return provider.backing_metadata(target, size_bytes).map(|_| ());
        }
        if legacy_unfinished {
            return Err(VolumeError::Busy);
        }
        match source_name {
            Some(source) if checkpoint_gate.is_some() => {
                provider.checkpoint_volume(source, target, size_bytes)
            }
            Some(source) => provider.clone_volume(source, target, size_bytes),
            None => match image {
                Some(file) => provider.import_image(&file, target, size_bytes),
                None => provider.create(target, size_bytes),
            },
        }
        .map(|_| ())
    })
    .await
    .map_err(|error| OrchError::Internal(format!("volume provider join: {error}")));
    if let Some(source) = detached {
        if let Err(error) = release_copy_source(&state, &identity.tenant, source, source_key).await
        {
            tracing::error!(volume = %source, %error, "volume copy source was not released; a restart releases it");
        }
        #[cfg(test)]
        ops::wait_lifecycle_pause(&state, LifecyclePause::VolumePublish).await;
    }
    let provider_result = provider_result?;
    let record = match provider_result {
        Ok(_) => {
            let published = if persisted.status == VolumeStatus::Available {
                Ok(persisted.clone())
            } else if let Some(fleet) = &state.fleet {
                cluster::fleet_lookup(
                    "fleet transition_volume",
                    fleet.transition_volume(
                        &identity.tenant,
                        id,
                        VolumeTransition {
                            expected_status: persisted.status,
                            expected_revision: persisted.revision,
                            expected_backing_key: persisted.backing_key,
                            status: VolumeStatus::Available,
                            last_error: None,
                            updated_at: Timestamp::now(),
                        },
                    ),
                )
                .await?
                .map_err(volume_fleet_err)
            } else {
                state
                    .store
                    .lock()
                    .map_err(|_| OrchError::Internal("store lock".into()))?
                    .transition_volume(
                        &identity.tenant,
                        id,
                        VolumeTransition {
                            expected_status: persisted.status,
                            expected_revision: persisted.revision,
                            expected_backing_key: persisted.backing_key,
                            status: VolumeStatus::Available,
                            last_error: None,
                            updated_at: Timestamp::now(),
                        },
                    )
                    .map_err(store_err)
            };
            // A request that recorded or joined this same disk may have
            // published it first; then this one answers as a replay. A copy
            // runs on the node holding its source, so that request runs here
            // too and publishes this node's copy of the record.
            let (authoritative, published_here) = match published {
                Ok(row) => (row, true),
                Err(OrchError::Conflict(message)) => {
                    match read_published_elsewhere(&state, &identity.tenant, &persisted).await {
                        Some(row) => (row, false),
                        None => return Err(OrchError::Conflict(message).into()),
                    }
                }
                Err(error) => return Err(error.into()),
            };
            if published_here
                && state.fleet.is_some()
                && local_persisted.status != VolumeStatus::Available
            {
                #[cfg(test)]
                ops::wait_lifecycle_pause(&state, LifecyclePause::VolumePublishLocal).await;
                let mirrored = state
                    .store
                    .lock()
                    .map_err(|_| OrchError::Internal("store lock".into()))?
                    .transition_volume(
                        &identity.tenant,
                        id,
                        VolumeTransition {
                            expected_status: local_persisted.status,
                            expected_revision: local_persisted.revision,
                            expected_backing_key: local_persisted.backing_key,
                            status: VolumeStatus::Available,
                            last_error: None,
                            updated_at: Timestamp::now(),
                        },
                    );
                match mirrored {
                    Ok(_) => {}
                    // An identical request on this node published this
                    // node's copy first.
                    Err(tarit_store::StoreError::Conflict(_))
                        if local_published_elsewhere(
                            &state,
                            &identity.tenant,
                            &local_persisted,
                        ) => {}
                    Err(error) => return Err(store_err(error).into()),
                }
            }
            authoritative
        }
        Err(VolumeError::NotFound) if replay => {
            return Err(OrchError::Unavailable(format!("volume {id} backing is missing")).into());
        }
        Err(error) if replay => return Err(volume_provider_error(id, error).into()),
        Err(error) => {
            let safe_error = if legacy_unfinished {
                format!(
                    "volume {id} was left unfinished by an earlier release; \
                     delete it and create it again"
                )
            } else {
                error.to_string()
            };
            if persisted.status != VolumeStatus::Error {
                if let Some(fleet) = &state.fleet {
                    let transition = cluster::fleet_lookup(
                        "fleet transition_volume",
                        fleet.transition_volume(
                            &identity.tenant,
                            id,
                            VolumeTransition {
                                expected_status: persisted.status,
                                expected_revision: persisted.revision,
                                expected_backing_key: persisted.backing_key,
                                status: VolumeStatus::Error,
                                last_error: Some(&safe_error),
                                updated_at: Timestamp::now(),
                            },
                        ),
                    )
                    .await
                    .and_then(|result| result.map_err(volume_fleet_err));
                    if let Err(transition_error) = transition {
                        tracing::error!(volume_id = %id, %transition_error,
                            "failed to persist fleet volume provider error");
                    }
                }
                let transition_result = state
                    .store
                    .lock()
                    .map_err(|_| OrchError::Internal("store lock".into()))?
                    .transition_volume(
                        &identity.tenant,
                        id,
                        VolumeTransition {
                            expected_status: local_persisted.status,
                            expected_revision: local_persisted.revision,
                            expected_backing_key: local_persisted.backing_key,
                            status: VolumeStatus::Error,
                            last_error: Some(&safe_error),
                            updated_at: Timestamp::now(),
                        },
                    );
                if let Err(transition_error) = transition_result {
                    tracing::error!(volume_id = %id, %transition_error,
                        "failed to persist volume provider error");
                }
            }
            if legacy_unfinished {
                return Err(OrchError::Conflict(safe_error).into());
            }
            return Err(volume_provider_error(id, error).into());
        }
    };
    audit::record(
        &state,
        &identity,
        audit_action::CREATE_VOLUME,
        None,
        audit_outcome::OK,
        None,
    );
    let status = if existed {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    ops::sync_commits(&state).await?;
    Ok((status, Json(public_volume(record))))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RollbackVolumeRequest {
    source_volume_id: Uuid,
    expected_revision: u64,
}

async fn rollback_volume_routed(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Json(request): Json<RollbackVolumeRequest>,
) -> Result<Response, ApiError> {
    // An owner without the route (v0.2.0) is not contacted: the local path
    // refuses a disk on another node with 409 before changing anything.
    let target = disk_owner(&state, &identity, id).await?;
    if let Some(target) = target.filter(|target| target.serves_sandbox_routes) {
        return forward_disk_operation(
            &state,
            &target,
            &identity,
            &format!("/v1/volumes/{id}/rollback"),
            &request,
        )
        .await;
    }
    Ok(
        rollback_volume(State(state), Extension(identity), Path(id), Json(request))
            .await?
            .into_response(),
    )
}

/// A v0.2.0 worker attaches a disk writable without advancing its revision,
/// so while one that could attach `disk` is alive, an unchanged revision does
/// not show that the disk was not written. A rollback then waits until every
/// such worker is upgraded. A single node has no other worker.
async fn ensure_revision_tracks_writes(
    state: &AppState,
    disk: &VolumeRecord,
) -> Result<(), OrchError> {
    let Some(fleet) = &state.fleet else {
        return Ok(());
    };
    const CONTEXT: &str = "fleet list_hosts for a disk rollback";
    let (now, hosts) = cluster::fleet_lookup(CONTEXT, fleet.list_hosts_with_clock())
        .await?
        .map_err(|error| cluster::fleet_error(CONTEXT, error))?;
    // A host-local disk is attached only on its host, a shared one anywhere.
    let disk_host = disk
        .host_id
        .as_deref()
        .filter(|_| disk.provider == "local_block");
    if hosts
        .iter()
        .any(|host| holds_back_rollback(host, now, disk_host))
    {
        return Err(OrchError::Conflict(
            "a worker that can attach this disk has not been upgraded and does not advance its \
             revision when it writes; send the rollback once every worker is upgraded"
                .into(),
        ));
    }
    Ok(())
}

/// Whether `host` is a live worker without this release's sandbox routes
/// (v0.2.0) that can attach a disk on `disk_host` (any host when `None`).
/// Live: marked healthy, with a heartbeat younger than 15 s by the
/// database clock `now`.
fn holds_back_rollback(
    host: &tarit_store::HostRecord,
    now: Timestamp,
    disk_host: Option<&str>,
) -> bool {
    !host.serves_sandbox_routes
        && host.healthy
        && tarit_fleet::host_heartbeat_is_fresh(host.last_heartbeat, now)
        && disk_host.is_none_or(|disk_host| disk_host == host.host_id)
}

pub(crate) async fn rollback_volume(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Json(request): Json<RollbackVolumeRequest>,
) -> Result<Json<PublicVolumeRecord>, ApiError> {
    let owner = &identity.tenant;
    let source = read_volume(&state, owner, request.source_volume_id).await?;
    let target = read_volume(&state, owner, id).await?;
    if source.id == id
        || source.provider != target.provider
        || source.size_bytes != target.size_bytes
    {
        return Err(OrchError::BadRequest(
            "rollback requires two distinct disks of the same size and provider".into(),
        )
        .into());
    }
    if !target.capabilities.read_write_once && !target.capabilities.read_write_many {
        return Err(
            OrchError::Conflict("cannot roll back a read-only disk snapshot".into()).into(),
        );
    }
    if target.revision != request.expected_revision {
        return Err(OrchError::Conflict("stale rollback revision".into()).into());
    }
    for disk in [&source, &target] {
        if crate::volume_provider::placement_target(&state.config, disk)?
            .is_some_and(|host| host != state.config.host_id)
        {
            return Err(
                OrchError::Conflict("send rollback to the node holding both disks".into()).into(),
            );
        }
        ensure_unattached(&state, owner, disk.id).await?;
    }
    ensure_revision_tracks_writes(&state, &target).await?;
    let provider = crate::volume_provider::open(&state.config, &target.provider)?;
    reserve_copy_source(&state, owner, id, target.backing_key).await?;
    let mut held_source = false;
    let result = async {
        reserve_copy_source(&state, owner, source.id, source.backing_key).await?;
        held_source = true;
        // Recheck under both reservations. An attachment may have arrived
        // between the initial lookup and the transition to copying.
        for disk in [&source, &target] {
            ensure_unattached(&state, owner, disk.id).await?;
            let claimed = read_volume(&state, owner, disk.id).await?;
            if claimed.status != VolumeStatus::Copying
                || disk.revision.checked_add(1) != Some(claimed.revision)
                || claimed.backing_key != disk.backing_key
            {
                return Err(OrchError::Conflict("volume changed during rollback".into()));
            }
        }
        let (from, to) = (
            crate::volume_provider::backing_name(&source),
            crate::volume_provider::backing_name(&target),
        );
        tokio::task::spawn_blocking(move || provider.rollback(from, to, target.size_bytes))
            .await
            .map_err(|e| OrchError::Internal(format!("rollback worker: {e}")))?
            .map_err(|e| volume_provider_error(id, e))
    }
    .await;
    let released = if held_source {
        release_copy_source(&state, owner, source.id, source.backing_key).await
    } else {
        Ok(())
    };
    let target_released = release_copy_source(&state, owner, id, target.backing_key).await;
    result?;
    released?;
    target_released?;
    // `rollback` with no VM and the disks in the detail: released SDKs read
    // the audit action as a closed set without a volume-specific value.
    audit::record(
        &state,
        &identity,
        audit_action::ROLLBACK,
        None,
        audit_outcome::OK,
        Some(format!("volume_id={id};source_volume_id={}", source.id)),
    );
    #[cfg(test)]
    ops::wait_lifecycle_pause(&state, LifecyclePause::VolumeRollbackRead).await;
    // Answer only with the disk that was rolled back, not one recorded
    // again under its id since.
    let current = read_volume(&state, owner, id).await?;
    if current.backing_key != target.backing_key {
        return Err(OrchError::Conflict(format!("volume {id} changed during rollback")).into());
    }
    Ok(Json(public_volume(current)))
}

async fn list_volumes(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
) -> Result<Json<Vec<PublicVolumeRecord>>, ApiError> {
    let records = if let Some(fleet) = &state.fleet {
        crate::cluster::fleet_lookup("fleet list_volumes", fleet.list_volumes(&identity.tenant))
            .await?
            .map_err(volume_fleet_err)?
    } else {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock".into()))?
            .list_volumes(&identity.tenant)
            .map_err(store_err)?
    };
    Ok(Json(records.into_iter().map(public_volume).collect()))
}

async fn get_volume(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<PublicVolumeRecord>, ApiError> {
    let record = if let Some(fleet) = &state.fleet {
        crate::cluster::fleet_lookup("fleet get_volume", fleet.get_volume(&identity.tenant, id))
            .await?
            .map_err(volume_fleet_err)?
    } else {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock".into()))?
            .get_volume(&identity.tenant, id)
            .map_err(store_err)?
    };
    Ok(Json(public_volume(record)))
}

async fn delete_volume(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    if let Some(fleet) = &state.fleet {
        let current = crate::cluster::fleet_lookup(
            "fleet get_volume",
            fleet.get_volume(&identity.tenant, id),
        )
        .await?
        .map_err(volume_fleet_err)?;
        if current
            .host_id
            .as_deref()
            .is_some_and(|host_id| host_id != state.config.host_id)
        {
            let host_id = current
                .host_id
                .ok_or_else(|| OrchError::Conflict(format!("volume {id} has no owning host")))?;
            let target = cluster::peer_rpc(&state, &host_id)
                .await?
                .ok_or_else(|| OrchError::Unavailable(format!("volume host {host_id} is down")))?;
            let peer = Arc::clone(&state.peer);
            tokio::task::spawn_blocking(move || peer.delete_volume_remote(&target, id, &identity))
                .await
                .map_err(|error| OrchError::Internal(format!("volume delete join: {error}")))??;
            return Ok(StatusCode::NO_CONTENT);
        }
    }
    delete_volume_local(&state, &identity, id).await
}

pub(crate) async fn delete_volume_local(
    state: &AppState,
    identity: &ApiIdentity,
    id: Uuid,
) -> Result<StatusCode, ApiError> {
    let current = if let Some(fleet) = &state.fleet {
        crate::cluster::fleet_lookup("fleet get_volume", fleet.get_volume(&identity.tenant, id))
            .await?
            .map_err(volume_fleet_err)?
    } else {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock".into()))?
            .get_volume(&identity.tenant, id)
            .map_err(store_err)?
    };
    let attachment_count = if let Some(fleet) = &state.fleet {
        crate::cluster::fleet_lookup(
            "fleet volume_attachment_count",
            fleet.volume_attachment_count(&identity.tenant, id),
        )
        .await?
        .map_err(volume_fleet_err)?
    } else {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock".into()))?
            .volume_attachment_count(&identity.tenant, id)
            .map_err(store_err)?
    };
    if attachment_count != 0 {
        return Err(OrchError::Conflict(format!(
            "volume {id} is attached to {attachment_count} VM(s)"
        ))
        .into());
    }
    // A disk an earlier release left creating has no request finishing it.
    let abandoned = current.status == VolumeStatus::Creating && current.backing_key.is_none();
    let deleting = match current.status {
        VolumeStatus::Deleting => current,
        VolumeStatus::Creating if !abandoned => {
            return Err(OrchError::Conflict(format!("volume {id} is creating")).into())
        }
        VolumeStatus::Available | VolumeStatus::Error | VolumeStatus::Creating => {
            if let Some(fleet) = &state.fleet {
                fleet
                    .begin_volume_delete(
                        &identity.tenant,
                        id,
                        current.status,
                        current.revision,
                        current.backing_key,
                        Timestamp::now(),
                    )
                    .await
                    .map_err(volume_fleet_err)?
            } else {
                state
                    .store
                    .lock()
                    .map_err(|_| OrchError::Internal("store lock".into()))?
                    .begin_volume_delete(
                        &identity.tenant,
                        id,
                        current.status,
                        current.revision,
                        current.backing_key,
                        Timestamp::now(),
                    )
                    .map_err(store_err)?
            }
        }
        VolumeStatus::Copying => {
            return Err(OrchError::Conflict(format!(
                "volume {id} is being copied; delete it once the copy ends"
            ))
            .into())
        }
    };
    // The node's own row for the disk this request claimed: later steps
    // act on it, not on whatever row holds the id by then.
    let local_deleting = if state.fleet.is_some() {
        let local = {
            let store = state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock".into()))?;
            match store.get_volume(&identity.tenant, id) {
                Ok(local) => local,
                Err(tarit_store::StoreError::NotFound) => {
                    store.insert_volume(&deleting).map_err(store_err)?
                }
                Err(error) => return Err(store_err(error).into()),
            }
        };
        if local.status == VolumeStatus::Deleting {
            local
        } else {
            state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock".into()))?
                .begin_volume_delete(
                    &identity.tenant,
                    id,
                    local.status,
                    local.revision,
                    local.backing_key,
                    Timestamp::now(),
                )
                .map_err(store_err)?
        }
    } else {
        deleting.clone()
    };
    let provider = crate::volume_provider::open(&state.config, &deleting.provider)?;
    let name = crate::volume_provider::backing_name(&deleting);
    let provider_result = tokio::task::spawn_blocking(move || provider.delete(name))
        .await
        .map_err(|error| OrchError::Internal(format!("volume provider join: {error}")))?;
    if let Err(error) = provider_result {
        if !matches!(error, VolumeError::NotFound) {
            let safe_error = error.to_string();
            if let Some(fleet) = &state.fleet {
                if let Err(transition_error) = fleet
                    .transition_volume(
                        &identity.tenant,
                        id,
                        VolumeTransition {
                            expected_status: VolumeStatus::Deleting,
                            expected_revision: deleting.revision,
                            expected_backing_key: deleting.backing_key,
                            status: VolumeStatus::Error,
                            last_error: Some(&safe_error),
                            updated_at: Timestamp::now(),
                        },
                    )
                    .await
                {
                    tracing::error!(volume_id = %id, %transition_error,
                        "failed to persist fleet volume deletion error");
                }
            }
            let transition_result = state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock".into()))?
                .transition_volume(
                    &identity.tenant,
                    id,
                    VolumeTransition {
                        expected_status: VolumeStatus::Deleting,
                        expected_revision: local_deleting.revision,
                        expected_backing_key: local_deleting.backing_key,
                        status: VolumeStatus::Error,
                        last_error: Some(&safe_error),
                        updated_at: Timestamp::now(),
                    },
                );
            if let Err(transition_error) = transition_result {
                tracing::error!(volume_id = %id, %transition_error,
                    "failed to persist volume deletion error");
            }
            return Err(volume_provider_error(id, error).into());
        }
    }
    #[cfg(test)]
    ops::wait_lifecycle_pause(state, LifecyclePause::VolumeDelete).await;
    let local_delete = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock".into()))?
        .delete_volume_metadata(
            &identity.tenant,
            id,
            local_deleting.revision,
            local_deleting.backing_key,
        );
    if let Err(error) = local_delete {
        if !matches!(error, tarit_store::StoreError::NotFound) {
            return Err(store_err(error).into());
        }
    }
    if let Some(fleet) = &state.fleet {
        fleet
            .delete_volume_metadata(
                &identity.tenant,
                id,
                deleting.revision,
                deleting.backing_key,
            )
            .await
            .map_err(volume_fleet_err)?;
    }
    audit::record(
        state,
        identity,
        audit_action::DELETE_VOLUME,
        None,
        audit_outcome::OK,
        None,
    );
    ops::sync_commits(state).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn metrics_handler(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
) -> Result<Response, ApiError> {
    require_admin(&identity)?;
    Ok((
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        crate::metrics::render_metrics(&state),
    )
        .into_response())
}

/// The answer to a create, and to nothing else: `handover` is a secret that is
/// returned once, so it must not become part of the record.
#[derive(Serialize)]
struct CreatedVm {
    #[serde(flatten)]
    vm: PublicVmRecord,
    #[serde(skip_serializing_if = "Option::is_none")]
    handover: Option<crate::handover::Handover>,
}

impl From<VmRecord> for CreatedVm {
    fn from(record: VmRecord) -> Self {
        Self {
            vm: record.into(),
            handover: None,
        }
    }
}

async fn create_vm(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Json(req): Json<CreateVmRequest>,
) -> Result<(StatusCode, Json<CreatedVm>), ApiError> {
    let result = create_vm_impl(&state, &identity, req).await;
    match &result {
        Ok((_, Json(created))) => {
            state.metrics.inc_vm_create_total();
            audit::record(
                &state,
                &identity,
                audit_action::CREATE,
                Some(created.vm.id),
                audit_outcome::OK,
                None,
            );
        }
        // An answer, not a VM that failed: nothing was started.
        Err(ApiError(OrchError::NoWarmVm(reason))) => {
            tracing::debug!(%reason, "create: no warm VM");
        }
        Err(e) => {
            state.metrics.inc_vm_create_errors_total();
            audit::record(
                &state,
                &identity,
                audit_action::CREATE,
                None,
                audit_outcome::ERROR,
                // The tenant reads this record; the full cause is logged
                // when the error response is built.
                Some(public_operation_error(&e.0)),
            );
        }
    }
    result
}

async fn create_vm_impl(
    state: &AppState,
    identity: &ApiIdentity,
    mut req: CreateVmRequest,
) -> Result<(StatusCode, Json<CreatedVm>), ApiError> {
    ensure_create_admission_open(state)?;
    req.owner_key = Some(identity.tenant.clone());
    req.api_key_id = Some(identity.api_key_id.clone());
    // The quota reservation is held under the caller's id when it chose one,
    // fencing concurrent creates of the same id. Otherwise it is held under a
    // fresh id and the request keeps none, so a warm-pool VM, which already
    // has its own id, can serve it. Until the reservation is released such a
    // VM counts twice toward the tenant's quota, which can only refuse a
    // concurrent create at the limit, never admit one past it.
    let id = req.id.unwrap_or_else(Uuid::new_v4);
    enforce_create_path_policy(identity, &req)?;
    enforce_image_admission_policy(identity, &req, &state.config.image_admission_policy)?;
    match cluster::resolve_owner(state, id).await {
        Ok(_) => {
            return Err(OrchError::Conflict(format!("vm {id} already exists")).into());
        }
        Err(OrchError::NotFound(_)) => {}
        Err(e) => return Err(e.into()),
    }
    // The owning node applies this policy inside the create lifecycle.
    if let Some(egress) = &req.egress {
        crate::egress_names::normalize_declared(&egress.allowlist)?;
    }
    if let Some(secs) = req.idle_timeout_secs {
        crate::idle::validate_idle_timeout(secs)?;
    }
    // Secrets are checked against the store of the node that runs the VM,
    // once it exists; only their names can be checked here.
    if req.secrets.len() > crate::vault::MAX_VM_SECRETS {
        return Err(OrchError::BadRequest(format!(
            "a VM can be bound to at most {} secrets",
            crate::vault::MAX_VM_SECRETS
        ))
        .into());
    }
    for name in &req.secrets {
        crate::vault::validate_name(name)?;
    }
    // Exits are node-local too: a named exit is checked by the node that
    // runs the VM, which may not be this one when volumes place it.
    if let Some(exit) = &req.egress_exit {
        crate::egress_exits::validate_name(exit)?;
    }
    crate::vm_env::validate(&req.env)?;
    crate::labels::validate(&req.labels)?;
    crate::volume_mounts::validate(&req.volumes)?;
    // Before anything is reserved, and before volumes place the create.
    if req.warm_only {
        ops::look_for_warm_vm(state, &req).await?;
    }
    let reserved = reserve_vm_quota(state, identity, id).await?;
    let result = create_vm_after_quota(state, identity, req).await;
    if reserved {
        if let Err(error) = release_vm_quota(state, identity, id).await {
            tracing::warn!(vm = %id, tenant = %identity.tenant, %error,
                "failed to release create quota reservation; TTL cleanup will retry implicitly");
        }
    }
    result
}

async fn apply_fork_egress(
    state: &AppState,
    identity: &ApiIdentity,
    id: Uuid,
    egress: EgressUpdateRequest,
) -> Result<(), OrchError> {
    match cluster::resolve_owner(state, id).await? {
        Owner::Local => {
            ops::egress_local(state, id, egress.allowlist, egress.allow_existing).await?;
        }
        Owner::Remote(rpc) => {
            let peer = Arc::clone(&state.peer);
            let identity = identity.clone();
            tokio::task::spawn_blocking(move || peer.egress_remote(&rpc, id, &egress, &identity))
                .await
                .map_err(|e| OrchError::Internal(format!("join: {e}")))??;
        }
    }
    Ok(())
}

/// Give a fork child what its source has: egress policy and exit, and, when
/// the source runs here, credentials and idle timeout; the environment,
/// labels and recording policy; and the snapshot head. It runs before the
/// fork commits, so a committed fork has all of it, and again for a child
/// that exists but whose fork never committed: until then the child was never
/// handed to anyone, so setting it again from the source changes nothing a
/// caller chose. Any of them failing fails the fork: a child is the source's
/// copy, and one that differs from it in what it may reach, what it is sent,
/// or how it is kept must not be handed over as one.
async fn inherit_fork_settings(
    state: &AppState,
    identity: &ApiIdentity,
    source: &VmRecord,
    source_is_local: bool,
    child_id: Uuid,
) -> Result<(), OrchError> {
    inherit_fork_bindings(state, identity, source, source_is_local, child_id).await?;
    // The child descends from whatever snapshot its source did.
    if source_is_local {
        if let Some(head) = ops::snapshot_head_local(state, source)? {
            ops::set_snapshot_head_local(state, child_id, &identity.tenant, Some(head));
        }
    }
    Ok(())
}

/// Everything of [`inherit_fork_settings`] but the snapshot head, which a
/// multi-fork sets from its own capture. Each step returns `Ok` when the
/// source has nothing to give, so a child of a source that is gone keeps
/// what it has.
pub(crate) async fn inherit_fork_bindings(
    state: &AppState,
    identity: &ApiIdentity,
    source: &VmRecord,
    source_is_local: bool,
    child_id: Uuid,
) -> Result<(), OrchError> {
    let source_id = source.id;
    let tenant = &identity.tenant;
    inherit_source_egress(state, identity, source_id, child_id).await?;
    if let (true, Some(source_owner)) = (source_is_local, source.owner_key.as_deref()) {
        crate::egress_exits::inherit(state, source_id, source_owner, child_id, tenant).await?;
        crate::idle::inherit_idle_timeout(state, source_id, source_owner, child_id, tenant)?;
        crate::egress_proxy::inherit_credentials(state, source_id, source_owner, child_id, tenant)?;
    }
    // The environment, labels and recording come from the fleet when the
    // source runs on another node.
    if let Some(source_owner) = source.owner_key.as_deref() {
        crate::vm_env::inherit(state, source_id, source_owner, child_id, tenant).await?;
        crate::labels::inherit(state, source_id, source_owner, child_id, tenant).await?;
        crate::recordings::inherit(state, source_id, source_owner, child_id, tenant)?;
    }
    Ok(())
}

/// Finish a fork whose child exists but which never committed: the child
/// inherits its source's settings, then the fork commits. A child that
/// cannot inherit them is removed: its network access would differ from what
/// the fork promised. A child whose source was deleted meanwhile is kept with
/// what it has, as before: nothing is left to inherit, and what it lacks
/// fails closed (no policy reaches nothing, no binding sends no secret).
async fn finish_interrupted_fork(
    state: &AppState,
    identity: &ApiIdentity,
    operation: &ForkOperationRecord,
    child: &VmRecord,
) -> Result<(), OrchError> {
    let source_id = operation.source_vm_id;
    let inherited = async {
        let owner = match cluster::resolve_owner(state, source_id).await {
            Err(OrchError::NotFound(_)) => return Ok(false),
            other => other?,
        };
        let (source, source_is_local) = match owner {
            Owner::Local => match ops::get_local(state, source_id) {
                Err(OrchError::NotFound(_)) => return Ok(false),
                other => (other?, true),
            },
            Owner::Remote(rpc) => {
                let peer = Arc::clone(&state.peer);
                let request_identity = identity.clone();
                let source = tokio::task::spawn_blocking(move || {
                    peer.get_remote(&rpc, source_id, &request_identity)
                })
                .await
                .map_err(|error| {
                    OrchError::Internal(format!("fork source lookup join: {error}"))
                })??;
                (source, false)
            }
        };
        inherit_fork_settings(state, identity, &source, source_is_local, child.id)
            .await
            .map(|()| true)
    }
    .await;
    match inherited {
        Ok(true) => {}
        Ok(false) => tracing::warn!(vm = %child.id, source = %source_id,
            "the source of an interrupted fork is gone; its child keeps none of its settings"),
        Err(error) => {
            if let Err(cleanup) = delete_owned_vm(state, identity, child.id).await {
                tracing::error!(vm = %child.id, %cleanup,
                    "failed to remove interrupted fork child that could not inherit its source's settings");
            }
            return Err(error);
        }
    }
    commit_fork_operation(state, operation, child.created_at).await
}

/// After a restart, finish every fork this node was preparing whose child
/// survived: the daemon died after the child started and before the fork
/// committed, possibly before the child had its source's settings.
pub(crate) async fn finish_interrupted_forks(state: &AppState) {
    let children: Vec<VmRecord> = state
        .vm_cache
        .read()
        .map(|cache| {
            cache
                .values()
                .filter(|vm| vm.status == VmStatus::Running && vm.host_id == state.config.host_id)
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    for child in children {
        let operation = match get_fork_operation(state, child.id).await {
            Ok(Some(operation)) => operation,
            Ok(None) => continue,
            Err(error) => {
                tracing::warn!(vm = %child.id, %error, "could not read the fork that made this VM");
                continue;
            }
        };
        if operation.status != ForkOperationStatus::Preparing
            || operation.child_created_at.is_some()
            || operation.target_host_id != state.config.host_id
            || child.owner_key.as_deref() != Some(operation.owner_key.as_str())
        {
            continue;
        }
        // The fork acts for the tenant that owns the child, never as an admin.
        let identity = ApiIdentity {
            tenant: operation.owner_key.clone(),
            role: crate::config::ApiRole::User,
            max_vms: None,
            api_key_id: child
                .api_key_id
                .clone()
                .unwrap_or_else(|| "fork-recovery".into()),
        };
        match finish_interrupted_fork(state, &identity, &operation, &child).await {
            Ok(()) => tracing::info!(vm = %child.id, source = %operation.source_vm_id,
                "finished a fork interrupted by a restart"),
            Err(error) => tracing::error!(vm = %child.id, source = %operation.source_vm_id, %error,
                "could not finish a fork interrupted by a restart; its child was removed"),
        }
    }
}

async fn inherit_source_egress(
    state: &AppState,
    identity: &ApiIdentity,
    source_id: Uuid,
    child_id: Uuid,
) -> Result<(), OrchError> {
    let policy = read_egress_policy(state, identity, source_id).await?;
    if policy.allowlist.is_empty() && !policy.allow_existing {
        return Ok(());
    }
    apply_fork_egress(
        state,
        identity,
        child_id,
        EgressUpdateRequest {
            allowlist: policy.allowlist,
            allow_existing: policy.allow_existing,
        },
    )
    .await
}

pub(crate) async fn delete_owned_vm(
    state: &AppState,
    identity: &ApiIdentity,
    id: Uuid,
) -> Result<(), OrchError> {
    match cluster::resolve_owner(state, id).await? {
        Owner::Local => {
            ops::stop_local(state, id).await?;
        }
        Owner::Remote(rpc) => {
            let peer = Arc::clone(&state.peer);
            let identity = identity.clone();
            tokio::task::spawn_blocking(move || peer.stop_remote(&rpc, id, &identity))
                .await
                .map_err(|e| OrchError::Internal(format!("join: {e}")))??;
        }
    }
    Ok(())
}

pub(crate) fn enforce_image_admission_policy(
    identity: &ApiIdentity,
    request: &CreateVmRequest,
    policy: &crate::image::ImageAdmissionPolicy,
) -> Result<(), OrchError> {
    if policy.require_signature && !identity.is_admin() && request.image.is_none() {
        return Err(OrchError::Unprocessable(
            "production admission requires an OCI image verified by the configured provenance key"
                .into(),
        ));
    }
    Ok(())
}

async fn create_vm_after_quota(
    state: &AppState,
    identity: &ApiIdentity,
    req: CreateVmRequest,
) -> Result<(StatusCode, Json<CreatedVm>), ApiError> {
    let exact_volume_host = requested_volume_host(state, identity, &req).await?;
    // Secrets are kept per node: another node's secret of the same name can
    // be a different credential. A create that binds secrets runs here, on
    // the node whose secrets were named, or not at all.
    let pinned_by_secrets = !req.secrets.is_empty();
    // Exits are per node as well: another node's exit of the same name can
    // be another address. A create naming one is never spilled to a peer;
    // one its volumes place on another host goes there, where the exit is
    // checked against that host's own.
    let pinned_by_exit = req.egress_exit.is_some();
    if let Some(target_host) = exact_volume_host.as_deref() {
        if pinned_by_secrets && target_host != state.config.host_id {
            return Err(OrchError::Conflict(format!(
                "the requested volumes are on host {target_host}, and secrets are kept per node; \
                 create this VM on {target_host} with secrets stored there"
            ))
            .into());
        }
        if target_host != state.config.host_id {
            let target = cluster::peer_rpc(state, target_host)
                .await?
                .ok_or_else(|| {
                    OrchError::Unavailable(format!(
                        "persistent-volume host {target_host} is not healthy"
                    ))
                })?;
            let peer = Arc::clone(&state.peer);
            let forwarded = req.clone();
            let identity = identity.clone();
            let record = tokio::task::spawn_blocking(move || {
                peer.create_remote(&target, &forwarded, &identity)
            })
            .await
            .map_err(|error| OrchError::Internal(format!("volume placement join: {error}")))??;
            return Ok((StatusCode::CREATED, Json(record.into())));
        }
    }
    // Cluster admission: place locally (warm/cold) if this node has room; else
    // spill to ANY peer that has capacity (exhaustive). Only if the WHOLE
    // cluster is full do we wait for a slot to free, and only after the
    // admission timeout do we return 429 + Retry-After. As long as one node in
    // the fleet can take the VM, the request succeeds.
    let deadline = Instant::now() + Duration::from_millis(state.config.admission_timeout_ms);
    let mut capacity_wait = None;
    loop {
        let (last_overloaded, host_capacity) =
            match ops::create_local_with_handover(state, &req).await {
                Ok((record, handover)) => {
                    let vm = record.into();
                    return Ok((StatusCode::CREATED, Json(CreatedVm { vm, handover })));
                }
                // Asked of this node's pool alone: no peer, no waiting for
                // room. The error stays what it is: a VM may have existed.
                Err(e) if req.warm_only => return Err(e.into()),
                Err(OrchError::Overloaded { message, .. }) => (message, false),
                Err(OrchError::HostCapacity { message, .. }) => (message, true),
                Err(e) => return Err(e.into()),
            };

        if exact_volume_host.is_some() {
            return Err(OrchError::Overloaded {
                message: format!(
                    "the exact host for local persistent volumes is at capacity: {last_overloaded}"
                ),
                retry_after_secs: 1,
            }
            .into());
        }

        // Never to a peer with secrets or an exit: it would bind its own
        // secrets of the same names, or use its own exit of that name. Such
        // a create waits for room here instead.
        if state.fleet.is_some() && !pinned_by_secrets && !pinned_by_exit {
            if let Some(record) = place_on_peer(state, &req, identity).await? {
                return Ok((StatusCode::CREATED, Json(record.into())));
            }
        }

        // Neither a full network pool nor a host shutting down frees a slot by
        // waiting, and a create waiting out its deadline during shutdown would
        // hold the HTTP drain open to its own timeout.
        if is_network_pool_exhausted(&last_overloaded)
            || state.supervisor.is_shutting_down()
            || state.supervisor.is_cordoned()
        {
            return Err(OrchError::Overloaded {
                message: last_overloaded,
                retry_after_secs: 1,
            }
            .into());
        }

        // Idle warm VMs of classes this create cannot use hold capacity that
        // nobody is using: stop one and try again at once.
        if host_capacity {
            capacity_wait.get_or_insert_with(|| state.supervisor.wait_for_capacity());
            let supervisor = Arc::clone(&state.supervisor);
            if tokio::task::spawn_blocking(move || supervisor.reclaim_idle_warm())
                .await
                .unwrap_or(false)
            {
                continue;
            }
        }

        if Instant::now() >= deadline {
            let detail = format!(" (last local capacity error: {last_overloaded})");
            return Err(OrchError::Overloaded {
                message: format!(
                    "cluster at capacity — no VM slot became available within {}ms{}",
                    state.config.admission_timeout_ms, detail
                ),
                retry_after_secs: state.config.admission_timeout_ms.div_ceil(1000).max(1),
            }
            .into());
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

/// Resolve the exact host required by any node-local block volumes. Shared
/// regional block volumes do not constrain cluster placement; mixed local and
/// shared requests follow the local volume's host.
async fn requested_volume_host(
    state: &AppState,
    identity: &ApiIdentity,
    request: &CreateVmRequest,
) -> Result<Option<String>, OrchError> {
    if request.volumes.is_empty() {
        return Ok(None);
    }
    let Some(fleet) = &state.fleet else {
        return Ok(Some(state.config.host_id.clone()));
    };
    let mut target = None;
    let mut seen = std::collections::HashSet::new();
    for requested in &request.volumes {
        if !seen.insert(requested.volume_id) {
            return Err(OrchError::BadRequest(format!(
                "volume {} is attached more than once",
                requested.volume_id
            )));
        }
        let volume = crate::cluster::fleet_lookup(
            "fleet get_volume",
            fleet.get_volume(&identity.tenant, requested.volume_id),
        )
        .await?
        .map_err(volume_fleet_err)?;
        if let Some(host) = crate::volume_provider::placement_target(&state.config, &volume)? {
            if target.as_ref().is_some_and(|current| current != &host) {
                return Err(OrchError::Conflict(
                    "requested local block volumes are pinned to different hosts".into(),
                ));
            }
            target = Some(host);
        }
    }
    Ok(target)
}

pub(crate) fn enforce_create_path_policy(
    identity: &ApiIdentity,
    req: &CreateVmRequest,
) -> Result<(), OrchError> {
    if identity.is_admin() {
        return Ok(());
    }
    if req.kernel_path.is_some() || req.rootfs_path.is_some() {
        return Err(OrchError::Forbidden(
            "non-admin create requests must use node defaults or a registered image".into(),
        ));
    }
    Ok(())
}

/// Reject a create before owner lookup, local scheduling, or peer placement once
/// shutdown has closed admission. The short-lived permit serializes this check
/// with `VmAdmissionGate::close`; peer placement takes its own permit at the
/// task-spawn boundary below.
fn ensure_create_admission_open(state: &AppState) -> Result<(), ApiError> {
    let admission = state.supervisor.admission_gate();
    let _permit = admission.enter()?;
    Ok(())
}

/// Exhaustively try to place `req` on peers: iterate every healthy peer that
/// currently advertises capacity (best-first) and forward the create until one
/// accepts. Returns `Ok(None)` only if no peer could take it right now.
async fn place_on_peer(
    state: &AppState,
    req: &CreateVmRequest,
    identity: &ApiIdentity,
) -> Result<Option<VmRecord>, ApiError> {
    let candidates = cluster::place_candidates(state, req.vcpus, req.memory_mib).await;
    // A peer serves the create from its own warm classes, which may hand out a
    // clone restored without the hook that this node or its class requires.
    let requires_hook = !candidates.is_empty()
        && (state.config.require_post_fork_hook || ops::warm_class_requires_hook(state, req).await);
    for rpc in candidates {
        // v0.2.0 refuses a boot disk (a `/` mount) with 400; skip the RPC.
        if crate::volume_mounts::has_root(&req.volumes) && !rpc.serves_sandbox_routes {
            continue;
        }
        if requires_hook {
            if let Err(error) = cluster::ensure_peer_requires_hook(state, &rpc).await {
                tracing::debug!(peer = %rpc, "create: skipping peer: {error}");
                continue;
            }
        }
        let peer = Arc::clone(&state.peer);
        let req = req.clone();
        let identity = identity.clone();
        let rpc_for_log = rpc.clone();
        // Serialize admission with shutdown at the side-effect boundary. This
        // mirrors the autoscaler provider: a request admitted before shutdown
        // may finish, but a draining node cannot launch a new peer-create task.
        let task = {
            let admission = state.supervisor.admission_gate();
            let _permit = admission.enter()?;
            tokio::task::spawn_blocking(move || peer.create_remote(&rpc, &req, &identity))
        };
        let res = task
            .await
            .map_err(|e| OrchError::Internal(format!("join: {e}")))?;
        match res {
            Ok(record) => {
                tracing::info!(peer = %rpc_for_log, id = %record.id, "create: placed on peer");
                return Ok(Some(record));
            }
            // Peer filled up or the VM vanished between the capacity read and the
            // call — just try the next candidate. A peer 409 is a real conflict
            // (for example a duplicate requested id), not capacity backpressure.
            Err(
                OrchError::Overloaded { .. }
                | OrchError::HostCapacity { .. }
                | OrchError::NotFound(_),
            ) => continue,
            Err(e @ OrchError::Conflict(_)) => return Err(e.into()),
            Err(e) => {
                tracing::warn!(peer = %rpc_for_log, "peer create failed: {e}; trying next");
                continue;
            }
        }
    }
    Ok(None)
}

fn is_network_pool_exhausted(message: &str) -> bool {
    message.contains("network address pool exhausted")
}

/// Restore a snapshot from its opaque public handle. The control plane resolves
/// the private host and artifact locator, then routes the restore to that host.
async fn restore_vm(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Json(req): Json<RestoreRequest>,
) -> Result<(StatusCode, Json<PublicVmRecord>), ApiError> {
    let id = req.id.unwrap_or_else(Uuid::new_v4);
    match cluster::resolve_owner(&state, id).await {
        Ok(_) => return Err(OrchError::Conflict(format!("vm {id} already exists")).into()),
        Err(OrchError::NotFound(_)) => {}
        Err(error) => return Err(error.into()),
    }
    let reserved = reserve_vm_quota(&state, &identity, id).await?;
    let result = restore_vm_after_quota(
        &state,
        &identity,
        req.snapshot_id,
        id,
        req.target_memory_mib,
    )
    .await;
    if reserved {
        if let Err(error) = release_vm_quota(&state, &identity, id).await {
            tracing::warn!(vm = %id, tenant = %identity.tenant, %error,
                "failed to release restore quota reservation; TTL cleanup will retry implicitly");
        }
    }
    result
}

async fn restore_vm_after_quota(
    state: &AppState,
    identity: &ApiIdentity,
    snapshot_id: Uuid,
    id: Uuid,
    target_memory_mib: Option<u64>,
) -> Result<(StatusCode, Json<PublicVmRecord>), ApiError> {
    let (host_id, snapshot_path) =
        resolve_snapshot_locator_for(state, &identity.tenant, snapshot_id).await?;
    let on_peer = if host_id != state.config.host_id {
        cluster::peer_rpc(state, &host_id).await?
    } else {
        None
    };
    let record = match on_peer {
        Some(rpc) => {
            cluster::ensure_peer_repair_policy(state, &rpc).await?;
            let require_hook = state.config.require_post_fork_hook;
            let peer = Arc::clone(&state.peer);
            let identity = identity.clone();
            tokio::task::spawn_blocking(move || {
                peer.restore_remote(
                    &rpc,
                    &snapshot_path,
                    id,
                    &identity,
                    target_memory_mib,
                    require_hook,
                )
            })
            .await
            .map_err(|e| OrchError::Internal(format!("join: {e}")))??
        }
        None => {
            crate::egress_exits::start_on_default(state, id)?;
            ops::restore_local_with_target(
                state,
                &snapshot_path,
                Some(id),
                Some(identity.tenant.clone()),
                Some(identity.api_key_id.clone()),
                target_memory_mib,
            )
            .await?
        }
    };
    audit::record(
        state,
        identity,
        audit_action::RESTORE,
        Some(record.id),
        audit_outcome::OK,
        None,
    );
    Ok((StatusCode::CREATED, Json(PublicVmRecord::from(record))))
}

/// Resolve a snapshot handle to its private locator. A
/// snapshot of any other tenant answers exactly like one that does not exist.
async fn resolve_snapshot_locator_for(
    state: &AppState,
    tenant: &str,
    snapshot_id: Uuid,
) -> Result<(String, String), ApiError> {
    let local = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_snapshot_by_id(snapshot_id)
        .map_err(store_err)?;
    if let Some(snapshot) = local {
        if snapshot.owner_key.as_deref() != Some(tenant) {
            return Err(OrchError::NotFound("snapshot not found".into()).into());
        }
        return Ok((snapshot.host_id, snapshot.path));
    }
    if let Some(fleet) = state.fleet.as_ref() {
        if let Some(snapshot) = crate::cluster::fleet_lookup(
            "fleet get_snapshot_location",
            fleet.get_snapshot_location(snapshot_id),
        )
        .await?
        .map_err(|error| crate::cluster::fleet_error("fleet snapshot lookup", error))?
        {
            if snapshot.owner_key != tenant {
                return Err(OrchError::NotFound("snapshot not found".into()).into());
            }
            return Ok((snapshot.host_id, snapshot.snapshot_path));
        }
    }
    Err(OrchError::NotFound("snapshot not found".into()).into())
}

/// Build a `VmRecord` for an already-running VM (warm-pool hand-out).
#[allow(clippy::too_many_arguments)]
pub(crate) fn running_record(
    state: &AppState,
    spawn_cfg: &VmSpawnConfig,
    id: Uuid,
    pid: u32,
    socket_path: &std::path::Path,
    owner_key: Option<String>,
    api_key_id: Option<String>,
    now: tarit_types::Timestamp,
) -> VmRecord {
    VmRecord {
        id,
        host_id: state.config.host_id.clone(),
        owner_key,
        api_key_id,
        status: VmStatus::Running,
        revision: 1,
        startup_path: None,
        memory_mib: spawn_cfg.memory_mib,
        vcpus: spawn_cfg.vcpus,
        kernel_path: spawn_cfg.kernel_path.display().to_string(),
        rootfs_path: spawn_cfg
            .rootfs_path
            .as_ref()
            .map(|p| p.display().to_string()),
        rootfs_read_only: spawn_cfg.read_only,
        cmdline: spawn_cfg.cmdline.clone(),
        runtime_layout: Some(state.supervisor.runtime_layout_for_config(id, spawn_cfg)),
        socket_path: Some(socket_path.display().to_string()),
        pid: Some(pid),
        created_at: now,
        updated_at: Timestamp::now(),
    }
}

pub(crate) fn ensure_vm_access(identity: &ApiIdentity, vm: &VmRecord) -> Result<(), OrchError> {
    if identity_can_access_vm(identity, vm) {
        Ok(())
    } else {
        Err(OrchError::Forbidden(
            "VM does not belong to this tenant".into(),
        ))
    }
}

pub(crate) fn identity_can_access_vm(identity: &ApiIdentity, vm: &VmRecord) -> bool {
    identity.is_admin() || vm.owner_key.as_deref() == Some(identity.tenant.as_str())
}

/// Capturing customer state is restricted to its tenant, including for admins.
pub(crate) fn ensure_vm_ancestry_owner(tenant: &str, vm: &VmRecord) -> Result<(), OrchError> {
    if vm.owner_key.as_deref() == Some(tenant) {
        Ok(())
    } else {
        Err(OrchError::Forbidden(
            "VM ancestry belongs to another tenant".into(),
        ))
    }
}

fn require_admin(identity: &ApiIdentity) -> Result<(), OrchError> {
    if identity.role == ApiRole::Admin {
        Ok(())
    } else {
        Err(OrchError::Forbidden("admin role required".into()))
    }
}

#[cfg(test)]
async fn enforce_vm_quota(state: &AppState, identity: &ApiIdentity) -> Result<(), OrchError> {
    let Some(max_vms) = identity.max_vms else {
        return Ok(());
    };
    let active = tenant_active_vm_count(state, &identity.tenant).await?;
    if active >= max_vms {
        return Err(OrchError::Forbidden(format!(
            "tenant {} VM quota exceeded: active VMs {active} >= max_vms {max_vms}",
            identity.tenant
        )));
    }
    Ok(())
}

/// Reserve quota before placement, rather than merely counting active rows.
/// The reservation id is the VM id carried through local and peer placement, so
/// exactly one slot is consumed for the whole admission loop.
pub(crate) async fn reserve_vm_quota(
    state: &AppState,
    identity: &ApiIdentity,
    id: Uuid,
) -> Result<bool, OrchError> {
    // Reservations fence VM ids as well as quota. Keep that protection for
    // unlimited tenants so concurrent create/fork requests cannot share an id.
    let max_vms = identity.max_vms.unwrap_or(usize::MAX);
    let ttl_ms = state
        .config
        .admission_timeout_ms
        .saturating_add(5 * 60 * 1_000)
        .min(i64::MAX as u64) as i64;
    let expires_at = Timestamp::now() + time::SignedDuration::milliseconds(ttl_ms);
    if let Some(fleet) = &state.fleet {
        return match fleet
            .reserve_vm_quota(&identity.tenant, id, max_vms, expires_at)
            .await
        {
            Ok(()) => Ok(true),
            Err(tarit_fleet::FleetError::QuotaExceeded { .. }) => {
                Err(OrchError::Forbidden(format!(
                    "tenant {} VM quota exceeded: max_vms {max_vms}",
                    identity.tenant
                )))
            }
            Err(tarit_fleet::FleetError::Conflict(message)) => Err(OrchError::Conflict(message)),
            Err(error) => Err(cluster::fleet_error("reserve fleet tenant quota", error)),
        };
    }
    let outcome = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .reserve_vm_quota(&identity.tenant, id, max_vms, expires_at)
        .map_err(store_err)?;
    match outcome {
        tarit_store::VmQuotaReservationOutcome::Reserved => Ok(true),
        tarit_store::VmQuotaReservationOutcome::QuotaExceeded => {
            Err(OrchError::Forbidden(format!(
                "tenant {} VM quota exceeded: max_vms {max_vms}",
                identity.tenant
            )))
        }
        tarit_store::VmQuotaReservationOutcome::IdConflict => Err(OrchError::Conflict(format!(
            "VM {id} already exists or is being created"
        ))),
    }
}

pub(crate) async fn release_vm_quota(
    state: &AppState,
    identity: &ApiIdentity,
    id: Uuid,
) -> Result<(), OrchError> {
    if let Some(fleet) = &state.fleet {
        fleet
            .release_vm_quota(&identity.tenant, id)
            .await
            .map_err(|error| cluster::fleet_error("release fleet tenant quota", error))
    } else {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .release_vm_quota(&identity.tenant, id)
            .map_err(store_err)
    }
}

#[cfg(test)]
async fn tenant_active_vm_count(state: &AppState, tenant: &str) -> Result<usize, OrchError> {
    if let Some(fleet) = &state.fleet {
        return crate::cluster::fleet_lookup(
            "fleet count_active_vms_for_owner",
            fleet.count_active_vms_for_owner(tenant),
        )
        .await?
        .map_err(|e| crate::cluster::fleet_error("fleet tenant quota count", e));
    }
    Ok(tenant_active_vm_count_local(state, tenant))
}

#[cfg(test)]
fn tenant_active_vm_count_local(state: &AppState, tenant: &str) -> usize {
    state
        .vm_cache
        .read()
        .map(|cache| {
            cache
                .values()
                .filter(|vm| vm.owner_key.as_deref() == Some(tenant))
                .filter(|vm| is_active_vm_status(vm.status))
                .count()
        })
        .unwrap_or_default()
}

#[cfg(test)]
fn is_active_vm_status(status: VmStatus) -> bool {
    matches!(
        status,
        VmStatus::Creating
            | VmStatus::Running
            | VmStatus::Paused
            | VmStatus::Suspended
            | VmStatus::Hibernated
    )
}

async fn list_vms(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> Result<Json<Vec<PublicVmRecord>>, ApiError> {
    let selectors = crate::labels::selectors(query.as_deref())?;
    let mut labels = crate::labels::all_visible(&state, &identity).await?;
    if let Some(fleet) = &state.fleet {
        let owner_filter = (!identity.is_admin()).then_some(identity.tenant.as_str());
        let vms = crate::cluster::fleet_lookup("fleet list_vms", fleet.list_vms(owner_filter))
            .await?
            .map_err(|error| crate::cluster::fleet_error("fleet VM list", error))?;
        return Ok(Json(
            vms.into_iter()
                .filter(|vm| vm.status != VmStatus::Stopped)
                .map(|vm| PublicVmRecord {
                    labels: labels.remove(&vm.id).unwrap_or_default(),
                    ..PublicVmRecord::from(vm)
                })
                .filter(|vm| crate::labels::matches_all(&selectors, &vm.labels))
                .collect(),
        ));
    }
    let vms = state
        .vm_cache
        .read()
        .map(|c| {
            c.values()
                .filter(|vm| {
                    vm.status != VmStatus::Stopped && identity_can_access_vm(&identity, vm)
                })
                .map(|vm| PublicVmRecord {
                    labels: labels.remove(&vm.id).unwrap_or_default(),
                    ..PublicVmRecord::from(vm)
                })
                .filter(|vm| crate::labels::matches_all(&selectors, &vm.labels))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Ok(Json(vms))
}

async fn get_vm(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<PublicVmRecord>, ApiError> {
    match cluster::resolve_owner(&state, id).await? {
        Owner::Local => {
            let vm = ops::get_local_view(&state, id)?;
            ensure_vm_access(&identity, &vm)?;
            Ok(Json(PublicVmRecord {
                labels: crate::labels::of_vm(&state, &vm).await?,
                ..PublicVmRecord::from(vm)
            }))
        }
        Owner::Remote(rpc) => {
            let peer = Arc::clone(&state.peer);
            let vm = tokio::task::spawn_blocking(move || peer.get_remote(&rpc, id, &identity))
                .await
                .map_err(|e| OrchError::Internal(format!("join: {e}")))??;
            Ok(Json(PublicVmRecord {
                labels: crate::labels::of_vm(&state, &vm).await?,
                ..PublicVmRecord::from(vm)
            }))
        }
    }
}

/// Sanitized live status routed to the owning node. Host paths and device
/// configuration remain private to the VMM/control-plane boundary.
async fn vm_status(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<PublicVmRuntimeStatus>, ApiError> {
    let status = match cluster::resolve_owner(&state, id).await? {
        Owner::Local => {
            let vm = ops::get_local_view(&state, id)?;
            ensure_vm_access(&identity, &vm)?;
            ops::status_local(&state, &vm).await?
        }
        Owner::Remote(rpc) => {
            let peer = Arc::clone(&state.peer);
            tokio::task::spawn_blocking(move || peer.status_remote(&rpc, id, &identity))
                .await
                .map_err(|e| OrchError::Internal(format!("join: {e}")))??
        }
    };
    Ok(Json(public_vm_runtime_status(status)?))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BalloonTargetRequest {
    pub target_mib: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct PublicBalloonState {
    pub target_mib: u64,
    pub actual_mib: u64,
    pub target_pages: u32,
    pub actual_pages: u32,
}

pub(crate) fn public_balloon(values: (u64, u64, u32, u32)) -> PublicBalloonState {
    PublicBalloonState {
        target_mib: values.0,
        actual_mib: values.1,
        target_pages: values.2,
        actual_pages: values.3,
    }
}

async fn get_balloon(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<PublicBalloonState>, ApiError> {
    let balloon = match cluster::resolve_owner(&state, id).await? {
        Owner::Local => {
            let vm = ops::get_local_view(&state, id)?;
            ensure_vm_access(&identity, &vm)?;
            public_balloon(ops::balloon_local(&state, id).await?)
        }
        Owner::Remote(target) => {
            let peer = Arc::clone(&state.peer);
            tokio::task::spawn_blocking(move || peer.balloon_remote(&target, id, &identity))
                .await
                .map_err(|error| OrchError::Internal(format!("balloon join: {error}")))??
        }
    };
    Ok(Json(balloon))
}

async fn set_balloon(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Json(request): Json<BalloonTargetRequest>,
) -> Result<Json<PublicBalloonState>, ApiError> {
    let balloon = match cluster::resolve_owner(&state, id).await? {
        Owner::Local => {
            let vm = ops::get_local(&state, id)?;
            ensure_vm_access(&identity, &vm)?;
            public_balloon(ops::set_balloon_local(&state, id, request.target_mib).await?)
        }
        Owner::Remote(target) => {
            let peer = Arc::clone(&state.peer);
            let peer_identity = identity.clone();
            tokio::task::spawn_blocking(move || {
                peer.set_balloon_remote(&target, id, request.target_mib, &peer_identity)
            })
            .await
            .map_err(|error| OrchError::Internal(format!("balloon join: {error}")))??
        }
    };
    audit::record(
        &state,
        &identity,
        audit_action::SET_BALLOON,
        Some(id),
        audit_outcome::OK,
        Some(format!("target_mib={}", request.target_mib)),
    );
    Ok(Json(balloon))
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeleteVmQuery {
    /// Checkpoint the VM first and answer with the checkpoint.
    #[serde(default)]
    checkpoint: bool,
}

pub(crate) async fn delete_vm(
    State(state): State<AppState>,
    forwarded: Option<Extension<crate::internal::VerifiedPeerSource>>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Query(query): Query<DeleteVmQuery>,
) -> Result<Response, ApiError> {
    let mut checkpoint = None;
    match cluster::resolve_owner(&state, id).await? {
        Owner::Local => {
            let vm = ops::get_local_for_delete(&state, id)?;
            ensure_vm_access(&identity, &vm)?;
            if query.checkpoint {
                // A checkpoint belongs to the caller's tenant, so only that
                // tenant may take one, admins included.
                ensure_vm_ancestry_owner(&identity.tenant, &vm)?;
                let node = ops::snapshot_local_named(
                    &state,
                    id,
                    &identity.tenant,
                    Some("before delete".into()),
                )
                .await?;
                audit::record(
                    &state,
                    &identity,
                    audit_action::SNAPSHOT,
                    Some(id),
                    audit_outcome::OK,
                    Some("before delete".into()),
                );
                checkpoint = Some(SnapshotResponse {
                    snapshot_id: node.snapshot.snapshot_id,
                    parent_snapshot_id: node.parent_snapshot_id,
                    name: node.name,
                });
            }
            ops::stop_local(&state, id).await?
        }
        Owner::Remote(_) if forwarded.is_some() => {
            return Err(OrchError::Conflict("VM owner changed during deletion".into()).into())
        }
        Owner::Remote(rpc) if query.checkpoint && rpc.serves_sandbox_routes => {
            let request = Request::delete(format!("/v1/vms/{id}?checkpoint=true"))
                .body(axum::body::Body::empty())
                .map_err(|e| OrchError::Internal(e.to_string()))?;
            return state
                .peer
                .proxy_sandbox_http(&rpc, &identity, request, state.config.api_max_body_bytes)
                .await;
        }
        Owner::Remote(_) if query.checkpoint => {
            return Err(OrchError::Conflict(
                "this VM runs on another node, and a delete with a checkpoint is not forwarded \
                 between nodes yet; send the request to the node that owns it"
                    .into(),
            )
            .into())
        }
        Owner::Remote(rpc) => {
            let peer = Arc::clone(&state.peer);
            let identity = identity.clone();
            tokio::task::spawn_blocking(move || peer.stop_remote(&rpc, id, &identity))
                .await
                .map_err(|e| OrchError::Internal(format!("join: {e}")))??;
        }
    }
    audit::record(
        &state,
        &identity,
        audit_action::DELETE,
        Some(id),
        audit_outcome::OK,
        None,
    );
    Ok(match checkpoint {
        Some(checkpoint) => Json(serde_json::json!({ "checkpoint": checkpoint })).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

async fn pause_vm(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<PublicVmRecord>, ApiError> {
    let vm = match cluster::resolve_owner(&state, id).await? {
        Owner::Local => {
            let vm = ops::get_local(&state, id)?;
            ensure_vm_access(&identity, &vm)?;
            ops::pause_local(&state, id).await?
        }
        Owner::Remote(rpc) => {
            let peer = Arc::clone(&state.peer);
            let identity = identity.clone();
            tokio::task::spawn_blocking(move || peer.pause_remote(&rpc, id, &identity))
                .await
                .map_err(|e| OrchError::Internal(format!("join: {e}")))??
        }
    };
    audit::record(
        &state,
        &identity,
        audit_action::PAUSE,
        Some(id),
        audit_outcome::OK,
        None,
    );
    Ok(Json(PublicVmRecord::from(vm)))
}

async fn suspend_vm(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<PublicVmRecord>, ApiError> {
    let vm = match cluster::resolve_owner(&state, id).await? {
        Owner::Local => {
            let vm = ops::get_local(&state, id)?;
            ensure_vm_access(&identity, &vm)?;
            ops::suspend_local(&state, id).await?
        }
        Owner::Remote(rpc) => {
            let peer = Arc::clone(&state.peer);
            let identity = identity.clone();
            tokio::task::spawn_blocking(move || peer.suspend_remote(&rpc, id, &identity))
                .await
                .map_err(|e| OrchError::Internal(format!("join: {e}")))??
        }
    };
    audit::record(
        &state,
        &identity,
        audit_action::SUSPEND,
        Some(id),
        audit_outcome::OK,
        None,
    );
    Ok(Json(PublicVmRecord::from(vm)))
}

/// The peer's repair policy, checked only after the peer confirms the caller
/// may see this VM, so the answer reveals nothing about another tenant's VM.
async fn ensure_remote_repair_policy(
    state: &AppState,
    rpc: &cluster::PeerTarget,
    id: Uuid,
    identity: &ApiIdentity,
) -> Result<(), OrchError> {
    if !state.config.require_post_fork_hook {
        return Ok(());
    }
    let peer = Arc::clone(&state.peer);
    let target = rpc.clone();
    let identity = identity.clone();
    tokio::task::spawn_blocking(move || peer.get_remote(&target, id, &identity))
        .await
        .map_err(|e| OrchError::Internal(format!("join: {e}")))?
        .map_err(|error| match error {
            // Another tenant's VM answers as a missing one.
            OrchError::Forbidden(_) => cluster::vm_not_found(state, id),
            error => error,
        })?;
    cluster::ensure_peer_repair_policy(state, rpc).await
}

async fn hibernate_vm(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<PublicVmRecord>, ApiError> {
    let vm = match cluster::resolve_owner(&state, id).await? {
        Owner::Local => {
            let vm = ops::get_local(&state, id)?;
            ensure_vm_access(&identity, &vm)?;
            ops::hibernate_local(&state, id, &identity).await?
        }
        Owner::Remote(rpc) => {
            // An old peer would save a guest that a strict restore then refuses.
            ensure_remote_repair_policy(&state, &rpc, id, &identity).await?;
            let peer = Arc::clone(&state.peer);
            let identity = identity.clone();
            tokio::task::spawn_blocking(move || peer.hibernate_remote(&rpc, id, &identity))
                .await
                .map_err(|e| OrchError::Internal(format!("join: {e}")))??
        }
    };
    audit::record(
        &state,
        &identity,
        audit_action::HIBERNATE,
        Some(id),
        audit_outcome::OK,
        None,
    );
    Ok(Json(PublicVmRecord::from(vm)))
}

async fn resume_vm(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<PublicVmRecord>, ApiError> {
    let owner = cluster::resolve_owner(&state, id).await;
    let vm = match owner {
        Err(error) if cluster::is_fleet_outage(&error) => return Err(error.into()),
        Err(OrchError::Unavailable(_)) => {
            ops::recover_hibernated_on_stale_owner(&state, id, &identity).await?
        }
        Err(error) => return Err(error.into()),
        Ok(Owner::Local) => match ops::get_local_view(&state, id) {
            Ok(vm) => {
                ensure_vm_access(&identity, &vm)?;
                ops::resume_local(&state, id, &identity.tenant).await?
            }
            Err(OrchError::NotFound(_)) => {
                ops::recover_hibernated_on_stale_owner(&state, id, &identity).await?
            }
            Err(error) => return Err(error.into()),
        },
        Ok(Owner::Remote(rpc)) => {
            ensure_remote_repair_policy(&state, &rpc, id, &identity).await?;
            let peer = Arc::clone(&state.peer);
            let identity = identity.clone();
            tokio::task::spawn_blocking(move || peer.resume_remote(&rpc, id, &identity))
                .await
                .map_err(|e| OrchError::Internal(format!("join: {e}")))??
        }
    };
    audit::record(
        &state,
        &identity,
        audit_action::RESUME,
        Some(id),
        audit_outcome::OK,
        None,
    );
    Ok(Json(PublicVmRecord::from(vm)))
}

async fn snapshot_vm(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Json(body): Json<SnapshotRequest>,
) -> Result<Json<SnapshotResponse>, ApiError> {
    let name = ops::validate_snapshot_name(body.name.clone())?;
    let out = match cluster::resolve_owner(&state, id).await? {
        Owner::Local => {
            // The caller's own tenant only, admins included; checked before
            // the lifecycle state so another tenant never learns it.
            ensure_vm_ancestry_owner(&identity.tenant, &ops::get_local(&state, id)?)?;
            let node = ops::snapshot_local_named(&state, id, &identity.tenant, name).await?;
            SnapshotResponse {
                snapshot_id: node.snapshot.snapshot_id,
                parent_snapshot_id: node.parent_snapshot_id,
                name: node.name,
            }
        }
        Owner::Remote(rpc) => {
            let diff = body.diff;
            let peer = Arc::clone(&state.peer);
            let identity = identity.clone();
            tokio::task::spawn_blocking(move || {
                peer.snapshot_remote(&rpc, id, diff, name, &identity)
            })
            .await
            .map_err(|e| OrchError::Internal(format!("join: {e}")))??
        }
    };
    audit::record(
        &state,
        &identity,
        audit_action::SNAPSHOT,
        Some(id),
        audit_outcome::OK,
        Some(format!("diff={}", body.diff)),
    );
    Ok(Json(out))
}

async fn get_fork_operation(
    state: &AppState,
    child_vm_id: Uuid,
) -> Result<Option<ForkOperationRecord>, OrchError> {
    if let Some(fleet) = &state.fleet {
        return crate::cluster::fleet_lookup(
            "fleet get_fork_operation",
            fleet.get_fork_operation(child_vm_id),
        )
        .await?
        .map_err(|error| cluster::fleet_error("fork operation lookup", error));
    }
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_fork_operation(child_vm_id)
        .map_err(store_err)
}

async fn get_vm_for_fork_replay(
    state: &AppState,
    identity: &ApiIdentity,
    id: Uuid,
) -> Result<VmRecord, OrchError> {
    match cluster::resolve_owner(state, id).await? {
        Owner::Local => {
            let vm = ops::get_local(state, id)?;
            ensure_vm_access(identity, &vm)?;
            Ok(vm)
        }
        Owner::Remote(rpc) => {
            let peer = Arc::clone(&state.peer);
            let identity = identity.clone();
            tokio::task::spawn_blocking(move || peer.get_remote(&rpc, id, &identity))
                .await
                .map_err(|error| OrchError::Internal(format!("fork replay lookup join: {error}")))?
        }
    }
}

fn fork_child_incarnation_matches(
    fleet_precision: bool,
    expected: tarit_types::Timestamp,
    actual: tarit_types::Timestamp,
) -> bool {
    if fleet_precision {
        expected.to_microsecond_precision() == actual.to_microsecond_precision()
    } else {
        expected == actual
    }
}

async fn commit_fork_operation(
    state: &AppState,
    operation: &ForkOperationRecord,
    child_created_at: tarit_types::Timestamp,
) -> Result<(), OrchError> {
    if let Some(fleet) = &state.fleet {
        return fleet
            .commit_fork_operation(
                operation.child_vm_id,
                operation.source_vm_id,
                &operation.owner_key,
                child_created_at,
                Timestamp::now(),
            )
            .await
            .map_err(|error| cluster::fleet_error("commit fork operation", error));
    }
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .commit_fork_operation(
            operation.child_vm_id,
            operation.source_vm_id,
            &operation.owner_key,
            child_created_at,
            Timestamp::now(),
        )
        .map_err(store_err)
}

async fn claim_fork_operation(
    state: &AppState,
    identity: &ApiIdentity,
    operation: &ForkOperationRecord,
) -> Result<(), OrchError> {
    let ttl_ms = state
        .config
        .admission_timeout_ms
        .saturating_add(5 * 60 * 1_000)
        .min(i64::MAX as u64) as i64;
    let expires_at = Timestamp::now() + time::SignedDuration::milliseconds(ttl_ms);
    let max_vms = identity.max_vms.unwrap_or(usize::MAX);
    if let Some(fleet) = &state.fleet {
        return match fleet
            .claim_fork_operation(operation, max_vms, expires_at)
            .await
        {
            Ok(tarit_fleet::ForkOperationClaimOutcome::New)
            | Ok(tarit_fleet::ForkOperationClaimOutcome::Resumed) => Ok(()),
            Ok(tarit_fleet::ForkOperationClaimOutcome::InProgress) => {
                Err(OrchError::Conflict(format!(
                    "fork child {} is already being prepared",
                    operation.child_vm_id
                )))
            }
            Ok(tarit_fleet::ForkOperationClaimOutcome::Committed) => {
                Err(OrchError::Conflict(format!(
                    "fork child {} was committed concurrently; retry",
                    operation.child_vm_id
                )))
            }
            Err(tarit_fleet::FleetError::QuotaExceeded { .. }) => {
                Err(OrchError::Forbidden(format!(
                    "tenant {} VM quota exceeded: max_vms {max_vms}",
                    identity.tenant
                )))
            }
            Err(tarit_fleet::FleetError::Conflict(message)) => Err(OrchError::Conflict(message)),
            Err(error) => Err(cluster::fleet_error("claim fleet fork operation", error)),
        };
    }
    match state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .claim_fork_operation(operation, max_vms, expires_at)
        .map_err(store_err)?
    {
        tarit_store::ForkOperationClaimOutcome::New
        | tarit_store::ForkOperationClaimOutcome::Resumed => Ok(()),
        tarit_store::ForkOperationClaimOutcome::InProgress => Err(OrchError::Conflict(format!(
            "fork child {} is already being prepared",
            operation.child_vm_id
        ))),
        tarit_store::ForkOperationClaimOutcome::Committed => Err(OrchError::Conflict(format!(
            "fork child {} was committed concurrently; retry",
            operation.child_vm_id
        ))),
        tarit_store::ForkOperationClaimOutcome::QuotaExceeded => {
            Err(OrchError::Forbidden(format!(
                "tenant {} VM quota exceeded: max_vms {max_vms}",
                identity.tenant
            )))
        }
    }
}

#[cfg(feature = "test-failpoints")]
async fn fork_phase_failpoint(child_vm_id: Uuid, phase: &'static str) {
    let configured_phase = std::env::var("TARIT_TEST_FORK_PAUSE_PHASE")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            std::env::var("TARIT_TEST_FORK_PAUSE_AFTER_CHILD_MS")
                .ok()
                .filter(|value| value.parse::<u64>().unwrap_or(0) > 0)
                .map(|_| "after_child".to_string())
        });
    if configured_phase.as_deref() != Some(phase) {
        return;
    }
    let value = std::env::var("TARIT_TEST_FORK_PAUSE_MS")
        .or_else(|_| std::env::var("TARIT_TEST_FORK_PAUSE_AFTER_CHILD_MS"));
    let Some(milliseconds) = value.ok().and_then(|value| value.parse::<u64>().ok()) else {
        return;
    };
    if milliseconds == 0 {
        return;
    }
    tracing::warn!(vm = %child_vm_id, phase, milliseconds, "test fork paused at phase");
    tokio::time::sleep(std::time::Duration::from_millis(milliseconds)).await;
}

#[cfg(not(feature = "test-failpoints"))]
async fn fork_phase_failpoint(_child_vm_id: Uuid, _phase: &'static str) {}

fn elapsed_micros(started: Instant) -> u64 {
    started.elapsed().as_micros().try_into().unwrap_or(u64::MAX)
}

pub(crate) fn public_fork_snapshot_metrics(
    stats: tarit_proto::LiveSnapshotStats,
) -> ForkSnapshotMetrics {
    let termination = match stats.termination {
        tarit_proto::LiveSnapshotTermination::Converged => ForkSnapshotTermination::Converged,
        tarit_proto::LiveSnapshotTermination::Diverging => ForkSnapshotTermination::Diverging,
        tarit_proto::LiveSnapshotTermination::Timeout => ForkSnapshotTermination::Timeout,
        tarit_proto::LiveSnapshotTermination::MaxRounds => ForkSnapshotTermination::MaxRounds,
    };
    ForkSnapshotMetrics {
        rounds: stats.rounds,
        pages_copied: stats.pages_copied,
        final_dirty_pages: stats.final_dirty_pages,
        elapsed_us: stats.elapsed_us,
        downtime_us: stats.downtime_us,
        termination,
    }
}

async fn fork_vm(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(source_id): Path<Uuid>,
    Json(body): Json<ForkVmRequest>,
) -> Result<(StatusCode, Json<ForkVmResponse>), ApiError> {
    let count = body.count.unwrap_or(1);
    if count == 0 || count > tarit_types::MAX_FORK_COUNT {
        return Err(OrchError::BadRequest(format!(
            "count must be between 1 and {}",
            tarit_types::MAX_FORK_COUNT
        ))
        .into());
    }
    if count > 1 || body.keep_snapshot {
        if body.id.is_some() {
            return Err(OrchError::BadRequest(
                "id names the child of a single fork; it cannot be combined with count or \
                 keep_snapshot"
                    .into(),
            )
            .into());
        }
        // An owner without the route gets the local answer below, before its
        // record is read or quota is held, as before forwarding existed.
        if let Owner::Remote(target) = cluster::resolve_owner(&state, source_id).await? {
            if target.serves_sandbox_routes {
                let peer = Arc::clone(&state.peer);
                let reply = tokio::task::spawn_blocking(move || {
                    peer.fork_many_remote(&target, source_id, &identity, &body)
                })
                .await
                .map_err(|e| OrchError::Internal(format!("join: {e}")))??;
                return Ok((StatusCode::CREATED, Json(reply)));
            }
        }
        return crate::checkpoints::fork_many(
            &state,
            &identity,
            source_id,
            count,
            body.keep_snapshot,
        )
        .await;
    }
    let fork_started = Instant::now();
    let child_id = body.id.unwrap_or_else(Uuid::new_v4);
    let existing_operation = if body.id.is_some() {
        get_fork_operation(&state, child_id).await?
    } else {
        None
    };
    if let Some(operation) = &existing_operation {
        if operation.owner_key != identity.tenant {
            return Err(OrchError::NotFound("fork operation not found".into()).into());
        }
        if operation.source_vm_id != source_id {
            return Err(OrchError::Conflict(format!(
                "fork child {child_id} is bound to source {}",
                operation.source_vm_id
            ))
            .into());
        }
        if operation.status == ForkOperationStatus::Failed {
            return Err(OrchError::Conflict(format!(
                "fork child {child_id} failed; use a new child id"
            ))
            .into());
        }
        match get_vm_for_fork_replay(&state, &identity, child_id).await {
            Ok(child) => {
                ensure_vm_ancestry_owner(&identity.tenant, &child)?;
                if child.host_id != operation.target_host_id {
                    return Err(OrchError::Conflict(format!(
                        "fork child {child_id} is owned by unexpected host {}",
                        child.host_id
                    ))
                    .into());
                }
                if let Some(expected_created_at) = operation.child_created_at {
                    if !fork_child_incarnation_matches(
                        state.fleet.is_some(),
                        expected_created_at,
                        child.created_at,
                    ) {
                        return Err(OrchError::Conflict(format!(
                            "fork child {child_id} belongs to another VM incarnation"
                        ))
                        .into());
                    }
                } else {
                    if child.status != VmStatus::Running {
                        return Err(OrchError::Unavailable(format!(
                            "interrupted fork child {child_id} is not safely runnable"
                        ))
                        .into());
                    }
                    // The process may have died after the fully repaired child
                    // became durable but before it committed the operation.
                    // The pre-created operation plus global VM-id reservation
                    // proves this child belongs to this source-bound attempt.
                    // It may also have died before the child inherited its
                    // source's settings: finish that first, as the fork would.
                    finish_interrupted_fork(&state, &identity, operation, &child).await?;
                }
                if matches!(
                    child.status,
                    VmStatus::Creating | VmStatus::Stopped | VmStatus::Error
                ) {
                    return Err(OrchError::Unavailable(format!(
                        "fork child {child_id} is not available"
                    ))
                    .into());
                }
                let child = PublicVmRecord::from(child);
                return Ok((
                    StatusCode::OK,
                    Json(ForkVmResponse {
                        source_vm_id: source_id,
                        vm: child.clone(),
                        vms: vec![child],
                        snapshot_id: None,
                        metrics: None,
                    }),
                ));
            }
            Err(OrchError::NotFound(_)) if operation.status == ForkOperationStatus::Preparing => {}
            Err(OrchError::NotFound(_)) => {
                return Err(OrchError::Unavailable(format!(
                    "committed fork child {child_id} is temporarily unavailable"
                ))
                .into());
            }
            Err(error) => return Err(error.into()),
        }
        if operation.status == ForkOperationStatus::Committed {
            return Err(OrchError::Unavailable(format!(
                "committed fork child {child_id} is temporarily unavailable"
            ))
            .into());
        }
    }

    let owner = cluster::resolve_owner(&state, source_id).await?;
    let (source, remote_source) = match &owner {
        Owner::Local => {
            let source = ops::get_local(&state, source_id)?;
            ensure_vm_ancestry_owner(&identity.tenant, &source)?;
            (source, None)
        }
        Owner::Remote(rpc) => {
            if state.fleet.is_none() {
                return Err(OrchError::Unavailable(
                    "cross-node fork requires durable fleet storage".into(),
                )
                .into());
            }
            let peer = Arc::clone(&state.peer);
            let target = rpc.clone();
            let request_identity = identity.clone();
            let source = tokio::task::spawn_blocking(move || {
                peer.get_remote(&target, source_id, &request_identity)
            })
            .await
            .map_err(|error| {
                OrchError::Internal(format!("cross-node fork lookup join: {error}"))
            })??;
            ensure_vm_ancestry_owner(&identity.tenant, &source)?;
            cluster::ensure_peer_repair_policy(&state, rpc).await?;
            (source, Some(rpc.clone()))
        }
    };
    if source.status != VmStatus::Running {
        return Err(OrchError::Conflict(format!(
            "vm {source_id} must be running to use the atomic live-fork path"
        ))
        .into());
    }
    if let Some(operation) = &existing_operation {
        if source.host_id != operation.source_host_id {
            return Err(OrchError::Conflict(format!(
                "fork child {child_id} was prepared from source host {}, but source {source_id} is now on {}",
                operation.source_host_id, source.host_id
            ))
            .into());
        }
    }
    let source_resolution_us = elapsed_micros(fork_started);
    let now = Timestamp::now();
    let mut operation = existing_operation.unwrap_or(ForkOperationRecord {
        child_vm_id: child_id,
        source_vm_id: source_id,
        owner_key: identity.tenant.clone(),
        source_host_id: source.host_id.clone(),
        target_host_id: state.config.host_id.clone(),
        target_boot_session_id: Some(state.config.host_session_id),
        status: ForkOperationStatus::Preparing,
        child_created_at: None,
        created_at: now,
        updated_at: now,
    });
    if operation.target_host_id != state.config.host_id {
        return Err(OrchError::Conflict(format!(
            "interrupted fork child {child_id} must resume on target host {}",
            operation.target_host_id
        ))
        .into());
    }
    if operation.status == ForkOperationStatus::Preparing {
        operation.target_boot_session_id = Some(state.config.host_session_id);
        operation.updated_at = now;
    }
    let claim_started = Instant::now();
    claim_fork_operation(&state, &identity, &operation).await?;
    let operation_claim_us = elapsed_micros(claim_started);
    fork_phase_failpoint(child_id, "after_claim").await;
    let reserved = true;
    // A child of a source on this node has the source's exit before it
    // restores, so its first packet leaves from it; any other child starts
    // on the default. Prepared only once the child's id is claimed, and only
    // for an id no VM here has.
    let prepare_owner = source.owner_key.clone().filter(|_| remote_source.is_none());
    let result = async {
        match prepare_owner.as_deref() {
            Some(source_owner) => crate::egress_exits::prepare_children(
                &state,
                source_id,
                source_owner,
                &[child_id],
            )?,
            None => crate::egress_exits::start_on_default(&state, child_id)?,
        }
        let (child, source_host, execution_path, live_snapshot, snapshot_artifact_us, child_ready_us) =
            if let Some(remote_source) = remote_source {
            let snapshot_started = Instant::now();
            // The target contains the source host's current boot session. Every
            // request below is signed for that exact source/target session pair,
            // so an owner restart or stale fleet route fails closed.
            let peer = Arc::clone(&state.peer);
            let target = remote_source.clone();
            let request_identity = identity.clone();
            let snapshot = tokio::task::spawn_blocking(move || {
                peer.snapshot_remote_for_fork(&target, source_id, child_id, &request_identity)
            })
            .await
            .map_err(|error| {
                OrchError::Internal(format!("cross-node fork snapshot join: {error}"))
            })??;
            fork_phase_failpoint(child_id, "after_snapshot").await;
            let fleet = state.fleet.as_ref().ok_or_else(|| {
                OrchError::Unavailable("cross-node fork requires durable fleet storage".into())
            })?;
            let artifact = crate::cluster::fleet_lookup("fleet get_artifact", fleet.get_artifact(&identity.tenant, snapshot.snapshot_id)).await?
                .map_err(branch_fleet_err)?;
            let snapshot_path =
                ops::localize_branch_artifact(&state, &artifact, &identity, false).await?;
            fork_phase_failpoint(child_id, "after_localize").await;
            ops::bind_localized_snapshot_to_fork(&state, &snapshot_path, child_id)?;
            fork_phase_failpoint(child_id, "after_bind").await;
            let replicated = crate::cluster::fleet_lookup("fleet get_artifact", fleet.get_artifact(&identity.tenant, snapshot.snapshot_id)).await?
                .map_err(branch_fleet_err)?;
            if replicated.status != tarit_types::ArtifactStatus::Available
                || replicated.replication_state != tarit_types::ArtifactReplicationState::Ready
            {
                return Err(OrchError::Unavailable(
                    "cross-node fork snapshot has not satisfied the configured replication policy"
                    .into(),
                ));
            }
            let snapshot_artifact_us = elapsed_micros(snapshot_started);
            let child_started = Instant::now();
            let child = match ops::restore_local_from_surviving_artifact(
                &state,
                &snapshot_path,
                Some(child_id),
                Some(identity.tenant.clone()),
                Some(identity.api_key_id.clone()),
            )
            .await
            {
                Ok(child) => child,
                Err(error) => {
                    if let Err(cleanup) =
                        ops::cleanup_ephemeral_snapshots_for_vm(&state, child_id).await
                    {
                        return Err(OrchError::Internal(format!(
                            "{error}; failed cross-node fork snapshot cleanup: {cleanup}"
                        )));
                    }
                    return Err(error);
                }
            };
            (
                child,
                Some(remote_source.host_id),
                ForkExecutionPath::CrossNode,
                snapshot.live_snapshot,
                snapshot_artifact_us,
                elapsed_micros(child_started),
            )
        } else {
            let snapshot_started = Instant::now();
            let snapshot = ops::snapshot_local_for_fork(&state, source_id, &identity.tenant, child_id).await?;
            let snapshot_artifact_us = elapsed_micros(snapshot_started);
            fork_phase_failpoint(child_id, "after_snapshot").await;
            let child_started = Instant::now();
            let child = match ops::restore_local(
                &state,
                &snapshot.path,
                Some(child_id),
                Some(identity.tenant.clone()),
                Some(identity.api_key_id.clone()),
            )
            .await
            {
                Ok(child) => child,
                Err(error) => {
                    if let Err(cleanup) =
                        ops::cleanup_ephemeral_snapshots_for_vm(&state, child_id).await
                    {
                        return Err(OrchError::Internal(format!(
                            "{error}; failed fork snapshot cleanup: {cleanup}"
                        )));
                    }
                    return Err(error);
                }
            };
            (
                child,
                None,
                ForkExecutionPath::Local,
                snapshot.live_stats.map(public_fork_snapshot_metrics),
                snapshot_artifact_us,
                elapsed_micros(child_started),
            )
        };
        fork_phase_failpoint(child_id, "after_child").await;
        // A committed fork has everything its source has: the commit below
        // records that the inheritance finished.
        if let Err(error) =
            inherit_fork_settings(&state, &identity, &source, source_host.is_none(), child_id).await
        {
            if let Err(cleanup) = delete_owned_vm(&state, &identity, child_id).await {
                tracing::error!(vm = %child_id, %cleanup,
                    "failed to remove fork child that could not inherit its source's settings");
            }
            return Err(error);
        }
        fork_phase_failpoint(child_id, "after_inherit").await;
        let commit_started = Instant::now();
        commit_fork_operation(&state, &operation, child.created_at).await?;
        let operation_commit_us = elapsed_micros(commit_started);
        fork_phase_failpoint(child_id, "after_commit").await;
        let metrics = ForkMetrics {
            path: execution_path,
            source_resolution_us,
            operation_claim_us,
            snapshot_artifact_us,
            child_ready_us,
            operation_commit_us,
            total_us: elapsed_micros(fork_started),
            live_snapshot,
        };
        tracing::info!(
            source_vm = %source_id,
            child_vm = %child_id,
            path = ?metrics.path,
            source_resolution_us = metrics.source_resolution_us,
            operation_claim_us = metrics.operation_claim_us,
            snapshot_artifact_us = metrics.snapshot_artifact_us,
            child_ready_us = metrics.child_ready_us,
            operation_commit_us = metrics.operation_commit_us,
            total_us = metrics.total_us,
            live_rounds = metrics.live_snapshot.as_ref().map(|value| value.rounds),
            live_pages_copied = metrics.live_snapshot.as_ref().map(|value| value.pages_copied),
            live_final_dirty_pages = metrics.live_snapshot.as_ref().map(|value| value.final_dirty_pages),
            live_elapsed_us = metrics.live_snapshot.as_ref().map(|value| value.elapsed_us),
            live_downtime_us = metrics.live_snapshot.as_ref().map(|value| value.downtime_us),
            live_termination = ?metrics.live_snapshot.as_ref().map(|value| value.termination),
            "fork phase measurements"
        );
        audit::record(
            &state,
            &identity,
            audit_action::FORK,
            Some(source_id),
            audit_outcome::OK,
            Some(match source_host {
                Some(source_host) => format!(
                    "child_vm_id={child_id};source_host={source_host};target_host={}",
                    state.config.host_id
                ),
                None => format!("child_vm_id={child_id}"),
            }),
        );
        let child = PublicVmRecord::from(child);
        Ok::<_, OrchError>((
            StatusCode::CREATED,
            Json(ForkVmResponse {
                source_vm_id: source_id,
                vm: child.clone(),
                vms: vec![child],
                snapshot_id: None,
                metrics: Some(metrics),
            }),
        ))
    }
    .await;
    if result.is_err() {
        crate::egress_exits::forget_children(&state, &[child_id]);
    }
    if reserved {
        if let Err(error) = release_vm_quota(&state, &identity, child_id).await {
            tracing::warn!(vm = %child_id, tenant = %identity.tenant, %error,
                "failed to release fork quota reservation; TTL cleanup will retry implicitly");
        }
    }
    result.map_err(ApiError::from)
}

async fn authorize_vm_action(
    state: &AppState,
    owner: &Owner,
    vm_id: Uuid,
    identity: &ApiIdentity,
) -> Result<VmRecord, ApiError> {
    match owner {
        Owner::Local => {
            let vm = ops::get_local_view(state, vm_id)?;
            ensure_vm_access(identity, &vm)?;
            Ok(vm)
        }
        Owner::Remote(rpc) => {
            let peer = Arc::clone(&state.peer);
            let target = rpc.clone();
            let identity = identity.clone();
            let vm =
                tokio::task::spawn_blocking(move || peer.get_remote(&target, vm_id, &identity))
                    .await
                    .map_err(|e| OrchError::Internal(format!("join: {e}")))??;
            // Exec can wake even if the authorized VM hibernates after this lookup.
            cluster::ensure_peer_repair_policy(state, rpc).await?;
            Ok(vm)
        }
    }
}

/// Bound an exec budget. A synchronous exec must also fit inside the API
/// request deadline: past it the client receives a 504, but the handler and
/// its in-flight permit would otherwise keep running.
fn validate_exec_timeout(
    timeout_ms: u64,
    request_timeout_ms: Option<u64>,
) -> Result<(), OrchError> {
    if timeout_ms > MAX_EXEC_TIMEOUT_MS {
        return Err(OrchError::BadRequest(format!(
            "timeout_ms must not exceed {MAX_EXEC_TIMEOUT_MS}"
        )));
    }
    if let Some(limit) = request_timeout_ms.filter(|limit| timeout_ms > *limit) {
        return Err(OrchError::BadRequest(format!(
            "timeout_ms must not exceed the {limit} ms API request deadline; use /v1/execute_async for longer commands"
        )));
    }
    Ok(())
}

async fn execute_async(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Extension(admission): Extension<AsyncExecutionAdmission>,
    Json(req): Json<ExecuteRequest>,
) -> Result<(StatusCode, Json<ExecutionRecord>), ApiError> {
    state.config.api_keys.ensure_native_shell(&identity)?;
    // Tenant capacity first; VM and global capacity only once the caller is
    // authorised for the VM (see `execute_async_impl`).
    let tenant = admission.acquire_tenant(&identity.tenant)?;
    let result = execute_async_impl(state.clone(), identity, req, &admission, tenant).await;
    if result.is_ok() {
        state.metrics.inc_exec_total();
    }
    result
}

async fn execute_async_impl(
    state: AppState,
    identity: ApiIdentity,
    req: ExecuteRequest,
    admission: &AsyncExecutionAdmission,
    tenant: TenantAsyncPermit,
) -> Result<(StatusCode, Json<ExecutionRecord>), ApiError> {
    validate_exec_timeout(req.timeout_ms, None)?;
    // Locate the VM anywhere in the cluster; the exec runs on its owning node.
    // (Resolving here also validates existence for a clean 404.)
    let owner = ops::resolve_owner_for_activation(&state, req.vm_id, &identity).await?;
    let vm = authorize_vm_action(&state, &owner, req.vm_id, &identity).await?;
    let permit = admission.admit(tenant, req.vm_id)?;

    let now = Timestamp::now();
    let exec_id = Uuid::new_v4();
    let record = ExecutionRecord {
        id: exec_id,
        vm_id: req.vm_id,
        owner_key: Some(identity.tenant.clone()),
        vm_created_at: Some(vm.created_at),
        command: req.command.clone(),
        timeout_ms: req.timeout_ms,
        status: ExecutionStatus::Pending,
        exit_code: None,
        stdout: None,
        stderr: None,
        duration_ms: None,
        error: None,
        created_at: now,
        updated_at: now,
    };

    // Persist Pending before returning 202. In fleet mode this makes operation
    // polling stateless across API nodes; local SQLite remains a recovery cache.
    persist_exec(&state, &record, &identity).await?;

    let state2 = state.clone();
    let command = req.command;
    let timeout_ms = req.timeout_ms;
    let vm_id = req.vm_id;
    // A command's runtime timeout starts after the operation gate is acquired.
    // Bound the queue separately so one busy VM cannot retain work indefinitely.
    let gate_deadline =
        tokio::time::Instant::now() + Duration::from_millis(state.config.api_request_timeout_ms);

    tokio::spawn(async move {
        let _permit = permit;
        if let Err(error) =
            update_exec_status(&state2, &identity, exec_id, ExecutionStatus::Running, None).await
        {
            tracing::error!(execution = %exec_id, %error, "persist running execution state");
        }

        let result = match owner {
            Owner::Local => {
                ops::exec_local(
                    &state2,
                    &identity.tenant,
                    &vm,
                    command.clone(),
                    timeout_ms,
                    Some(gate_deadline),
                )
                .await
            }
            Owner::Remote(rpc) => {
                let peer = Arc::clone(&state2.peer);
                let cmd = command.clone();
                let identity = identity.clone();
                match tokio::task::spawn_blocking(move || {
                    peer.exec_remote(&rpc, vm_id, &cmd, timeout_ms, &identity)
                })
                .await
                {
                    Ok(r) => r,
                    Err(e) => Err(OrchError::Internal(format!("join: {e}"))),
                }
            }
        };

        match result {
            Ok((code, stdout, stderr, duration_ms)) => {
                let rec = ExecutionRecord {
                    id: exec_id,
                    vm_id,
                    owner_key: Some(identity.tenant.clone()),
                    vm_created_at: Some(vm.created_at),
                    command,
                    timeout_ms,
                    status: ExecutionStatus::Completed,
                    exit_code: Some(code),
                    stdout: Some(stdout),
                    stderr: Some(stderr),
                    duration_ms: Some(duration_ms),
                    error: None,
                    created_at: now,
                    updated_at: Timestamp::now(),
                };
                if let Err(error) = persist_exec(&state2, &rec, &identity).await {
                    tracing::error!(execution = %exec_id, %error, "persist completed execution state");
                }
                usage::meter_exec(
                    &state2,
                    &identity.api_key_id,
                    &identity.tenant,
                    vm_id,
                    duration_ms,
                );
                audit::record(
                    &state2,
                    &identity,
                    audit_action::EXEC,
                    Some(vm_id),
                    audit_outcome::OK,
                    None,
                );
            }
            Err(e) => {
                tracing::warn!(execution = %exec_id, vm = %vm_id, error = %e, "async exec failed");
                audit::record(
                    &state2,
                    &identity,
                    audit_action::EXEC,
                    Some(vm_id),
                    audit_outcome::ERROR,
                    Some(public_operation_error(&e)),
                );
                if let Err(persist_error) = update_exec_status(
                    &state2,
                    &identity,
                    exec_id,
                    ExecutionStatus::Failed,
                    Some(public_operation_error(&e)),
                )
                .await
                {
                    tracing::error!(execution = %exec_id, %persist_error,
                        "persist failed execution state");
                }
            }
        }
    });

    Ok((StatusCode::ACCEPTED, Json(record)))
}

/// Synchronous exec: run the command and return the completed record in one
/// request. The ComputeSDK-style path -- no client polling (the 15ms poll of
/// execute_async/get_execution dominates a concurrent burst's tail).
async fn execute(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Json(req): Json<ExecuteRequest>,
) -> Result<Json<ExecutionRecord>, ApiError> {
    state.config.api_keys.ensure_native_shell(&identity)?;
    let result = execute_impl(&state, &identity, req).await;
    if result.is_ok() {
        state.metrics.inc_exec_total();
    }
    result
}

async fn execute_impl(
    state: &AppState,
    identity: &ApiIdentity,
    req: ExecuteRequest,
) -> Result<Json<ExecutionRecord>, ApiError> {
    validate_exec_timeout(req.timeout_ms, Some(state.config.api_request_timeout_ms))?;
    let gate_deadline = ops::exec_gate_deadline(&state.config, req.timeout_ms);
    let owner = ops::resolve_owner_for_activation(state, req.vm_id, identity).await?;
    let vm = authorize_vm_action(state, &owner, req.vm_id, identity).await?;
    ensure_command_requested()?;
    let now = Timestamp::now();
    let exec_id = Uuid::new_v4();
    let vm_id = req.vm_id;
    let command = req.command.clone();
    let timeout_ms = req.timeout_ms;

    let result = match owner {
        Owner::Local => {
            ops::exec_local(
                state,
                &identity.tenant,
                &vm,
                command.clone(),
                timeout_ms,
                Some(gate_deadline),
            )
            .await
        }
        Owner::Remote(rpc) => {
            let peer = Arc::clone(&state.peer);
            let cmd = command.clone();
            let identity = identity.clone();
            match tokio::task::spawn_blocking(move || {
                peer.exec_remote(&rpc, vm_id, &cmd, timeout_ms, &identity)
            })
            .await
            {
                Ok(r) => r,
                Err(e) => Err(OrchError::Internal(format!("join: {e}"))),
            }
        }
    };

    let rec = match result {
        Ok((code, stdout, stderr, duration_ms)) => ExecutionRecord {
            id: exec_id,
            vm_id,
            owner_key: Some(identity.tenant.clone()),
            vm_created_at: Some(vm.created_at),
            command,
            timeout_ms,
            status: ExecutionStatus::Completed,
            exit_code: Some(code),
            stdout: Some(stdout),
            stderr: Some(stderr),
            duration_ms: Some(duration_ms),
            error: None,
            created_at: now,
            updated_at: Timestamp::now(),
        },
        // Precondition rejections (e.g. exec against a suspended VM) are API
        // errors, not execution outcomes: no command ran, so no record.
        Err(e @ OrchError::Conflict(_)) => return Err(e.into()),
        Err(e) => {
            // The record carries only the sanitized message; keep the cause
            // diagnosable server-side.
            tracing::warn!(execution = %exec_id, vm = %vm_id, error = %e, "exec failed");
            ExecutionRecord {
                id: exec_id,
                vm_id,
                owner_key: Some(identity.tenant.clone()),
                vm_created_at: Some(vm.created_at),
                command,
                timeout_ms,
                status: ExecutionStatus::Failed,
                exit_code: None,
                stdout: None,
                stderr: None,
                duration_ms: None,
                error: Some(public_operation_error(&e)),
                created_at: now,
                updated_at: Timestamp::now(),
            }
        }
    };
    if let Err(error) = persist_exec(state, &rec, identity).await {
        // A record with an exit the guest reported shows the command ran to
        // its end: answer with it rather than an error that invites a retry.
        // Any other record, a timeout included, keeps its error.
        if !guest_reported_exit(&rec) {
            return Err(error.into());
        }
        state.metrics.inc_execution_record_unsaved();
        tracing::error!(
            execution = %exec_id,
            vm = %vm_id,
            error = %error,
            "completed execution record not saved; returning its result"
        );
    }
    if matches!(rec.status, ExecutionStatus::Completed) {
        usage::meter_exec(
            state,
            &identity.api_key_id,
            &identity.tenant,
            vm_id,
            rec.duration_ms.unwrap_or(0),
        );
        audit::record(
            state,
            identity,
            audit_action::EXEC,
            Some(vm_id),
            audit_outcome::OK,
            None,
        );
    } else {
        audit::record(
            state,
            identity,
            audit_action::EXEC,
            Some(vm_id),
            audit_outcome::ERROR,
            rec.error.clone(),
        );
    }
    Ok(Json(rec))
}

/// Exit code the VMM answers for a command it stopped waiting for at its
/// timeout, with the output so far (vsock and serial exec alike). The guest
/// agent never reports it: an exit there is the command's status, 128 plus
/// the signal that ended it, or 127.
const HOST_TIMEOUT_EXIT_CODE: i32 = -1;

/// Whether `rec` carries an exit the guest itself reported.
fn guest_reported_exit(rec: &ExecutionRecord) -> bool {
    matches!(rec.status, ExecutionStatus::Completed)
        && rec
            .exit_code
            .is_some_and(|code| code != HOST_TIMEOUT_EXIT_CODE)
}

async fn get_execution(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<ExecutionRecord>, ApiError> {
    if let Some(fleet) = &state.fleet {
        let global = crate::cluster::fleet_lookup("fleet get_execution", fleet.get_execution(id))
            .await?
            .map_err(|error| crate::cluster::fleet_error("fleet execution lookup", error))?
            .ok_or_else(|| OrchError::NotFound(format!("execution {id} not found")))?;
        if !identity.is_admin() && global.owner_key != identity.tenant {
            return Err(OrchError::Forbidden("execution belongs to another tenant".into()).into());
        }
        reject_expired_execution(&state, &global.record)?;
        cache_execution(&state, &global.record);
        return Ok(Json(global.record));
    }
    let rec = if let Some(rec) = state
        .exec_cache
        .read()
        .ok()
        .and_then(|c| c.get(&id).cloned())
    {
        rec
    } else {
        let store = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock".into()))?;
        store.get_execution(id).map_err(store_err)?
    };
    reject_expired_execution(&state, &rec)?;
    // Execution ownership is immutable. A reused VM UUID must never transfer
    // access to an earlier tenant's captured output. Legacy unbound rows are
    // admin-only because their original owner cannot safely be reconstructed.
    if !identity.is_admin() && rec.owner_key.as_deref() != Some(identity.tenant.as_str()) {
        return Err(OrchError::Forbidden("execution belongs to another tenant".into()).into());
    }
    Ok(Json(rec))
}

async fn update_egress(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Json(body): Json<EgressUpdateRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rule_count = body.allowlist.len();
    let owner = cluster::resolve_owner(&state, id).await?;
    let local = matches!(owner, Owner::Local);
    let out = match owner {
        Owner::Local => {
            let vm = ops::get_local(&state, id)?;
            ensure_vm_access(&identity, &vm)?;
            let rules = ops::egress_local(&state, id, body.allowlist, body.allow_existing).await?;
            serde_json::json!({ "rules_applied": rules })
        }
        Owner::Remote(rpc) => {
            let peer = Arc::clone(&state.peer);
            let identity = identity.clone();
            tokio::task::spawn_blocking(move || peer.egress_remote(&rpc, id, &body, &identity))
                .await
                .map_err(|e| OrchError::Internal(format!("join: {e}")))??
        }
    };
    audit::record(
        &state,
        &identity,
        audit_action::UPDATE_EGRESS,
        Some(id),
        audit_outcome::OK,
        Some(format!("rules={rule_count}")),
    );
    if local {
        // If this fails the new policy stays in force: going back could
        // allow again what the caller has just forbidden.
        ops::sync_commits(&state).await?;
    }
    Ok(Json(out))
}

async fn get_egress_policy(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<EgressPolicyRecord>, ApiError> {
    Ok(Json(read_egress_policy(&state, &identity, id).await?))
}

/// Read using the source VM's durable owner after authorizing the caller.
/// Admin identities may differ from the source tenant; ordinary tenants may not.
async fn read_egress_policy(
    state: &AppState,
    identity: &ApiIdentity,
    id: Uuid,
) -> Result<EgressPolicyRecord, OrchError> {
    Ok(match cluster::resolve_owner(state, id).await? {
        Owner::Local => {
            let vm = ops::get_local_view(state, id)?;
            ensure_vm_access(identity, &vm)?;
            let owner = vm.owner_key.ok_or_else(|| {
                OrchError::BadRequest("admin-owned VM has no durable tenant policy".into())
            })?;
            ops::get_egress_policy_local(state, id, &owner)?
        }
        Owner::Remote(rpc) => {
            let peer = Arc::clone(&state.peer);
            let identity = identity.clone();
            tokio::task::spawn_blocking(move || peer.get_egress_policy_remote(&rpc, id, &identity))
                .await
                .map_err(|e| OrchError::Internal(format!("join: {e}")))??
        }
    })
}

async fn put_egress_policy(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Json(body): Json<PutEgressPolicyRequest>,
) -> Result<Json<EgressPolicyRecord>, ApiError> {
    let rule_count = body.allowlist.len();
    let owner = cluster::resolve_owner(&state, id).await?;
    let local = matches!(owner, Owner::Local);
    let policy = match owner {
        Owner::Local => {
            let vm = ops::get_local(&state, id)?;
            ensure_vm_access(&identity, &vm)?;
            let owner = vm.owner_key.ok_or_else(|| {
                OrchError::BadRequest("admin-owned VM has no durable tenant policy".into())
            })?;
            ops::put_egress_policy_local(
                &state,
                id,
                &owner,
                body.expected_revision,
                body.allowlist,
                body.allow_existing,
            )
            .await?
        }
        Owner::Remote(rpc) => {
            let peer = Arc::clone(&state.peer);
            let identity = identity.clone();
            tokio::task::spawn_blocking(move || {
                peer.put_egress_policy_remote(&rpc, id, &body, &identity)
            })
            .await
            .map_err(|e| OrchError::Internal(format!("join: {e}")))??
        }
    };
    audit::record(
        &state,
        &identity,
        audit_action::UPDATE_EGRESS,
        Some(id),
        audit_outcome::OK,
        Some(format!("rules={rule_count};revision={}", policy.revision)),
    );
    if local {
        ops::sync_commits(&state).await?;
    }
    Ok(Json(policy))
}

async fn create_branch(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Json(request): Json<CreateBranchRequest>,
) -> Result<(StatusCode, Json<BranchRecord>), ApiError> {
    request.validate()?;
    let branch_id = request.branch_id.unwrap_or_else(Uuid::new_v4);
    let now = Timestamp::now();
    let proposed = BranchRecord {
        branch_id,
        owner_key: identity.tenant.clone(),
        name: request.name,
        head_artifact_id: request.head_artifact_id,
        source_vm_id: request.source_vm_id,
        source_branch_id: request.source_branch_id,
        revision: 1,
        created_at: now,
        updated_at: now,
    };
    let (status, branch) = if let Some(fleet) = state.fleet.as_ref() {
        ensure_artifact_replication_ready(&state, &identity, proposed.head_artifact_id).await?;
        let existed = match crate::cluster::fleet_lookup(
            "fleet get_branch",
            fleet.get_branch(&identity.tenant, branch_id),
        )
        .await?
        {
            Ok(_) => true,
            Err(tarit_fleet::FleetError::NotFound) => false,
            Err(error) => return Err(branch_fleet_err(error).into()),
        };
        let branch = fleet
            .insert_branch(&proposed)
            .await
            .map_err(branch_fleet_err)?;
        (
            if existed {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            },
            branch,
        )
    } else {
        let store = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
        let existing = store.get_branch(&identity.tenant, branch_id).ok();
        store.insert_branch(&proposed).map_err(store_err)?;
        let branch = store
            .get_branch(&identity.tenant, branch_id)
            .map_err(store_err)?;
        (
            if existing.is_some() {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            },
            branch,
        )
    };
    audit::record(
        &state,
        &identity,
        audit_action::CREATE_BRANCH,
        None,
        audit_outcome::OK,
        Some(format!("branch_id={branch_id}")),
    );
    Ok((status, Json(branch)))
}

pub(crate) async fn ensure_artifact_replication_ready(
    state: &AppState,
    identity: &ApiIdentity,
    artifact_id: Uuid,
) -> Result<(), OrchError> {
    let Some(fleet) = state.fleet.as_ref() else {
        return Ok(());
    };
    let artifact = crate::cluster::fleet_lookup(
        "fleet get_artifact",
        fleet.get_artifact(&identity.tenant, artifact_id),
    )
    .await?
    .map_err(branch_fleet_err)?;
    if artifact.status == tarit_types::ArtifactStatus::Available
        && artifact.replication_state == tarit_types::ArtifactReplicationState::Ready
    {
        return Ok(());
    }
    let candidates = cluster::place_candidates(state, 1, 1).await;
    let mut failures = Vec::new();
    let tenant = identity.tenant.clone();
    for candidate in candidates {
        let peer = Arc::clone(&state.peer);
        let request_identity = identity.clone();
        let attempt = candidate.clone();
        let result = tokio::task::spawn_blocking(move || {
            peer.localize_artifact_remote(&attempt, artifact_id, &request_identity)
        })
        .await
        .map_err(|error| OrchError::Internal(format!("artifact localization join: {error}")))?;
        match result {
            Ok(()) => {
                let refreshed = crate::cluster::fleet_lookup(
                    "fleet get_artifact",
                    fleet.get_artifact(&tenant, artifact_id),
                )
                .await?
                .map_err(branch_fleet_err)?;
                if refreshed.status == tarit_types::ArtifactStatus::Available
                    && refreshed.replication_state == tarit_types::ArtifactReplicationState::Ready
                {
                    return Ok(());
                }
            }
            Err(error) => failures.push(format!("{}: {error}", candidate.host_id)),
        }
    }
    tracing::warn!(
        artifact = %artifact_id,
        attempted = failures.len(),
        "artifact did not satisfy replication policy: {}",
        failures.join("; ")
    );
    Err(OrchError::Unavailable(
        "artifact has not satisfied the configured replication policy".into(),
    ))
}

async fn list_branches(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
) -> Result<Json<Vec<BranchRecord>>, ApiError> {
    let branches = if let Some(fleet) = state.fleet.as_ref() {
        crate::cluster::fleet_lookup("fleet list_branches", fleet.list_branches(&identity.tenant))
            .await?
            .map_err(branch_fleet_err)?
    } else {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .list_branches(&identity.tenant)
            .map_err(store_err)?
    };
    Ok(Json(branches))
}

async fn get_branch(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<BranchRecord>, ApiError> {
    let branch = if let Some(fleet) = state.fleet.as_ref() {
        crate::cluster::fleet_lookup("fleet get_branch", fleet.get_branch(&identity.tenant, id))
            .await?
            .map_err(branch_fleet_err)?
    } else {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .get_branch(&identity.tenant, id)
            .map_err(store_err)?
    };
    Ok(Json(branch))
}

async fn update_branch_head(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Json(request): Json<UpdateBranchHeadRequest>,
) -> Result<Json<BranchRecord>, ApiError> {
    if request.expected_revision == 0 {
        return Err(OrchError::BadRequest("expected_revision must be positive".into()).into());
    }
    let branch = if let Some(fleet) = state.fleet.as_ref() {
        fleet
            .update_branch_head(
                &identity.tenant,
                id,
                request.expected_revision,
                request.head_artifact_id,
                Timestamp::now(),
            )
            .await
            .map_err(branch_fleet_err)?
    } else {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .update_branch_head(
                &identity.tenant,
                id,
                request.expected_revision,
                request.head_artifact_id,
                Timestamp::now(),
            )
            .map_err(store_err)?
    };
    audit::record(
        &state,
        &identity,
        audit_action::UPDATE_BRANCH,
        None,
        audit_outcome::OK,
        Some(format!("branch_id={id};revision={}", branch.revision)),
    );
    Ok(Json(branch))
}

/// A tenant's snapshot as the public API shows it: an opaque handle plus the
/// shape it restores to. Host placement and storage paths stay private.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PublicSnapshot {
    snapshot_id: Uuid,
    source_vm_id: Uuid,
    created_at: tarit_types::Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vcpus: Option<u8>,
    /// The snapshot its VM descended from when this one was taken, if that
    /// snapshot (or an ancestor of it) still exists on the same node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_snapshot_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    /// Space the files take on disk. `size_bytes` is their length.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allocated_bytes: Option<u64>,
}

impl From<ops::SnapshotNode> for PublicSnapshot {
    fn from(node: ops::SnapshotNode) -> Self {
        Self {
            snapshot_id: node.snapshot.snapshot_id,
            source_vm_id: node.snapshot.vm_id,
            created_at: node.snapshot.created_at,
            size_bytes: node.snapshot.size_bytes,
            memory_mib: node.snapshot.memory_mib,
            vcpus: node.snapshot.vcpus,
            parent_snapshot_id: node.parent_snapshot_id,
            name: node.name,
            allocated_bytes: node.snapshot.allocated_bytes,
        }
    }
}

/// The caller tenant's snapshots on this node. Snapshot listing is scoped to
/// the caller's own tenant for every role, admin included (owner decision,
/// 2026-11-13): snapshots are private tenant data.
pub(crate) fn public_snapshots_local(
    state: &AppState,
    identity: &ApiIdentity,
) -> Result<Vec<PublicSnapshot>, OrchError> {
    Ok(
        ops::snapshot_tree_local(state, Some(identity.tenant.as_str()))?
            .into_iter()
            .map(PublicSnapshot::from)
            .collect(),
    )
}

/// Response header on `GET /v1/snapshots` that marks a partial list: the
/// number of nodes holding some of the caller's snapshots that could not be
/// asked. Absent when the list is complete. Node ids stay private, like every
/// other host placement detail; the server log names them.
pub(crate) const UNAVAILABLE_HOSTS_HEADER: &str = "x-tarit-unavailable-hosts";

/// The caller tenant's snapshots across the fleet, oldest first, plus how
/// many nodes holding some of them could not answer. A node that is down,
/// stale, unregistered or too old to serve the route does not hide the
/// snapshots every other node returns.
pub(crate) async fn list_tenant_snapshots(
    state: &AppState,
    identity: &ApiIdentity,
) -> Result<(Vec<PublicSnapshot>, usize), OrchError> {
    let mut snapshots = public_snapshots_local(state, identity)?;
    let mut unavailable_hosts = 0;
    if let Some(fleet) = state.fleet.as_ref() {
        use futures_util::{stream, StreamExt};
        let hosts = crate::cluster::fleet_lookup(
            "fleet snapshot_hosts",
            fleet.snapshot_hosts(&identity.tenant),
        )
        .await?
        .map_err(|error| cluster::fleet_error("fleet snapshot hosts", error))?;
        let results = stream::iter(
            hosts
                .into_iter()
                .filter(|host| host != &state.config.host_id),
        )
        .map(|host| {
            let identity = identity.clone();
            async move {
                let result = async {
                    let target = cluster::peer_rpc(state, &host).await?.ok_or_else(|| {
                        OrchError::Unavailable("snapshot peer is not configured".into())
                    })?;
                    let peer = Arc::clone(&state.peer);
                    tokio::task::spawn_blocking(move || {
                        peer.list_snapshots_remote(&target, &identity)
                    })
                    .await
                    .map_err(|error| OrchError::Internal(format!("join: {error}")))?
                }
                .await;
                (host, result)
            }
        })
        .buffer_unordered(4)
        .collect::<Vec<_>>()
        .await;
        for (host, result) in results {
            match result {
                Ok(remote) => snapshots.extend(remote),
                Err(error) => {
                    unavailable_hosts += 1;
                    tracing::warn!(
                        host = %host,
                        tenant = %identity.tenant,
                        %error,
                        "snapshot list is partial: a node holding the tenant's snapshots did not answer"
                    );
                }
            }
        }
    }
    snapshots.sort_by_key(|snapshot| (snapshot.created_at, snapshot.snapshot_id));
    let mut seen = std::collections::HashSet::new();
    snapshots.retain(|snapshot| seen.insert(snapshot.snapshot_id));
    Ok((snapshots, unavailable_hosts))
}

async fn list_snapshots(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
) -> Result<Response, ApiError> {
    let (snapshots, unavailable_hosts) = list_tenant_snapshots(&state, &identity).await?;
    let mut response = Json(snapshots).into_response();
    if unavailable_hosts > 0 {
        response.headers_mut().insert(
            UNAVAILABLE_HOSTS_HEADER,
            HeaderValue::from(unavailable_hosts),
        );
    }
    Ok(response)
}

/// Delete a snapshot nothing still needs. Refused with 409 while a branch,
/// hibernated VM, or fork depends on it.
async fn delete_snapshot(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    // Scoped to the caller's own tenant for every role, admin included
    // (owner decision, 2026-11-13).
    let (host_id, _) = resolve_snapshot_locator_for(&state, &identity.tenant, id).await?;
    if host_id == state.config.host_id {
        ops::delete_snapshot_local(&state, Some(identity.tenant.as_str()), id).await?;
    } else {
        let target = cluster::peer_rpc(&state, &host_id)
            .await?
            .ok_or_else(|| OrchError::Unavailable("snapshot peer is not configured".into()))?;
        let peer = Arc::clone(&state.peer);
        let caller = identity.clone();
        tokio::task::spawn_blocking(move || peer.delete_snapshot_remote(&target, id, &caller))
            .await
            .map_err(|error| OrchError::Internal(format!("join: {error}")))??;
    }
    audit::record(
        &state,
        &identity,
        audit_action::DELETE_SNAPSHOT,
        None,
        audit_outcome::OK,
        Some(format!("snapshot_id={id}")),
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_branch(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    if let Some(fleet) = state.fleet.as_ref() {
        fleet
            .delete_branch(&identity.tenant, id)
            .await
            .map_err(branch_fleet_err)?;
    } else {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .delete_branch(&identity.tenant, id)
            .map_err(store_err)?;
    }
    audit::record(
        &state,
        &identity,
        audit_action::DELETE_BRANCH,
        None,
        audit_outcome::OK,
        Some(format!("branch_id={id}")),
    );
    ops::sync_commits(&state).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn restore_branch(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(branch_id): Path<Uuid>,
    Json(request): Json<RestoreBranchRequest>,
) -> Result<(StatusCode, Json<PublicVmRecord>), ApiError> {
    let (branch, artifact) = if let Some(fleet) = state.fleet.as_ref() {
        let branch = crate::cluster::fleet_lookup(
            "fleet get_branch",
            fleet.get_branch(&identity.tenant, branch_id),
        )
        .await?
        .map_err(branch_fleet_err)?;
        let artifact = crate::cluster::fleet_lookup(
            "fleet get_artifact",
            fleet.get_artifact(&identity.tenant, branch.head_artifact_id),
        )
        .await?
        .map_err(branch_fleet_err)?;
        (branch, artifact)
    } else {
        let store = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
        let branch = store
            .get_branch(&identity.tenant, branch_id)
            .map_err(store_err)?;
        let artifact = store
            .get_artifact(&identity.tenant, branch.head_artifact_id)
            .map_err(store_err)?;
        (branch, artifact)
    };
    if artifact.status != tarit_types::ArtifactStatus::Available {
        return Err(OrchError::Unavailable("branch head artifact is unavailable".into()).into());
    }
    let child_id = request.id.unwrap_or_else(Uuid::new_v4);
    match cluster::resolve_owner(&state, child_id).await {
        Ok(_) => return Err(OrchError::Conflict(format!("vm {child_id} already exists")).into()),
        Err(OrchError::NotFound(_)) => {}
        Err(error) => return Err(error.into()),
    }
    let reserved = reserve_vm_quota(&state, &identity, child_id).await?;
    let result = async {
        let snapshot_path =
            ops::localize_branch_artifact(&state, &artifact, &identity, false).await?;
        crate::egress_exits::start_on_default(&state, child_id)?;
        let child = ops::restore_local_from_surviving_artifact(
            &state,
            &snapshot_path,
            Some(child_id),
            Some(identity.tenant.clone()),
            Some(identity.api_key_id.clone()),
        )
        .await?;
        audit::record(
            &state,
            &identity,
            audit_action::RESTORE,
            Some(child_id),
            audit_outcome::OK,
            Some(format!(
                "branch_id={branch_id};head_artifact_id={}",
                branch.head_artifact_id
            )),
        );
        Ok::<_, OrchError>((StatusCode::CREATED, Json(PublicVmRecord::from(child))))
    }
    .await;
    if reserved {
        if let Err(error) = release_vm_quota(&state, &identity, child_id).await {
            tracing::warn!(vm = %child_id, tenant = %identity.tenant, %error,
                "failed to release branch-restore quota reservation; TTL cleanup will retry");
        }
    }
    result.map_err(ApiError::from)
}

fn branch_fleet_err(error: tarit_fleet::FleetError) -> OrchError {
    match error {
        tarit_fleet::FleetError::NotFound => {
            OrchError::NotFound("branch or artifact not found".into())
        }
        tarit_fleet::FleetError::Conflict(message) => OrchError::Conflict(message),
        error => cluster::fleet_error("branch store", error),
    }
}

/// Cluster-wide capacity + health view. Serves as both an observability
/// endpoint and the signal an autoscaler consumes to decide scale-out/in.
async fn cluster_status(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&identity)?;
    let (now, hosts) = if let Some(fleet) = &state.fleet {
        crate::cluster::fleet_lookup("fleet list_hosts_with_clock", fleet.list_hosts_with_clock())
            .await?
            .map_err(|e| crate::cluster::fleet_error("fleet list_hosts", e))?
    } else {
        let store = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock".into()))?;
        (Timestamp::now(), store.list_hosts().map_err(store_err)?)
    };

    let mut healthy_nodes = 0usize;
    let mut free_vcpus = 0u64;
    let mut free_mem = 0u64;
    let nodes: Vec<_> = hosts
        .iter()
        .map(|h| {
            let fresh = tarit_fleet::host_heartbeat_is_fresh(h.last_heartbeat, now);
            let up = h.healthy && fresh;
            if up {
                healthy_nodes += 1;
                free_vcpus += h.free_vcpus;
                free_mem += h.free_memory_mib;
            }

            serde_json::json!({
                "host_id": h.host_id,
                "rpc_addr": h.rpc_addr,
                "sandbox_count": h.sandbox_count,
                "free_vcpus": h.free_vcpus,
                "free_memory_mib": h.free_memory_mib,
                "up": up,
                "last_heartbeat": h.last_heartbeat,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "this_host": state.config.host_id,
        "clustered": state.fleet.is_some(),
        "total_nodes": hosts.len(),
        "healthy_nodes": healthy_nodes,
        "cluster_free_vcpus": free_vcpus,
        "cluster_free_memory_mib": free_mem,
        "disk_pressure": state.supervisor.disk_pressure_snapshot(),
        "nodes": nodes,
    })))
}

async fn warm_pool_status(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&identity)?;
    let learned = state.supervisor.learned_classes_snapshot();
    let classes = state
        .config
        .warm_pool
        .classes
        .iter()
        .map(|class| (class, false))
        .chain(learned.iter().map(|class| (class, true)))
        .map(|(class, learned)| {
            let spawn = VmSpawnConfig::from_warm_class(&state.config, class);
            let depth = state.supervisor.warm_count(&spawn);
            serde_json::json!({
                "learned": learned,
                "vcpus": class.vcpus,
                "memory_mib": class.memory_mib,
                "hard_floor": class.hard_floor,
                "low_watermark": class.low_watermark,
                "target": class.target,
                "high_watermark": class.high_watermark,
                "restore": class.restore,
                "rootfs": class.rootfs.as_ref().map(|path| path.display().to_string()),
                "image": class.image,
                "egress": class.egress,
                "require_post_fork_hook": class.require_post_fork_hook,
                "handover": class.handover,
                "kernel": spawn.kernel_path,
                "cmdline": spawn.cmdline,
                "read_only": spawn.read_only,
                "depth": depth,
                "refill_needed": class.refill_needed(depth),
            })
        })
        .collect::<Vec<_>>();
    let disk_pressure = state.supervisor.disk_pressure_snapshot();
    Ok(Json(serde_json::json!({
        "enabled": state.config.warm_pool.enabled,
        "cpu_overcommit": state.config.warm_pool.cpu_overcommit,
        "replenish_concurrency": state.config.warm_pool.replenish_concurrency,
        "total_target": state.config.warm_pool.total_target()
            + learned.iter().map(|class| class.target).sum::<usize>(),
        "learn": {
            "max_classes": state.config.warm_pool.learn.max_classes,
            "target": state.config.warm_pool.learn.target,
            "idle_secs": state.config.warm_pool.learn.idle.as_secs(),
        },
        "disk_pressure": {
            "active": disk_pressure.pressured,
            "used_bytes": disk_pressure.used_bytes,
            "used_inodes": disk_pressure.used_inodes,
            "reserved_bytes": disk_pressure.reserved_bytes,
            "reserved_inodes": disk_pressure.reserved_inodes,
            "roots": disk_pressure.roots,
            "last_removed_files": disk_pressure.last_removed_files,
            "last_removed_jails": disk_pressure.last_removed_jails,
        },
        "classes": classes,
    })))
}

#[derive(serde::Deserialize)]
struct UsageQuery {
    from: Option<tarit_types::Timestamp>,
    to: Option<tarit_types::Timestamp>,
    api_key_id: Option<String>,
    /// `vm` for one row per VM; `key`, the default, for one per API key.
    group_by: Option<String>,
    /// One VM's usage; implies `group_by=vm`.
    vm_id: Option<Uuid>,
}

/// Aggregated usage stats per API key, read from the primary store (or the
/// local outbox on a host without one). Admins see every key (optionally
/// filtered by `api_key_id`); a non-admin key sees only its own. This is raw metering, not billing; a layer above interprets it.
async fn usage_stats(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Query(q): Query<UsageQuery>,
) -> Result<Json<Vec<UsageSummary>>, ApiError> {
    let to = q.to.unwrap_or_else(Timestamp::now);
    let from = q
        .from
        .unwrap_or_else(|| to - time::SignedDuration::days(30));
    let key_filter = if identity.is_admin() {
        q.api_key_id.as_deref()
    } else {
        Some(identity.api_key_id.as_str())
    };
    let per_vm = match q.group_by.as_deref() {
        None | Some("key") => q.vm_id.is_some(),
        Some("vm") => true,
        Some(other) => {
            return Err(
                OrchError::BadRequest(format!("group_by must be key or vm, not {other:?}")).into(),
            )
        }
    };
    let filter = tarit_types::UsageFilter {
        api_key_id: key_filter,
        vm_id: q.vm_id,
        per_vm,
    };
    let out = match state.fleet.as_ref() {
        Some(fleet) => crate::cluster::fleet_lookup(
            "fleet usage_summary",
            fleet.usage_summary(filter, from, to),
        )
        .await?
        .map_err(|e| cluster::fleet_error("usage summary", e))?,
        // A single host without a fleet store keeps its events in the local
        // outbox, which is then the source of truth.
        None => state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .local_usage_summary(filter, from, to)
            .map_err(|e| OrchError::Internal(format!("usage summary: {e}")))?,
    };
    Ok(Json(out))
}

#[derive(serde::Deserialize)]
struct AuditQuery {
    api_key_id: Option<String>,
    vm_id: Option<Uuid>,
    limit: Option<i64>,
}

/// Recent audit trail from the primary store (or the local outbox on a host
/// without one), newest first. Admins see every
/// key; a non-admin key sees only its own actions.
async fn audit_log(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Vec<AuditEvent>>, ApiError> {
    let key_filter = if identity.is_admin() {
        q.api_key_id.as_deref()
    } else {
        Some(identity.api_key_id.as_str())
    };
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let out = match state.fleet.as_ref() {
        Some(fleet) => crate::cluster::fleet_lookup(
            "fleet list_audit",
            fleet.list_audit(key_filter, q.vm_id, limit),
        )
        .await?
        .map_err(|e| cluster::fleet_error("audit list", e))?,
        None => state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .list_local_audit(key_filter, q.vm_id, limit)
            .map_err(|e| OrchError::Internal(format!("audit list: {e}")))?,
    };
    Ok(Json(out))
}

pub(crate) fn store_err(e: tarit_store::StoreError) -> OrchError {
    match e {
        tarit_store::StoreError::NotFound => OrchError::NotFound("record not found".into()),
        tarit_store::StoreError::Conflict(message) => OrchError::Conflict(message),
        tarit_store::StoreError::ShareCollision(message) => OrchError::ShareCollision(message),
        tarit_store::StoreError::ShareTargetChanged => OrchError::ShareTargetChanged,
        tarit_store::StoreError::Sqlite(e) => OrchError::Internal(e.to_string()),
    }
}

// Bound both tiny-record overhead and retained output. Oversized records remain
// available from SQLite without consuming the in-memory polling cache.
const EXECUTION_CACHE_MAX_ENTRIES: usize = 1_024;
const EXECUTION_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;

fn execution_cache_bytes(record: &ExecutionRecord) -> usize {
    std::mem::size_of::<ExecutionRecord>()
        .saturating_add(record.command.len())
        .saturating_add(record.owner_key.as_ref().map_or(0, String::len))
        .saturating_add(record.stdout.as_ref().map_or(0, String::len))
        .saturating_add(record.stderr.as_ref().map_or(0, String::len))
        .saturating_add(record.error.as_ref().map_or(0, String::len))
}

fn reject_expired_execution(state: &AppState, record: &ExecutionRecord) -> Result<(), OrchError> {
    if usage::execution_retention_cutoff(state.config.execution_retention_hours, Timestamp::now())
        .is_some_and(|cutoff| record.is_expired(cutoff))
    {
        if let Ok(mut cache) = state.exec_cache.write() {
            cache.remove(&record.id);
        }
        return Err(OrchError::NotFound(format!(
            "execution {} not found",
            record.id
        )));
    }
    Ok(())
}

fn cache_execution(state: &AppState, record: &ExecutionRecord) {
    if reject_expired_execution(state, record).is_err() {
        return;
    }
    let Ok(mut cache) = state.exec_cache.write() else {
        return;
    };
    cache_execution_with_limits(
        &mut cache,
        record,
        EXECUTION_CACHE_MAX_ENTRIES,
        EXECUTION_CACHE_MAX_BYTES,
    );
}

fn cache_execution_with_limits(
    cache: &mut HashMap<Uuid, ExecutionRecord>,
    record: &ExecutionRecord,
    max_entries: usize,
    max_bytes: usize,
) {
    cache.remove(&record.id);
    let bytes = execution_cache_bytes(record);
    if max_entries == 0 || bytes > max_bytes {
        return;
    }
    let mut current_bytes = cache.values().map(execution_cache_bytes).sum::<usize>();
    while cache.len() >= max_entries || current_bytes.saturating_add(bytes) > max_bytes {
        let Some(oldest) = cache
            .values()
            .min_by_key(|record| record.updated_at)
            .map(|record| record.id)
        else {
            break;
        };
        if let Some(evicted) = cache.remove(&oldest) {
            current_bytes = current_bytes.saturating_sub(execution_cache_bytes(&evicted));
        }
    }
    cache.insert(record.id, record.clone());
}

/// Acknowledge global and local durable stores before publishing a cache entry.
async fn persist_exec(
    state: &AppState,
    rec: &ExecutionRecord,
    identity: &ApiIdentity,
) -> Result<(), OrchError> {
    // PostgreSQL timestamps have microsecond precision. Keep this immutable
    // binding identical in SQLite/cache even after polling rehydrates from PG.
    let mut normalized = rec.clone();
    normalized.vm_created_at = normalized
        .vm_created_at
        .map(Timestamp::to_microsecond_precision);
    let rec = &normalized;
    #[cfg(test)]
    if crate::ops::take_lifecycle_fault(state, LifecycleFault::ExecutionRecord) {
        return Err(cluster::fleet_error(
            "persist global execution state",
            cluster::refused_fleet_error().await,
        ));
    }
    // Execution records are polled through any node, so the global write is
    // part of the request. `execute_async` writes before dispatch, so without
    // the fleet store it answers 503 and runs nothing; `/v1/execute` writes
    // after, and still returns a completed command's result if this fails.
    if let Some(fleet) = &state.fleet {
        const CONTEXT: &str = "persist global execution state";
        cluster::fleet_lookup(
            CONTEXT,
            fleet.upsert_execution(
                rec,
                &identity.tenant,
                &identity.api_key_id,
                &state.config.host_id,
            ),
        )
        .await?
        .map_err(|error| cluster::fleet_error(CONTEXT, error))?;
    }
    // A bounded cache may evict even an in-flight record. Acknowledge SQLite
    // before publishing it so polling and later status updates can always fall
    // back to durable storage. Keep database waits off the async executor.
    let store = Arc::clone(&state.store);
    let durable = rec.clone();
    tokio::task::spawn_blocking(move || {
        store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .insert_execution(&durable)
            .map_err(store_err)
    })
    .await
    .map_err(|error| OrchError::Internal(format!("persist execution join: {error}")))??;
    cache_execution(state, rec);
    Ok(())
}

async fn update_exec_status(
    state: &AppState,
    identity: &ApiIdentity,
    id: Uuid,
    status: ExecutionStatus,
    error: Option<String>,
) -> Result<(), OrchError> {
    let mut rec = match state
        .exec_cache
        .read()
        .ok()
        .and_then(|c| c.get(&id).cloned())
    {
        Some(r) => r,
        None => {
            let store = state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock".into()))?;
            store.get_execution(id).map_err(store_err)?
        }
    };
    rec.status = status;
    rec.error = error;
    rec.updated_at = Timestamp::now();
    persist_exec(state, &rec, identity).await
}

#[cfg(test)]
pub(crate) mod tests {
    mod backing;

    use super::*;
    use crate::config::{ApiIdentity, ApiKeyRegistry, ApiRole, AutoscaleConfig, WarmPoolConfig};
    use crate::metrics::Metrics;
    use crate::peer::PeerClient;
    use crate::pty::PtyRegistry;
    use crate::scheduler::Scheduler;
    use crate::supervisor::VmmSupervisor;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc, Condvar, Mutex, RwLock,
    };
    use std::time::Duration;
    use tarit_store::Store;
    use tower::ServiceExt;

    pub(crate) static API_POSTGRES_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn a_fleet_outage_answer_says_when_to_retry() {
        let outage = cluster::fleet_error(
            "fleet get_vm_host",
            test_runtime().block_on(cluster::refused_fleet_error()),
        );
        let response = ApiError::from(outage).into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response.headers().get(header::RETRY_AFTER).unwrap(),
            &cluster::FLEET_OUTAGE_RETRY_AFTER_SECS.to_string()
        );

        // Another 503 makes no promise about when it ends.
        let response = ApiError::from(OrchError::Unavailable(
            "owner host node-b is not registered".into(),
        ))
        .into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(response.headers().get(header::RETRY_AFTER).is_none());

        let response = ApiError::from(OrchError::Overloaded {
            message: "busy".into(),
            retry_after_secs: 2,
        })
        .into_response();
        assert_eq!(response.headers().get(header::RETRY_AFTER).unwrap(), "2");
    }

    #[test]
    fn a_branch_store_outage_is_503_and_rejections_keep_their_status() {
        let outage = branch_fleet_err(test_runtime().block_on(cluster::refused_fleet_error()));
        assert_eq!(outage.http_status(), 503, "{outage}");
        assert!(cluster::is_fleet_outage(&outage), "{outage}");
        assert_eq!(
            branch_fleet_err(tarit_fleet::FleetError::NotFound).http_status(),
            404
        );
        assert_eq!(
            branch_fleet_err(tarit_fleet::FleetError::Conflict("moved".into())).http_status(),
            409
        );
        assert_eq!(
            branch_fleet_err(tarit_fleet::FleetError::Config("bad".into())).http_status(),
            500
        );
    }

    #[test]
    fn a_volume_store_outage_is_503_and_rejections_keep_their_status() {
        let outage = volume_fleet_err(test_runtime().block_on(cluster::refused_fleet_error()));
        assert_eq!(outage.http_status(), 503, "{outage}");
        assert!(cluster::is_fleet_outage(&outage), "{outage}");
        assert_eq!(
            volume_fleet_err(tarit_fleet::FleetError::NotFound).http_status(),
            404
        );
        assert_eq!(
            volume_fleet_err(tarit_fleet::FleetError::Conflict("busy".into())).http_status(),
            409
        );
    }

    #[test]
    fn admin_can_read_egress_policy_across_tenants() {
        let state = test_state();
        let source = Uuid::new_v4();
        insert_vm(&state, source, "tenant-b", VmStatus::Running);
        let admin = state.config.api_keys.resolve("admin-key").unwrap();
        let other = state.config.api_keys.resolve("tenant-a-key").unwrap();
        test_runtime().block_on(async {
            let expected = state
                .store
                .lock()
                .unwrap()
                .update_egress_policy(
                    "tenant-b",
                    source,
                    1,
                    &["example.com".into()],
                    true,
                    Timestamp::now(),
                )
                .unwrap();
            let actual = read_egress_policy(&state, &admin, source).await.unwrap();
            assert_eq!(actual, expected);
            assert_eq!(actual.owner_key, "tenant-b");
            assert!(matches!(
                read_egress_policy(&state, &other, source).await,
                Err(OrchError::Forbidden(_))
            ));
        });
    }

    pub(crate) fn snapshot_fixture(
        state: &AppState,
        owner: &str,
        managed: bool,
    ) -> tarit_store::SnapshotRecord {
        let id = Uuid::new_v4();
        let snapshot = tarit_store::SnapshotRecord {
            snapshot_id: id,
            path: state
                .config
                .socket_dir
                .join("snapshots")
                .join(format!("bundle-{id}.ram"))
                .display()
                .to_string(),
            overlay_path: None,
            host_id: state.config.host_id.clone(),
            owner_key: Some(owner.into()),
            api_key_id: None,
            vm_id: Uuid::new_v4(),
            ephemeral_owner_vm_id: managed.then(Uuid::new_v4),
            memory_mib: Some(256),
            vcpus: Some(1),
            kernel_path: None,
            rootfs_path: None,
            rootfs_read_only: None,
            cmdline: None,
            content_digest: None,
            size_bytes: Some(3),
            allocated_bytes: None,
            created_at: Timestamp::now(),
        };
        state
            .store
            .lock()
            .unwrap()
            .insert_snapshot(&snapshot)
            .unwrap();
        snapshot
    }

    pub(crate) async fn snapshot_error_response(error: ApiError) -> (StatusCode, String) {
        let response = error.into_response();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    /// Stands in front of a real owner's peer router. With `detach` set it
    /// answers a multi-fork at once with 502 and passes it on to the owner
    /// only when `go` is notified: a connection lost after the owner accepted
    /// the request.
    #[derive(Default)]
    struct OwnerDoor {
        detach: std::sync::atomic::AtomicBool,
        go: tokio::sync::Notify,
        detached: Mutex<Option<tokio::task::JoinHandle<Response>>>,
    }

    /// One tenant whose running VM is on `owner`, a worker the caller reaches
    /// through `front`. Both workers share the fleet and its quota table, and
    /// have the same API keys: `<tenant>-key-<n>` with VM limit n, n = 1..=4.
    /// The front also has `<tenant>-key-5`, which the owner does not.
    struct ForwardedForkFleet {
        front: AppState,
        owner: AppState,
        fleet: Arc<tarit_fleet::PostgresFleet>,
        tenant: String,
        source: VmRecord,
        foreign: VmRecord,
        target: cluster::PeerTarget,
        door: Arc<OwnerDoor>,
        hosts: Vec<tarit_store::HostRecord>,
        server: tokio::task::JoinHandle<()>,
    }

    const VOLUME_ATTACHMENTS_TABLE: &str = "fleet_vm_volume_attachments";

    impl ForwardedForkFleet {
        /// The two workers. Built outside the test's runtime, which must not
        /// drop the peer HTTP client; the test keeps them until it ends.
        fn states() -> (AppState, AppState) {
            let tenant = format!("fq-{}", Uuid::new_v4().simple());
            let other = format!("{tenant}-other");
            let keys = |limits: std::ops::RangeInclusive<usize>| {
                let mut entries: Vec<_> = limits
                    .map(|n| {
                        (
                            format!("{tenant}-key-{n}"),
                            tenant.clone(),
                            ApiRole::User,
                            n,
                        )
                    })
                    .collect();
                entries.push((format!("{other}-key"), other.clone(), ApiRole::User, 4));
                ApiKeyRegistry::from_plaintext_entries(entries).unwrap()
            };
            let mut front = test_state();
            front.config.host_id = format!("fq-front-{}", Uuid::new_v4());
            front.config.host_session_id = Uuid::new_v4();
            front.config.api_keys = keys(1..=5);
            front.peer = Arc::new(
                PeerClient::new_for_host(
                    "peer-secret".into(),
                    true,
                    front.config.host_id.clone(),
                    front.config.host_session_id,
                    None,
                )
                .unwrap(),
            );
            let mut owner = test_state();
            owner.config.host_id = format!("fq-owner-{}", Uuid::new_v4());
            owner.config.host_session_id = Uuid::new_v4();
            owner.config.api_keys = keys(1..=4);
            insert_vm(&owner, Uuid::new_v4(), &tenant, VmStatus::Running);
            insert_vm(&owner, Uuid::new_v4(), &other, VmStatus::Running);
            (front, owner)
        }

        async fn start(url: &str, (mut front, mut owner): (AppState, AppState)) -> Self {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(url).await.unwrap());
            front.fleet = Some(Arc::clone(&fleet));
            owner.fleet = Some(Arc::clone(&fleet));
            let vms = owner.store.lock().unwrap().list_vms().unwrap();
            let source = vms
                .iter()
                .find(|vm| !vm.owner_key.as_deref().unwrap().ends_with("-other"))
                .unwrap()
                .clone();
            let foreign = vms.iter().find(|vm| vm.id != source.id).unwrap().clone();
            let tenant = source.owner_key.clone().unwrap();

            let door = Arc::new(OwnerDoor::default());
            let app =
                crate::internal::internal_router(owner.clone()).layer(axum::middleware::from_fn({
                    let door = Arc::clone(&door);
                    move |request: Request<Body>, next: axum::middleware::Next| {
                        let door = Arc::clone(&door);
                        async move {
                            if !door.detach.load(Ordering::SeqCst)
                                || !request.uri().path().ends_with("/fork-many")
                            {
                                return next.run(request).await;
                            }
                            let later = Arc::clone(&door);
                            let handle = tokio::spawn(async move {
                                later.go.notified().await;
                                next.run(request).await
                            });
                            *door.detached.lock().unwrap() = Some(handle);
                            StatusCode::BAD_GATEWAY.into_response()
                        }
                    }
                }));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            let hosts = vec![
                tarit_fleet::host_record_from_capacity(
                    &owner.config.host_id,
                    owner.config.host_session_id,
                    None,
                    Some(format!("http://{address}")),
                    0,
                    1,
                    256,
                ),
                // The owner authenticates the front's peer requests against
                // the registry. Nothing is placed on it: it has no room.
                tarit_fleet::host_record_from_capacity(
                    &front.config.host_id,
                    front.config.host_session_id,
                    None,
                    Some("http://127.0.0.1:9".into()),
                    0,
                    0,
                    0,
                ),
            ];
            for host in &hosts {
                fleet.upsert_host(host).await.unwrap();
            }
            fleet.upsert_vm(&source).await.unwrap();
            fleet.upsert_vm(&foreign).await.unwrap();
            let target = cluster::PeerTarget {
                host_id: owner.config.host_id.clone(),
                boot_session_id: owner.config.host_session_id,
                rpc_addr: format!("http://{address}"),
                serves_sandbox_routes: true,
            };
            Self {
                front,
                owner,
                fleet,
                tenant,
                source,
                foreign,
                target,
                door,
                hosts,
                server,
            }
        }

        fn identity(&self, key: usize) -> ApiIdentity {
            self.front
                .config
                .api_keys
                .resolve(&format!("{}-key-{key}", self.tenant))
                .unwrap()
        }

        /// A multi-fork sent to the front, which forwards it to the owner.
        async fn fork(&self, key: usize, id: Uuid) -> Result<StatusCode, (StatusCode, String)> {
            match fork_vm(
                State(self.front.clone()),
                Extension(self.identity(key)),
                Path(id),
                Json(two_children()),
            )
            .await
            {
                Ok((status, _)) => Ok(status),
                Err(error) => Err(snapshot_error_response(error).await),
            }
        }

        /// VMs and quota reservations the tenant holds across the fleet.
        async fn held(&self) -> i64 {
            let active = self
                .fleet
                .count_active_vms_for_owner(&self.tenant)
                .await
                .unwrap();
            let reserved = self
                .fleet
                .count_vm_reservations_for_test(&self.tenant)
                .await
                .unwrap();
            i64::try_from(active).unwrap() + reserved
        }

        /// Wait until a request waits on the locked volume-attachment table,
        /// or `done` says it ended.
        async fn wait_at_volume_check(&self, done: impl Fn() -> bool) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !done()
                && self
                    .fleet
                    .table_lock_waiters_for_test(VOLUME_ATTACHMENTS_TABLE)
                    .await
                    .unwrap()
                    == 0
            {
                assert!(
                    Instant::now() < deadline,
                    "the owner never reached its volume check"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }

        async fn finish(mut self) {
            self.fleet.delete_vm(&self.source).await.unwrap();
            self.fleet.delete_vm(&self.foreign).await.unwrap();
            for host in &mut self.hosts {
                host.healthy = false;
                self.fleet.upsert_host(host).await.unwrap();
            }
            self.server.abort();
        }
    }

    fn two_children() -> ForkVmRequest {
        ForkVmRequest {
            id: None,
            count: Some(2),
            keep_snapshot: false,
        }
    }

    fn postgres_test_url() -> Option<String> {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        url
    }

    #[test]
    fn a_forwarded_multi_fork_is_counted_once() {
        // Limit 4, one VM, two children: while the owner holds the children's
        // reservations, the tenant has room for one more VM.
        let Some(url) = postgres_test_url() else {
            return;
        };
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let states = ForwardedForkFleet::states();
        test_runtime().block_on(async {
            let fleet = Arc::new(ForwardedForkFleet::start(&url, states.clone()).await);
            // Stop the owner after it reserved the children: its next step,
            // the source's volume check, reads the locked table.
            let release = fleet
                .fleet
                .lock_table_for_test(VOLUME_ATTACHMENTS_TABLE)
                .await
                .unwrap();
            let fork = tokio::spawn({
                let fleet = Arc::clone(&fleet);
                async move { fleet.fork(4, fleet.source.id).await }
            });
            fleet.wait_at_volume_check(|| fork.is_finished()).await;
            assert_eq!(fleet.held().await, 3, "the children were counted twice");
            let create = Uuid::new_v4();
            assert!(
                reserve_vm_quota(&fleet.front, &fleet.identity(4), create)
                    .await
                    .unwrap(),
                "a concurrent create was refused although the tenant had room"
            );
            release_vm_quota(&fleet.front, &fleet.identity(4), create)
                .await
                .unwrap();
            drop(release);
            // The fork was admitted; it fails later only because no VMM runs
            // in this test, and then holds nothing.
            let (status, body) = fork.await.unwrap().expect_err("no VMM runs here");
            assert!(
                !body.contains("quota"),
                "the owner refused room the tenant had: {status} {body}"
            );
            assert_eq!(fleet.held().await, 1);
            Arc::into_inner(fleet).unwrap().finish().await;
        });
    }

    #[test]
    fn the_owner_refuses_a_forwarded_multi_fork_past_the_callers_limit() {
        let Some(url) = postgres_test_url() else {
            return;
        };
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let states = ForwardedForkFleet::states();
        test_runtime().block_on(async {
            let fleet = ForwardedForkFleet::start(&url, states.clone()).await;
            let source = fleet.source.id;
            // Limit 2, one VM, two children. What the owner answers to the
            // same request sent to it directly:
            let owner_identity = fleet
                .owner
                .config
                .api_keys
                .resolve(&format!("{}-key-2", fleet.tenant))
                .unwrap();
            let direct = snapshot_error_response(
                fork_vm(
                    State(fleet.owner.clone()),
                    Extension(owner_identity),
                    Path(source),
                    Json(two_children()),
                )
                .await
                .map(|_| ())
                .expect_err("a multi-fork past the VM limit must be refused"),
            )
            .await;
            let refusal = format!("tenant {} VM quota exceeded: max_vms 2", fleet.tenant);
            assert_eq!(direct.0, StatusCode::FORBIDDEN);
            assert!(direct.1.contains(&refusal), "{}", direct.1);
            // Through another worker: the same status and the owner's own
            // words, inside the text every forwarded error carries.
            let same_refusal = |(status, body): (StatusCode, String)| {
                assert_eq!(status, direct.0, "{body}");
                assert!(body.contains(&refusal), "{body}");
            };
            same_refusal(fleet.fork(2, source).await.unwrap_err());
            // The owner itself refuses, whoever forwards: the forwarding
            // worker may hold nothing for it.
            let peer = Arc::clone(&fleet.front.peer);
            let target = fleet.target.clone();
            let identity = fleet.identity(2);
            let owner_answer = tokio::task::spawn_blocking(move || {
                peer.fork_many_remote(&target, source, &identity, &two_children())
            })
            .await
            .unwrap()
            .map(|_| ())
            .expect_err("the owner must refuse a multi-fork past the caller's limit");
            same_refusal(snapshot_error_response(ApiError::from(owner_answer)).await);
            assert_eq!(fleet.held().await, 1, "a refused fork left something");

            // A key the owner does not have is not treated as unlimited.
            let (status, body) = fleet.fork(5, source).await.unwrap_err();
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
            assert_eq!(fleet.held().await, 1);

            // Another tenant's VM answers the same at the limit and below it.
            let at_limit = fleet.fork(1, fleet.foreign.id).await.unwrap_err();
            assert_eq!(at_limit.0, StatusCode::FORBIDDEN);
            assert_eq!(fleet.fork(3, fleet.foreign.id).await, Err(at_limit));
            assert_eq!(fleet.held().await, 1);
            fleet.finish().await;
        });
    }

    #[test]
    fn a_forwarded_multi_fork_keeps_the_limit_when_the_caller_loses_the_owner() {
        // Limit 3, one VM, two children. The forwarding worker loses the
        // connection after the owner accepted, and two creates take the room
        // while the owner has not reserved yet.
        let Some(url) = postgres_test_url() else {
            return;
        };
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let states = ForwardedForkFleet::states();
        test_runtime().block_on(async {
            let fleet = ForwardedForkFleet::start(&url, states.clone()).await;
            fleet.door.detach.store(true, Ordering::SeqCst);
            let lost = fleet.fork(3, fleet.source.id).await;
            assert!(lost.is_err(), "the caller lost the owner: {lost:?}");
            let creates = [Uuid::new_v4(), Uuid::new_v4()];
            for create in creates {
                assert!(reserve_vm_quota(&fleet.front, &fleet.identity(3), create)
                    .await
                    .unwrap());
            }
            let release = fleet
                .fleet
                .lock_table_for_test(VOLUME_ATTACHMENTS_TABLE)
                .await
                .unwrap();
            let owner = fleet.door.detached.lock().unwrap().take().unwrap();
            fleet.door.go.notify_one();
            fleet.wait_at_volume_check(|| owner.is_finished()).await;
            assert!(
                fleet.held().await <= 3,
                "the tenant holds {} VMs against a limit of 3",
                fleet.held().await
            );
            drop(release);
            let response = owner.await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            for create in creates {
                release_vm_quota(&fleet.front, &fleet.identity(3), create)
                    .await
                    .unwrap();
            }
            assert_eq!(fleet.held().await, 1);
            fleet.finish().await;
        });
    }

    #[test]
    fn admin_snapshot_list_and_delete_are_scoped_to_its_own_tenant() {
        // Owner decision 2026-11-13: an admin key sees and deletes only its
        // own tenant's snapshots, and another tenant's snapshot answers
        // exactly like one that does not exist.
        let state = test_state();
        let tenant_snapshot = snapshot_fixture(&state, "tenant-a", false);
        let admin_snapshot = snapshot_fixture(&state, "admin", false);
        let admin = state.config.api_keys.resolve("admin-key").unwrap();
        test_runtime().block_on(async {
            let (list, _) = list_tenant_snapshots(&state, &admin)
                .await
                .unwrap_or_else(|error| panic!("{error}"));
            assert_eq!(
                list.iter()
                    .map(|snapshot| snapshot.snapshot_id)
                    .collect::<Vec<_>>(),
                vec![admin_snapshot.snapshot_id]
            );
            let missing = snapshot_error_response(
                delete_snapshot(
                    State(state.clone()),
                    Extension(admin.clone()),
                    Path(Uuid::new_v4()),
                )
                .await
                .err()
                .unwrap(),
            )
            .await;
            assert_eq!(missing.0, StatusCode::NOT_FOUND);
            let foreign = snapshot_error_response(
                delete_snapshot(
                    State(state.clone()),
                    Extension(admin.clone()),
                    Path(tenant_snapshot.snapshot_id),
                )
                .await
                .err()
                .unwrap(),
            )
            .await;
            assert_eq!(foreign, missing);
        });
        assert!(state
            .store
            .lock()
            .unwrap()
            .get_snapshot_by_id(tenant_snapshot.snapshot_id)
            .unwrap()
            .is_some());
    }

    #[test]
    fn mixed_fleet_requires_hook_advertisement_for_restore_fork_and_wake() {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1")
        );
        let Some(url) = url else { return };
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut front = test_state();
        let identity = front.config.api_keys.resolve("tenant-a-key").unwrap();
        let old_host = format!("old-{}", Uuid::new_v4());
        let capable_host = format!("capable-{}", Uuid::new_v4());
        let source_id = Uuid::new_v4();
        insert_vm(&front, source_id, &identity.tenant, VmStatus::Running);
        let mut source_vm = front.store.lock().unwrap().get_vm(source_id).unwrap();
        source_vm.host_id = old_host.clone();
        test_runtime().block_on(async {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            front.fleet = Some(Arc::clone(&fleet));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, mut calls) = tokio::sync::mpsc::unbounded_channel();
            // Either target would return 201 even on the unsafe legacy route.
            let template = source_vm.clone();
            let mut source = serde_json::to_value(&source_vm).unwrap();
            source["owner_key"] = serde_json::json!(identity.tenant);
            let peer = Router::new()
                .route(
                    "/internal/v1/vms/{id}",
                    get(move || async move { Json(source) }),
                )
                .fallback(
                    move |uri: axum::http::Uri,
                          headers: axum::http::HeaderMap,
                          Json(body): Json<serde_json::Value>| {
                        let mut vm = template.clone();
                        vm.id = serde_json::from_value(body["id"].clone()).unwrap();
                        tx.send((
                            headers["X-Tarit-Peer-Target-Session"]
                                .to_str()
                                .unwrap()
                                .to_owned(),
                            uri.path().to_owned(),
                            body,
                        ))
                        .unwrap();
                        async move { (StatusCode::CREATED, Json(vm)) }
                    },
                );
            let server = tokio::spawn(async move {
                axum::serve(listener, peer).await.unwrap();
            });
            let mut owners = Vec::new();
            for (host_id, advertises) in [(capable_host, true), (old_host, false)] {
                let mut owner = front.clone();
                owner.config.host_id = host_id;
                let session = Uuid::new_v4();
                let host = tarit_fleet::host_record_from_capacity(
                    &owner.config.host_id,
                    session,
                    None,
                    Some(format!("http://{addr}")),
                    0,
                    1,
                    256,
                );
                fleet
                    .upsert_host_with_repair_policy(&host, advertises)
                    .await
                    .unwrap();
                let snapshot = snapshot_fixture(&owner, &identity.tenant, false);
                owners.push((host, snapshot, advertises));
            }
            for (host, snapshot, advertises) in &owners {
                for (strict, memory, expected_path) in [
                    (true, None, "/internal/v1/restore-require-hook"),
                    (true, Some(512), "/internal/v1/restore-require-hook"),
                    (false, None, "/internal/v1/restore"),
                    (false, Some(512), "/internal/v1/restore-memory-target"),
                ] {
                    front.config.require_post_fork_hook = strict;
                    let id = Uuid::new_v4();
                    let response = restore_vm(
                        State(front.clone()),
                        Extension(identity.clone()),
                        Json(RestoreRequest {
                            snapshot_id: snapshot.snapshot_id,
                            id: Some(id),
                            target_memory_mib: memory,
                        }),
                    )
                    .await;
                    if strict && !*advertises {
                        let (status, body) = snapshot_error_response(response.err().unwrap()).await;
                        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                        assert!(body.contains(cluster::HOOK_PEER_UNAVAILABLE));
                        assert!(
                            calls.try_recv().is_err(),
                            "sent a strict restore to an old peer"
                        );
                    } else {
                        let (status, vm) = response.unwrap_or_else(|e| panic!("{}", e.0));
                        assert_eq!(status, StatusCode::CREATED);
                        assert_eq!(vm.id, id);
                        let (target_session, path, body) = calls.try_recv().unwrap();
                        assert_eq!(target_session, host.boot_session_id.unwrap().to_string());
                        assert_eq!(path, expected_path);
                        assert_eq!(body["target_memory_mib"].as_u64(), memory);
                    }
                }
            }
            // The fork can read the old owner's source record, but neither it,
            // an explicit wake nor a hibernation may send a mutating RPC to
            // that process.
            fleet.upsert_vm(&source_vm).await.unwrap();
            front.config.require_post_fork_hook = true;
            let app = router(front.clone());
            let command = serde_json::json!({"vm_id":source_id,"command":"true","timeout_ms":1000});
            for (path, body) in [
                (format!("/v1/vms/{source_id}/fork"), serde_json::json!({})),
                (format!("/v1/vms/{source_id}/resume"), serde_json::json!({})),
                (
                    format!("/v1/vms/{source_id}/hibernate"),
                    serde_json::json!({}),
                ),
                ("/v1/execute".into(), command.clone()),
                ("/v1/execute_async".into(), command),
            ] {
                let response = request_json(app.clone(), "POST", &path, "tenant-a-key", body).await;
                assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
                let body = to_bytes(response.into_body(), 4096).await.unwrap();
                assert!(
                    String::from_utf8_lossy(&body).contains(cluster::HOOK_PEER_UNAVAILABLE),
                    "{path}"
                );
            }
            assert!(calls.try_recv().is_err());
            fleet.delete_vm(&source_vm).await.unwrap();
            for (mut host, _, _) in owners {
                host.healthy = false;
                fleet.upsert_host(&host).await.unwrap();
            }
            server.abort();
        });
    }

    /// A request the fake owner received: method and path.
    pub(crate) type PeerCalls = Arc<Mutex<Vec<String>>>;

    /// An owner that records every request and answers 201 with `vm`.
    pub(crate) fn recording_peer(vm: VmRecord) -> (Router, PeerCalls) {
        let calls = PeerCalls::default();
        let recorded = Arc::clone(&calls);
        let router = Router::new().fallback(move |request: Request<Body>| {
            recorded
                .lock()
                .unwrap()
                .push(format!("{} {}", request.method(), request.uri().path()));
            let vm = vm.clone();
            async move { (StatusCode::CREATED, Json(vm)) }
        });
        (router, calls)
    }

    /// Status, headers that matter, and body of a public response.
    async fn pinned(response: Response) -> (StatusCode, String, Option<String>, String) {
        let status = response.status();
        let header = |name: header::HeaderName| {
            response
                .headers()
                .get(name)
                .map(|value| value.to_str().unwrap().to_owned())
        };
        let content_type = header(header::CONTENT_TYPE).unwrap_or_default();
        let retry_after = header(header::RETRY_AFTER);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (
            status,
            content_type,
            retry_after,
            String::from_utf8(body.to_vec()).unwrap(),
        )
    }

    /// The answer the release before forwarding (branch `pr-272`) gave for a
    /// VM on another node: a 409 with the handler's own text, no code and no
    /// retry hint. The texts are copied from that branch.
    fn released_conflict(error: &str) -> (StatusCode, String, Option<String>, String) {
        (
            StatusCode::CONFLICT,
            "application/json".into(),
            None,
            serde_json::json!({ "error": format!("conflict: {error}") }).to_string(),
        )
    }

    #[test]
    fn an_owner_without_the_sandbox_routes_gets_the_released_answers() {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        let Some(url) = url else { return };
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut front = test_state();
        let owner_host = format!("v020-owner-{}", Uuid::new_v4());
        let vm_id = Uuid::new_v4();
        let scratch = test_state();
        insert_vm(&scratch, vm_id, "tenant-a", VmStatus::Running);
        let mut vm = scratch.store.lock().unwrap().get_vm(vm_id).unwrap();
        vm.host_id = owner_host.clone();
        let now = Timestamp::now();
        let disk = VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            name: format!("data-{}", Uuid::new_v4().simple()),
            provider: "local_block".into(),
            storage_class: VolumeStorageClass::Block,
            size_bytes: MIN_BLOCK_VOLUME_BYTES,
            status: VolumeStatus::Available,
            capabilities: VolumeCapabilities {
                read_only_many: false,
                read_write_once: true,
                read_write_many: false,
                snapshots: false,
                clones: true,
            },
            host_id: Some(owner_host.clone()),
            region: Some("local".into()),
            zone: Some("local".into()),
            generation: 1,
            revision: 1,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint: None,
            backing_key: None,
        };
        let exec_and_files = released_conflict(
            "this VM runs on another node, and exec and file requests are not forwarded \
             between nodes yet; send the request to the node that owns it",
        );
        let checkpoint = |what: &str| {
            released_conflict(&format!(
                "this VM runs on another node, and {what} is not forwarded between nodes yet; \
                 send the request to the node that owns it"
            ))
        };
        let snapshot = Uuid::new_v4();
        let multi_fork = checkpoint("a fork of several children");
        let cases = [
            ("POST", format!("/v1/vms/{vm_id}/exec"), serde_json::json!({"command": "true", "timeout_ms": 1000}), exec_and_files.clone()),
            ("GET", format!("/v1/vms/{vm_id}/exec"), serde_json::Value::Null, exec_and_files.clone()),
            ("GET", format!("/v1/vms/{vm_id}/exec/{}", Uuid::new_v4()), serde_json::Value::Null, exec_and_files.clone()),
            ("GET", format!("/v1/vms/{vm_id}/files?path=/etc/hostname"), serde_json::Value::Null, exec_and_files.clone()),
            ("PUT", format!("/v1/vms/{vm_id}/files?path=/tmp/upload"), serde_json::json!("bytes"), exec_and_files.clone()),
            ("GET", format!("/v1/vms/{vm_id}/files/stat?path=/"), serde_json::Value::Null, exec_and_files.clone()),
            ("POST", format!("/v1/vms/{vm_id}/pty/sessions"), serde_json::json!({"cols": 80, "rows": 24}),
                released_conflict("PTY peer forwarding is not implemented yet; connect to the owning node")),
            ("GET", format!("/v1/vms/{vm_id}/idle-policy"), serde_json::Value::Null, released_conflict(
                "this VM runs on another node, and idle policy requests are not forwarded \
                 between nodes yet; send the request to the node that owns it",
            )),
            ("GET", format!("/v1/vms/{vm_id}/snapshots"), serde_json::Value::Null, checkpoint("its snapshot list")),
            ("POST", format!("/v1/vms/{vm_id}/rollback"), serde_json::json!({"snapshot_id": snapshot}), checkpoint("rollback")),
            ("POST", format!("/v1/vms/{vm_id}/fork"), serde_json::json!({"count": 2}), multi_fork.clone()),
            ("POST", format!("/v1/vms/{vm_id}/fork"), serde_json::json!({"keep_snapshot": true}), multi_fork.clone()),
            ("DELETE", format!("/v1/vms/{vm_id}?checkpoint=true"), serde_json::Value::Null, released_conflict(
                "this VM runs on another node, and a delete with a checkpoint is not forwarded \
                 between nodes yet; send the request to the node that owns it",
            )),
            ("POST", "/v1/volumes".into(), serde_json::json!({
                "name": "copy", "size_bytes": MIN_BLOCK_VOLUME_BYTES, "source_volume_id": disk.id,
            }), released_conflict(&format!(
                "volume {} is on host {owner_host}; send the copy to that host", disk.id
            ))),
        ];
        test_runtime().block_on(async {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            front.fleet = Some(Arc::clone(&fleet));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (peer, calls) = recording_peer(vm.clone());
            let server = tokio::spawn(async move {
                axum::serve(listener, peer).await.unwrap();
            });
            // The owner heartbeats as v0.2.0 does.
            let mut host = tarit_fleet::host_record_from_capacity(
                &owner_host,
                Uuid::new_v4(),
                None,
                Some(format!("http://{addr}")),
                0,
                1,
                256,
            );
            fleet.upsert_host_as_v0_2_0(&host).await.unwrap();
            fleet.upsert_vm(&vm).await.unwrap();
            fleet.insert_volume(&disk).await.unwrap();
            let app = router(front.clone());
            let send =
                |method: &'static str, path: String, key: &'static str, body: serde_json::Value| {
                    let app = app.clone();
                    async move {
                        let body = if body.is_null() {
                            String::new()
                        } else {
                            body.to_string()
                        };
                        pinned(request_raw(app, method, &path, Some(key), &body).await).await
                    }
                };

            let mut wrong = Vec::new();
            for (method, path, body, expected) in &cases {
                let answer = send(method, path.clone(), "tenant-a-key", body.clone()).await;
                if &answer != expected {
                    wrong.push(format!("{method} {path}: {answer:?}"));
                }
            }
            assert!(wrong.is_empty(), "{wrong:#?}");
            assert_eq!(
                *calls.lock().unwrap(),
                Vec::<String>::new(),
                "reached the old owner"
            );

            // As on the released code, another tenant cannot tell this VM
            // from its own VM on another node, and an unknown id is 404.
            let foreign = send(
                "POST",
                format!("/v1/vms/{vm_id}/exec"),
                "tenant-b-key",
                serde_json::json!({"command": "true", "timeout_ms": 1000}),
            )
            .await;
            assert_eq!(foreign, exec_and_files);
            let unknown = Uuid::new_v4();
            let missing = send(
                "POST",
                format!("/v1/vms/{unknown}/exec"),
                "tenant-b-key",
                serde_json::json!({"command": "true", "timeout_ms": 1000}),
            )
            .await;
            assert_eq!(missing.0, StatusCode::NOT_FOUND);
            assert_eq!(
                missing.3,
                serde_json::json!({"error": format!("not found: vm {unknown} not found in fleet")})
                    .to_string()
            );
            assert!(calls.lock().unwrap().is_empty());

            // A multi-fork through this worker holds no quota for the old owner.
            // The source belongs to the caller's own tenant, which has room
            // for exactly one more VM, so a reservation left behind would
            // make the probe below fail.
            let identity = ApiIdentity {
                tenant: format!("quota-{}", Uuid::new_v4().simple()),
                role: ApiRole::User,
                max_vms: Some(2),
                api_key_id: "quota-key".into(),
            };
            let mut quota_vm = vm.clone();
            quota_vm.id = Uuid::new_v4();
            quota_vm.owner_key = Some(identity.tenant.clone());
            fleet.upsert_vm(&quota_vm).await.unwrap();
            for _ in 0..2 {
                let error = fork_vm(
                    State(front.clone()),
                    Extension(identity.clone()),
                    Path(quota_vm.id),
                    Json(ForkVmRequest {
                        id: None,
                        count: Some(2),
                        keep_snapshot: false,
                    }),
                )
                .await
                .expect_err("the old owner cannot fork several children");
                assert_eq!(
                    snapshot_error_response(error).await,
                    (multi_fork.0, multi_fork.3.clone())
                );
            }
            let probe = Uuid::new_v4();
            assert!(reserve_vm_quota(&front, &identity, probe).await.unwrap());
            release_vm_quota(&front, &identity, probe).await.unwrap();
            fleet.delete_vm(&quota_vm).await.unwrap();
            assert!(calls.lock().unwrap().is_empty());

            // Routes v0.2.0 serves are still sent to it.
            send(
                "POST",
                format!("/v1/vms/{vm_id}/pause"),
                "tenant-a-key",
                serde_json::json!({}),
            )
            .await;
            assert_eq!(
                *calls.lock().unwrap(),
                vec![format!("POST /internal/v1/vms/{vm_id}/pause")]
            );
            calls.lock().unwrap().clear();

            // Once the owner runs this release, the same request is forwarded.
            fleet.upsert_host(&host).await.unwrap();
            let forwarded = send(
                "POST",
                format!("/v1/vms/{vm_id}/exec"),
                "tenant-a-key",
                serde_json::json!({"command": "true", "timeout_ms": 1000}),
            )
            .await;
            assert_eq!(forwarded.0, StatusCode::CREATED);
            assert_eq!(
                *calls.lock().unwrap(),
                vec![format!("POST /internal/sandbox/v1/vms/{vm_id}/exec")]
            );

            fleet.delete_vm(&vm).await.unwrap();
            fleet
                .begin_volume_delete(
                    "tenant-a",
                    disk.id,
                    VolumeStatus::Available,
                    1,
                    None,
                    Timestamp::now(),
                )
                .await
                .unwrap();
            fleet
                .delete_volume_metadata("tenant-a", disk.id, 2, None)
                .await
                .unwrap();
            host.healthy = false;
            fleet.upsert_host(&host).await.unwrap();
            server.abort();
        });
    }

    #[test]
    fn disk_requests_v020_cannot_serve_are_refused_without_contacting_it() {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        let Some(url) = url else { return };
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut front = test_state();
        let owner_host = format!("v020-disk-owner-{}", Uuid::new_v4());
        let vm_id = Uuid::new_v4();
        let scratch = test_state();
        insert_vm(&scratch, vm_id, "tenant-a", VmStatus::Paused);
        let mut vm = scratch.store.lock().unwrap().get_vm(vm_id).unwrap();
        vm.host_id = owner_host.clone();
        let now = Timestamp::now();
        let disk = |name: &str| VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            name: format!("{name}-{}", Uuid::new_v4().simple()),
            provider: "local_block".into(),
            storage_class: VolumeStorageClass::Block,
            size_bytes: MIN_BLOCK_VOLUME_BYTES,
            status: VolumeStatus::Available,
            capabilities: VolumeCapabilities {
                read_only_many: false,
                read_write_once: true,
                read_write_many: false,
                snapshots: true,
                clones: true,
            },
            host_id: Some(owner_host.clone()),
            region: Some("local".into()),
            zone: Some("local".into()),
            generation: 1,
            revision: 1,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint: None,
            backing_key: None,
        };
        let (source, target) = (disk("source"), disk("target"));
        // The requests v0.2.0 has no peer route for, each with the id of the
        // disk it would create, if any.
        let requests = |source: Uuid, target: Uuid, vm: Uuid| {
            let ids = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
            vec![
                (
                    "/v1/volumes".to_string(),
                    serde_json::json!({"id": ids[0], "name": "copy", "source_volume_id": source}),
                    Some(ids[0]),
                ),
                (
                    "/v1/volumes".to_string(),
                    serde_json::json!({"id": ids[1], "name": "snap", "source_volume_id": source, "snapshot": true}),
                    Some(ids[1]),
                ),
                (
                    "/v1/volumes".to_string(),
                    serde_json::json!({
                        "id": ids[2], "name": "checkpoint", "source_volume_id": source,
                        "source_vm_id": vm, "snapshot": true,
                    }),
                    Some(ids[2]),
                ),
                (
                    format!("/v1/volumes/{target}/rollback"),
                    serde_json::json!({"source_volume_id": source, "expected_revision": 1}),
                    None,
                ),
            ]
        };
        let on_host = released_conflict(&format!(
            "volume {} is on host {owner_host}; send the copy to that host",
            source.id
        ));
        let expected = [
            on_host.clone(),
            on_host,
            released_conflict(
                "this VM runs on another node, and a disk checkpoint is not forwarded \
                 between nodes yet; send the request to the node that owns it",
            ),
            released_conflict("send rollback to the node holding both disks"),
        ];
        test_runtime().block_on(async {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            front.fleet = Some(Arc::clone(&fleet));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (peer, calls) = recording_peer(vm.clone());
            let server = tokio::spawn(async move {
                axum::serve(listener, peer).await.unwrap();
            });
            let mut host = tarit_fleet::host_record_from_capacity(
                &owner_host,
                Uuid::new_v4(),
                None,
                Some(format!("http://{addr}")),
                0,
                1,
                256,
            );
            fleet.upsert_host_as_v0_2_0(&host).await.unwrap();
            fleet.upsert_vm(&vm).await.unwrap();
            fleet.insert_volume(&source).await.unwrap();
            fleet.insert_volume(&target).await.unwrap();
            let app = router(front.clone());
            let send = |path: String, key: &'static str, body: serde_json::Value| {
                let app = app.clone();
                async move {
                    pinned(request_raw(app, "POST", &path, Some(key), &body.to_string()).await)
                        .await
                }
            };
            let unchanged = |fleet: Arc<tarit_fleet::PostgresFleet>| async move {
                for disk in [source.id, target.id] {
                    let stored = fleet.get_volume("tenant-a", disk).await.unwrap();
                    assert_eq!(
                        (stored.status, stored.revision),
                        (VolumeStatus::Available, 1)
                    );
                }
            };

            let mut wrong = Vec::new();
            for ((path, body, created), expected) in requests(source.id, target.id, vm_id)
                .into_iter()
                .zip(&expected)
            {
                let answer = send(path.clone(), "tenant-a-key", body.clone()).await;
                if &answer != expected {
                    wrong.push(format!("{path} {body}: {answer:?}"));
                }
                if let Some(id) = created {
                    assert!(
                        fleet.get_volume("tenant-a", id).await.is_err(),
                        "{path} {body} recorded a disk"
                    );
                }
            }
            assert!(wrong.is_empty(), "{wrong:#?}");
            assert_eq!(
                *calls.lock().unwrap(),
                Vec::<String>::new(),
                "reached the old owner"
            );
            unchanged(Arc::clone(&fleet)).await;

            // Another tenant gets what it gets for ids it cannot see.
            let (unknown_source, unknown_target, unknown_vm) =
                (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
            for (foreign, unknown) in requests(source.id, target.id, vm_id)
                .into_iter()
                .zip(requests(unknown_source, unknown_target, unknown_vm))
            {
                let theirs = send(foreign.0.clone(), "tenant-b-key", foreign.1.clone()).await;
                let missing = send(unknown.0.clone(), "tenant-b-key", unknown.1.clone()).await;
                assert_eq!(theirs.0, StatusCode::NOT_FOUND, "{}", foreign.1);
                // Bodies name the requested id; compare them without it.
                let strip = |text: &str| {
                    [
                        source.id,
                        target.id,
                        vm_id,
                        unknown_source,
                        unknown_target,
                        unknown_vm,
                    ]
                    .iter()
                    .fold(text.to_string(), |text, id| {
                        text.replace(&id.to_string(), "ID")
                    })
                };
                assert_eq!(
                    (theirs.0, strip(&theirs.3)),
                    (missing.0, strip(&missing.3)),
                    "{}",
                    foreign.1
                );
            }
            assert!(calls.lock().unwrap().is_empty(), "reached the old owner");
            unchanged(Arc::clone(&fleet)).await;

            // An owner of this release still receives every one of them.
            fleet.upsert_host(&host).await.unwrap();
            for (path, body, _) in requests(source.id, target.id, vm_id) {
                send(path, "tenant-a-key", body).await;
            }
            assert_eq!(
                *calls.lock().unwrap(),
                vec![
                    "POST /internal/sandbox/v1/volumes".to_string(),
                    "POST /internal/sandbox/v1/volumes".to_string(),
                    "POST /internal/sandbox/v1/volumes".to_string(),
                    format!("POST /internal/sandbox/v1/volumes/{}/rollback", target.id),
                ]
            );

            fleet.delete_vm(&vm).await.unwrap();
            for disk in [&source, &target] {
                fleet
                    .begin_volume_delete(
                        "tenant-a",
                        disk.id,
                        VolumeStatus::Available,
                        1,
                        None,
                        Timestamp::now(),
                    )
                    .await
                    .unwrap();
                fleet
                    .delete_volume_metadata("tenant-a", disk.id, 2, None)
                    .await
                    .unwrap();
            }
            host.healthy = false;
            fleet.upsert_host(&host).await.unwrap();
            server.abort();
        });
    }

    #[test]
    fn spill_skips_an_old_peer_only_for_a_persistent_root_create() {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        let Some(url) = url else { return };
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut front = test_state();
        let identity = front.config.api_keys.resolve("tenant-a-key").unwrap();
        let vm_id = Uuid::new_v4();
        insert_vm(&front, vm_id, "tenant-a", VmStatus::Running);
        let vm = front.store.lock().unwrap().get_vm(vm_id).unwrap();
        let create = |volumes: serde_json::Value| -> CreateVmRequest {
            serde_json::from_value(
                serde_json::json!({"vcpus": 1, "memory_mib": 256, "volumes": volumes}),
            )
            .unwrap()
        };
        let root = create(serde_json::json!([
            {"volume_id": Uuid::new_v4(), "mode": "read_write", "mount_path": "/"}
        ]));
        let plain = create(serde_json::json!([]));
        test_runtime().block_on(async {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            front.fleet = Some(Arc::clone(&fleet));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (peer, calls) = recording_peer(vm);
            let server = tokio::spawn(async move {
                axum::serve(listener, peer).await.unwrap();
            });
            let mut host = tarit_fleet::host_record_from_capacity(
                &format!("v020-spill-{}", Uuid::new_v4()),
                Uuid::new_v4(),
                None,
                Some(format!("http://{addr}")),
                0,
                4,
                4096,
            );
            fleet.upsert_host_as_v0_2_0(&host).await.unwrap();
            // v0.2.0 refuses a `/` mount, so the create is not sent to it.
            assert!(place_on_peer(&front, &root, &identity)
                .await
                .unwrap_or_else(|e| panic!("{}", e.0))
                .is_none());
            assert!(calls.lock().unwrap().is_empty());
            // Any other create still goes to it, as before.
            assert!(place_on_peer(&front, &plain, &identity)
                .await
                .unwrap_or_else(|e| panic!("{}", e.0))
                .is_some());
            assert_eq!(
                *calls.lock().unwrap(),
                vec!["POST /internal/v1/vms".to_string()]
            );
            calls.lock().unwrap().clear();
            // A worker of this release receives both.
            fleet.upsert_host(&host).await.unwrap();
            assert!(place_on_peer(&front, &root, &identity)
                .await
                .unwrap_or_else(|e| panic!("{}", e.0))
                .is_some());
            assert_eq!(
                *calls.lock().unwrap(),
                vec!["POST /internal/v1/vms".to_string()]
            );
            // A create of a class that requires the hook goes only to a peer
            // where every restore does, although this node does not ask that
            // of its other restores. Any other create still goes to both.
            front.config.warm_pool.enabled = true;
            let mut class = crate::config::WarmClass::learned(1, 256, None, 1, None);
            class.require_post_fork_hook = true;
            front.config.warm_pool.classes = vec![class];
            let mut other = plain.clone();
            other.memory_mib = 512;
            for advertises in [false, true] {
                fleet
                    .upsert_host_with_repair_policy(&host, advertises)
                    .await
                    .unwrap();
                for (create, placed) in [(&plain, advertises), (&other, true)] {
                    calls.lock().unwrap().clear();
                    let record = place_on_peer(&front, create, &identity)
                        .await
                        .unwrap_or_else(|e| panic!("{}", e.0));
                    assert_eq!(record.is_some(), placed, "advertises {advertises}");
                    assert_eq!(calls.lock().unwrap().len(), usize::from(placed));
                }
            }
            // This node takes no VMs now. With `warm_only` that is the answer.
            front.supervisor.set_cordoned(true);
            for warm_only in [true, false] {
                calls.lock().unwrap().clear();
                let mut create = plain.clone();
                create.warm_only = warm_only;
                let answer = create_vm_after_quota(&front, &identity, create).await;
                assert_eq!(calls.lock().unwrap().len(), usize::from(!warm_only));
                match answer {
                    Ok((status, _)) => assert_eq!(status, StatusCode::CREATED),
                    Err(ApiError(error)) => {
                        assert!(warm_only, "{error}");
                        assert_eq!((error.http_status(), error.code()), (429, None));
                    }
                }
            }
            host.healthy = false;
            fleet.upsert_host(&host).await.unwrap();
            server.abort();
        });
    }

    #[test]
    fn fleet_snapshot_listing_and_delete_reach_the_owner_and_stay_tenant_scoped() {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        let Some(url) = url else {
            return;
        };
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut front = test_state();
        let mut remote = test_state();
        remote.config.host_id = format!("snapshot-peer-{}", Uuid::new_v4());
        remote.config.host_session_id = Uuid::new_v4();
        remote.config.socket_dir =
            std::env::temp_dir().join(format!("tarit-snapshot-routing-{}", Uuid::new_v4()));
        let root = remote.config.socket_dir.clone();
        std::fs::create_dir_all(root.join("snapshots")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            root.join("snapshots"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let local_a = snapshot_fixture(&front, "tenant-a", false);
        let local_b = snapshot_fixture(&front, "tenant-b", false);
        let remote_a = snapshot_fixture(&remote, "tenant-a", false);
        let remote_b = snapshot_fixture(&remote, "tenant-b", false);
        let managed = snapshot_fixture(&remote, "tenant-a", true);
        std::fs::write(&remote_a.path, b"ram").unwrap();
        std::fs::write(&remote_b.path, b"ram").unwrap();
        for snapshot in [&remote_a, &remote_b] {
            std::fs::set_permissions(&snapshot.path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        test_runtime().block_on(async {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            front.fleet = Some(Arc::clone(&fleet));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let app = crate::internal::internal_router(remote.clone());
            let server = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            fleet
                .upsert_host(&tarit_store::HostRecord {
                    host_id: remote.config.host_id.clone(),
                    boot_session_id: Some(remote.config.host_session_id),
                    peer_certificate_sha256: None,
                    rpc_addr: Some(format!("http://{address}")),
                    sandbox_count: 0,
                    free_vcpus: 1,
                    free_memory_mib: 256,
                    healthy: true,
                    last_heartbeat: Timestamp::now(),
                    serves_sandbox_routes: true,
                })
                .await
                .unwrap();
            for snapshot in [&remote_a, &remote_b, &managed] {
                fleet.upsert_snapshot(snapshot).await.unwrap();
            }
            let owner = front.config.api_keys.resolve("tenant-a-key").unwrap();
            let foreign = front.config.api_keys.resolve("tenant-b-key").unwrap();
            let admin = front.config.api_keys.resolve("admin-key").unwrap();
            let (list, unavailable_hosts) = list_tenant_snapshots(&front, &owner)
                .await
                .unwrap_or_else(|error| panic!("{error}"));
            assert_eq!(unavailable_hosts, 0);
            let ids: std::collections::HashSet<_> =
                list.iter().map(|snapshot| snapshot.snapshot_id).collect();
            assert_eq!(
                ids,
                [local_a.snapshot_id, remote_a.snapshot_id]
                    .into_iter()
                    .collect()
            );
            let serialized = serde_json::to_value(&list).unwrap().to_string();
            assert!(!serialized.contains(&root.display().to_string()));
            assert!(!serialized.contains("owner_key"));
            // Snapshot listing is tenant-scoped for every role: tenant-b sees
            // only its own, and an admin key (tenant "admin") sees none of
            // tenant-a's or tenant-b's, local or remote (owner, 2026-11-13).
            let (foreign_list, _) = list_tenant_snapshots(&front, &foreign)
                .await
                .unwrap_or_else(|error| panic!("{error}"));
            assert_eq!(
                foreign_list
                    .iter()
                    .map(|snapshot| snapshot.snapshot_id)
                    .collect::<std::collections::HashSet<_>>(),
                [local_b.snapshot_id, remote_b.snapshot_id]
                    .into_iter()
                    .collect()
            );
            let (admin_list, _) = list_tenant_snapshots(&front, &admin)
                .await
                .unwrap_or_else(|error| panic!("{error}"));
            assert!(
                admin_list.is_empty(),
                "admin must not list other tenants' snapshots: {admin_list:?}"
            );
            let missing = snapshot_error_response(
                delete_snapshot(
                    State(front.clone()),
                    Extension(admin.clone()),
                    Path(Uuid::new_v4()),
                )
                .await
                .err()
                .unwrap(),
            )
            .await;
            assert_eq!(missing.0, StatusCode::NOT_FOUND);
            for foreign_snapshot in [&local_b, &remote_b] {
                assert_eq!(
                    snapshot_error_response(
                        delete_snapshot(
                            State(front.clone()),
                            Extension(admin.clone()),
                            Path(foreign_snapshot.snapshot_id),
                        )
                        .await
                        .err()
                        .unwrap(),
                    )
                    .await,
                    missing,
                    "admin delete of another tenant's snapshot must look like a missing one"
                );
            }
            assert!(std::path::Path::new(&remote_b.path).exists());
            assert_eq!(
                delete_snapshot(
                    State(front.clone()),
                    Extension(foreign.clone()),
                    Path(remote_a.snapshot_id)
                )
                .await
                .err()
                .unwrap()
                .into_response()
                .status(),
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                delete_snapshot(
                    State(front.clone()),
                    Extension(owner.clone()),
                    Path(managed.snapshot_id)
                )
                .await
                .err()
                .unwrap()
                .into_response()
                .status(),
                StatusCode::CONFLICT
            );
            assert_eq!(
                delete_snapshot(
                    State(front.clone()),
                    Extension(owner.clone()),
                    Path(remote_a.snapshot_id)
                )
                .await
                .unwrap_or_else(|error| panic!("{}", error.0)),
                StatusCode::NO_CONTENT
            );
            assert_eq!(
                delete_snapshot(
                    State(front.clone()),
                    Extension(foreign.clone()),
                    Path(remote_b.snapshot_id)
                )
                .await
                .unwrap_or_else(|error| panic!("{}", error.0)),
                StatusCode::NO_CONTENT
            );
            assert!(!std::path::Path::new(&remote_a.path).exists());
            assert!(!std::path::Path::new(&remote_b.path).exists());
            assert!(remote
                .store
                .lock()
                .unwrap()
                .get_snapshot_by_id(managed.snapshot_id)
                .unwrap()
                .is_some());
            server.abort();
            let _ = server.await;
            // This test's owner node has no fleet handle, so its deletes leave
            // the fleet locators behind; drop them as a fleet-backed owner
            // would. Only tenant-a's fork-managed locator stays on the node.
            for snapshot in [&remote_a, &remote_b] {
                fleet.delete_snapshot(snapshot).await.unwrap();
            }
            let mut failed_host = fleet
                .get_host(&remote.config.host_id)
                .await
                .unwrap()
                .unwrap();
            failed_host.healthy = false;
            // The remote node still holds tenant-a's fork-managed snapshot, so
            // it is one of tenant-a's snapshot hosts. Down (connection
            // refused) and then unhealthy, it must not hide the snapshots that
            // other nodes return; the response reports it as unavailable.
            let expect_partial = |label: &'static str| {
                let front = front.clone();
                let owner = owner.clone();
                let foreign = foreign.clone();
                let local_a = local_a.snapshot_id;
                let local_b = local_b.snapshot_id;
                async move {
                    let response = list_snapshots(State(front.clone()), Extension(owner))
                        .await
                        .unwrap_or_else(|error| panic!("{label}: {}", error.0));
                    assert_eq!(response.status(), StatusCode::OK, "{label}");
                    assert_eq!(
                        response.headers().get(UNAVAILABLE_HOSTS_HEADER).unwrap(),
                        "1",
                        "{label}"
                    );
                    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
                    let listed: Vec<PublicSnapshot> = serde_json::from_slice(&body).unwrap();
                    assert_eq!(
                        listed
                            .iter()
                            .map(|snapshot| snapshot.snapshot_id)
                            .collect::<Vec<_>>(),
                        vec![local_a],
                        "{label}"
                    );
                    // A tenant with nothing on the dead node gets a complete
                    // list and learns nothing about it.
                    let response = list_snapshots(State(front), Extension(foreign))
                        .await
                        .unwrap_or_else(|error| panic!("{label}: {}", error.0));
                    assert!(
                        response.headers().get(UNAVAILABLE_HOSTS_HEADER).is_none(),
                        "{label}"
                    );
                    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
                    let listed: Vec<PublicSnapshot> = serde_json::from_slice(&body).unwrap();
                    assert_eq!(
                        listed
                            .iter()
                            .map(|snapshot| snapshot.snapshot_id)
                            .collect::<Vec<_>>(),
                        vec![local_b],
                        "{label}"
                    );
                }
            };
            expect_partial("owner node down").await;
            fleet.upsert_host(&failed_host).await.unwrap();
            expect_partial("owner node unhealthy").await;
            for snapshot in [&remote_a, &remote_b, &managed] {
                fleet.delete_snapshot(snapshot).await.unwrap();
            }
        });
        std::fs::remove_dir(root.join("snapshots")).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn pending_hibernation_delete_still_checks_tenant_ownership() {
        let state = test_state();
        let id = Uuid::new_v4();
        insert_vm(&state, id, "tenant-a", VmStatus::Running);
        let mut record = state.vm_cache.read().unwrap().get(&id).unwrap().clone();
        record.status = VmStatus::Hibernated;
        state.lifecycle.lock().unwrap().insert(
            id,
            LifecycleState::Hibernating {
                record,
                stopped_at: None,
            },
        );
        assert!(matches!(
            ops::get_local(&state, id),
            Err(OrchError::Unavailable(_))
        ));
        let response = test_runtime().block_on(request_json(
            router(state.clone()),
            "DELETE",
            &format!("/v1/vms/{id}"),
            "tenant-b-key",
            serde_json::json!({}),
        ));
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(matches!(
            state.lifecycle.lock().unwrap().get(&id),
            Some(LifecycleState::Hibernating { .. })
        ));
    }

    /// A client polls a sandbox while it hibernates itself. Reads of its
    /// record and stored settings must answer throughout, as the VM list
    /// does, while operations still wait for the hibernation to commit.
    #[test]
    fn reads_answer_while_a_hibernation_runs_and_operations_still_refuse() {
        let state = test_state();
        let id = Uuid::new_v4();
        insert_vm(&state, id, "tenant-a", VmStatus::Running);
        let mut target = state.vm_cache.read().unwrap().get(&id).unwrap().clone();
        target.status = VmStatus::Hibernated;
        target.revision += 1;
        let rt = test_runtime();
        let app = router(state.clone());
        let get = |path: String| {
            let response = rt.block_on(request_json(
                app.clone(),
                "GET",
                &path,
                "tenant-a-key",
                serde_json::Value::Null,
            ));
            let status = response.status();
            (
                status,
                rt.block_on(to_bytes(response.into_body(), usize::MAX))
                    .unwrap(),
            )
        };
        let reads = [
            format!("/v1/vms/{id}"),
            format!("/v1/vms/{id}/idle-policy"),
            format!("/v1/vms/{id}/labels"),
            format!("/v1/vms/{id}/egress-policy"),
            format!("/v1/vms/{id}/egress-exit"),
            format!("/v1/vms/{id}/snapshots"),
        ];
        let record_status = |body: &[u8]| {
            serde_json::from_slice::<serde_json::Value>(body).unwrap()["status"].clone()
        };

        // Teardown has not stopped the VMM yet: the committed record.
        state.lifecycle.lock().unwrap().insert(
            id,
            LifecycleState::Hibernating {
                record: target.clone(),
                stopped_at: None,
            },
        );
        for path in &reads {
            let (status, body) = get(path.clone());
            assert_eq!(
                status,
                StatusCode::OK,
                "{path}: {}",
                String::from_utf8_lossy(&body)
            );
        }
        assert_eq!(record_status(&get(reads[0].clone()).1), "running");
        // An operation still waits for the hibernation to commit.
        let pause = rt.block_on(request_json(
            app.clone(),
            "POST",
            &format!("/v1/vms/{id}/pause"),
            "tenant-a-key",
            serde_json::json!({}),
        ));
        assert_eq!(pause.status(), StatusCode::SERVICE_UNAVAILABLE);
        // Another tenant learns nothing, during the window as outside it.
        let foreign = rt.block_on(request_json(
            app.clone(),
            "GET",
            &reads[0],
            "tenant-b-key",
            serde_json::Value::Null,
        ));
        assert_eq!(foreign.status(), StatusCode::FORBIDDEN);

        // The VMM is stopped and the captured state durable: hibernated.
        state.lifecycle.lock().unwrap().insert(
            id,
            LifecycleState::Hibernating {
                record: target.clone(),
                stopped_at: Some(Timestamp::now()),
            },
        );
        let (status, body) = get(reads[0].clone());
        assert_eq!(status, StatusCode::OK);
        assert_eq!(record_status(&body), "hibernated");

        // A transition that could not be observed: no record is known true.
        state.lifecycle.lock().unwrap().insert(
            id,
            LifecycleState::Reconciling {
                record: target,
                stopped_at: None,
            },
        );
        assert_eq!(get(reads[0].clone()).0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn an_unauthorised_tenant_never_holds_another_tenants_vm_queue() {
        // Tenant reservations are taken before the VM is resolved; VM and global
        // capacity only after authorisation. Requests that will be refused for a
        // foreign VM therefore never occupy that VM's queue or global slots.
        let admission = AsyncExecutionAdmission::new(128, AsyncExecutionLimits::default());
        let victim_vm = Uuid::new_v4();
        let pending: Vec<_> = (0..admission.vm_limit * 2)
            .map(|_| admission.acquire_tenant("intruder").unwrap())
            .collect();
        assert_eq!(admission.global.available_permits(), 128);
        assert!(admission.vms.lock().unwrap().is_empty());
        let mut owner = Vec::new();
        for _ in 0..admission.vm_limit {
            owner.push(admission.acquire("owner", victim_vm).unwrap());
        }
        drop(pending);
        // A refused admission returns the tenant reservation it was given.
        let tenant = admission.acquire_tenant("owner").unwrap();
        assert!(matches!(
            admission.admit(tenant, victim_vm),
            Err(OrchError::Overloaded { .. })
        ));
        drop(owner);
        assert_eq!(admission.global.available_permits(), 128);
        assert!(admission.acquire("owner", victim_vm).is_ok());
    }

    #[test]
    fn asynchronous_admission_enforces_tenant_vm_and_global_limits_without_leaking_permits() {
        let admission = AsyncExecutionAdmission::new(128, AsyncExecutionLimits::default());
        let mut held = Vec::new();
        let vm = Uuid::new_v4();
        for _ in 0..admission.vm_limit {
            held.push(admission.acquire("tenant-a", vm).unwrap());
        }
        assert!(matches!(
            admission.acquire("tenant-a", vm),
            Err(OrchError::Overloaded { .. })
        ));
        for _ in held.len()..admission.tenant_limit {
            held.push(admission.acquire("tenant-a", Uuid::new_v4()).unwrap());
        }
        for _ in 0..100 {
            assert!(admission.acquire("tenant-a", Uuid::new_v4()).is_err());
        }
        // Tenant rejection occurs before any VM entry or global slot is retained.
        assert_eq!(admission.global.available_permits(), 96);
        assert!(admission.acquire("tenant-b", Uuid::new_v4()).is_ok());
        drop(held);
        let permit = admission.acquire("tenant-a", vm).unwrap();
        assert_eq!(admission.tenants.lock().unwrap().len(), 1);
        assert_eq!(admission.vms.lock().unwrap().len(), 1);
        drop(permit);
        assert_eq!(admission.global.available_permits(), 128);

        let tiny = AsyncExecutionAdmission::new(2, AsyncExecutionLimits::default());
        let one = tiny.acquire("one", vm).unwrap();
        let two = tiny.acquire("two", vm).unwrap();
        assert!(tiny.acquire("three", vm).is_err());
        drop(one);
        // A failed global reservation returned both earlier reservations.
        assert!(tiny.acquire("three", vm).is_ok());
        drop(two);
        assert_eq!(tiny.global.available_permits(), 2);
    }

    #[test]
    fn configured_async_limits_apply_at_every_scope() {
        let admission = AsyncExecutionAdmission::new(
            128,
            AsyncExecutionLimits {
                global: 4,
                per_tenant: 2,
                per_vm: 1,
            },
        );
        let vm = Uuid::new_v4();
        let first = admission.acquire("a", vm).unwrap();
        assert!(admission.acquire("a", vm).is_err());
        let second = admission.acquire("a", Uuid::new_v4()).unwrap();
        assert!(admission.acquire("a", Uuid::new_v4()).is_err());
        let other = admission.acquire("b", Uuid::new_v4()).unwrap();
        let last = admission.acquire("c", Uuid::new_v4()).unwrap();
        assert!(admission.acquire("d", Uuid::new_v4()).is_err());
        drop((first, second, other, last));
        assert_eq!(admission.global.available_permits(), 4);
    }

    #[test]
    fn ordinary_tenant_queue_cannot_block_another_tenants_execution() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        let (mut state, mut writes) = test_state_with_audit();
        state.config.api_max_in_flight = 4; // two per tenant, four globally
        state.config.warm_pool.enabled = true;
        let request: CreateVmRequest = serde_json::from_value(serde_json::json!({})).unwrap();
        let ids = [Uuid::new_v4(), Uuid::new_v4()];
        for id in ids {
            state
                .supervisor
                .seed_warm_for_test(
                    id,
                    crate::supervisor::VmSpawnConfig::from_defaults(&state.config, &request),
                )
                .unwrap();
        }
        let socket = PathBuf::from(format!("warm-test-{}.sock", ids[1]));
        let listener = UnixListener::bind(&socket).unwrap();
        // A real control socket proves tenant B reaches Exec and completes while
        // tenant A is still waiting. No unlimited/admin key is used.
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut length = [0; 4];
            stream.read_exact(&mut length).unwrap();
            let mut body = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut body).unwrap();
            let request: tarit_vmm_client::ApiRequest = serde_json::from_slice(&body).unwrap();
            assert!(matches!(request, tarit_vmm_client::ApiRequest::Exec { .. }));
            let response = serde_json::to_vec(&tarit_vmm_client::ApiResponse::Exec {
                exit_code: 0,
                stdout: "tenant-b ran".into(),
                stderr: String::new(),
                duration_ms: 1,
            })
            .unwrap();
            stream
                .write_all(&(response.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&response).unwrap();
        });
        test_runtime().block_on(async {
            tokio::spawn(async move {
                while let Some(write) = writes.recv().await {
                    if let StoreWrite::VmDurable(_, completion) = write { let _ = completion.send(Ok(())); }
                }
            });
            let app = router(state.clone());
            for key in ["tenant-a-key", "tenant-b-key"] {
                assert_eq!(request_json(app.clone(), "POST", "/v1/vms", key, serde_json::json!({})).await.status(), StatusCode::CREATED);
            }
            let _held = state.supervisor.operation_gate(ids[0]).unwrap().lock_owned().await;
            let command = serde_json::json!({"vm_id":ids[0],"command":"echo waiting","timeout_ms":1000});
            for _ in 0..2 {
                assert_eq!(request_json(app.clone(), "POST", "/v1/execute_async", "tenant-a-key", command.clone()).await.status(), StatusCode::ACCEPTED);
            }
            assert_eq!(request_json(app.clone(), "POST", "/v1/execute_async", "tenant-a-key", command).await.status(), StatusCode::TOO_MANY_REQUESTS);
            let accepted = request_json(app.clone(), "POST", "/v1/execute_async", "tenant-b-key",
                serde_json::json!({"vm_id":ids[1],"command":"echo independent","timeout_ms":1000})).await;
            assert_eq!(accepted.status(), StatusCode::ACCEPTED);
            let body = response_json(accepted).await;
            let id = Uuid::parse_str(body["id"].as_str().unwrap()).unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(rec) = state.exec_cache.read().unwrap().get(&id) {
                        if rec.status == ExecutionStatus::Completed {
                            assert_eq!(rec.stdout.as_deref(), Some("tenant-b ran")); break;
                        }
                        assert_ne!(rec.status, ExecutionStatus::Failed, "{:?}", rec.error);
                    }
                    tokio::task::yield_now().await;
                }
            }).await.unwrap();
            // Validation failures release every level too.
            for _ in 0..8 {
                assert_eq!(request_json(app.clone(), "POST", "/v1/execute_async", "tenant-b-key",
                    serde_json::json!({"vm_id":Uuid::new_v4(),"command":"true","timeout_ms":1000})).await.status(), StatusCode::NOT_FOUND);
            }
        });
        server.join().unwrap();
        std::fs::remove_file(socket).unwrap();
    }

    /// What one `POST /v1/execute` produced: the response, the only request
    /// that reached the VM's control socket, the usage events and exec audit
    /// outcomes it queued, and the unsaved-record counter.
    struct UnsavedRecordExec {
        status: StatusCode,
        headers: axum::http::HeaderMap,
        body: Vec<u8>,
        request: tarit_vmm_client::ApiRequest,
        usage: usize,
        exec_audits: Vec<String>,
        unsaved: u64,
    }

    fn unsaved_execution_records(state: &AppState) -> u64 {
        crate::metrics::render_metrics(state)
            .lines()
            .find_map(|line| line.strip_prefix("taritd_execution_records_unsaved_total "))
            .map_or(0, |value| value.parse().unwrap())
    }

    /// Run one `POST /v1/execute` whose execution record cannot be saved (the
    /// write fails as in a fleet store outage) against a control socket that
    /// answers the exec with `answer`.
    fn execute_with_unsaved_record(answer: tarit_vmm_client::ApiResponse) -> UnsavedRecordExec {
        let (state, mut writes) = test_state_with_audit();
        let vm = Uuid::new_v4();
        insert_vm(&state, vm, "tenant-a", VmStatus::Running);
        state
            .lifecycle_faults
            .lock()
            .unwrap()
            .push(LifecycleFault::ExecutionRecord);
        test_runtime().block_on(execute_through_fake_socket(&state, &mut writes, vm, answer))
    }

    /// Run one `POST /v1/execute` for `vm` against a control socket that
    /// answers the exec with `answer`.
    async fn execute_through_fake_socket(
        state: &AppState,
        writes: &mut tokio::sync::mpsc::Receiver<StoreWrite>,
        vm: Uuid,
        answer: tarit_vmm_client::ApiResponse,
    ) -> UnsavedRecordExec {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        let socket = PathBuf::from(format!("/tmp/tarit-exec-unsaved-{vm}.sock"));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        state
            .supervisor
            .install_test_control_runtime(vm, socket.clone());
        // Accept within a deadline: a request rejected before dispatch never
        // connects, and the test must then fail rather than wait forever.
        let server = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => return None,
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut length = [0; 4];
            stream.read_exact(&mut length).unwrap();
            let mut body = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut body).unwrap();
            let request: tarit_vmm_client::ApiRequest = serde_json::from_slice(&body).unwrap();
            let response = serde_json::to_vec(&answer).unwrap();
            stream
                .write_all(&(response.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&response).unwrap();
            Some((listener, request))
        });
        let response = request_json(
            router(state.clone()),
            "POST",
            "/v1/execute",
            "tenant-a-key",
            serde_json::json!({"vm_id": vm, "command": "echo ran", "timeout_ms": 1000}),
        )
        .await;
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        let Some((listener, request)) = server.join().unwrap() else {
            std::fs::remove_file(&socket).unwrap();
            panic!(
                "no exec reached the VM's control socket; answered {status}: {}",
                String::from_utf8_lossy(&body)
            );
        };
        // Nothing else reached the VM: no second connection is waiting (the
        // listener is still non-blocking).
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        std::fs::remove_file(&socket).unwrap();
        let (mut usage, mut exec_audits) = (0, Vec::new());
        while let Ok(write) = writes.try_recv() {
            match write {
                StoreWrite::Usage(_) => usage += 1,
                StoreWrite::Audit(event) if event.action == audit_action::EXEC => {
                    exec_audits.push(event.outcome)
                }
                _ => {}
            }
        }
        UnsavedRecordExec {
            status,
            headers,
            body,
            request,
            usage,
            exec_audits,
            unsaved: unsaved_execution_records(state),
        }
    }

    #[test]
    fn a_completed_command_returns_its_result_when_its_record_cannot_be_saved() {
        let exec = execute_with_unsaved_record(tarit_vmm_client::ApiResponse::Exec {
            exit_code: 0,
            stdout: "ran\n".into(),
            stderr: String::new(),
            duration_ms: 3,
        });
        // A retryable error here would invite the caller to run it again.
        assert_eq!(
            exec.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&exec.body)
        );
        assert!(exec.headers.get(header::RETRY_AFTER).is_none());
        let record: serde_json::Value = serde_json::from_slice(&exec.body).unwrap();
        assert_eq!(record["status"], "completed");
        assert_eq!(record["exit_code"], 0);
        assert_eq!(record["stdout"], "ran\n");
        assert_eq!(record["duration_ms"], 3);
        assert!(matches!(
            exec.request,
            tarit_vmm_client::ApiRequest::Exec { .. }
        ));
        // Metered and audited like any completed command.
        assert_eq!(exec.usage, 1);
        assert_eq!(exec.exec_audits, [audit_outcome::OK]);
        assert_eq!(exec.unsaved, 1);
    }

    #[test]
    fn a_timed_out_command_with_an_unsaved_record_keeps_its_outage_answer() {
        // The VMM answers a command it stopped waiting for at its timeout
        // with exit code -1 and the output so far; the guest never confirmed
        // an exit, so it answers exactly as before.
        let exec = execute_with_unsaved_record(tarit_vmm_client::ApiResponse::Exec {
            exit_code: -1,
            stdout: "started\n".into(),
            stderr: String::new(),
            duration_ms: 1000,
        });
        assert_eq!(exec.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            exec.headers.get(header::RETRY_AFTER).unwrap(),
            &cluster::FLEET_OUTAGE_RETRY_AFTER_SECS.to_string()
        );
        assert_eq!(exec.body, br#"{"error":"service unavailable"}"#);
        assert_eq!(exec.usage, 0);
        assert!(exec.exec_audits.is_empty());
        assert_eq!(exec.unsaved, 0);
    }

    #[test]
    #[should_panic(expected = "no exec reached the VM's control socket")]
    fn the_fake_control_socket_fails_a_request_rejected_before_dispatch() {
        let (state, mut writes) = test_state_with_audit();
        let vm = Uuid::new_v4();
        // Another tenant's VM: the request is refused before any exec.
        insert_vm(&state, vm, "tenant-b", VmStatus::Running);
        test_runtime().block_on(execute_through_fake_socket(
            &state,
            &mut writes,
            vm,
            tarit_vmm_client::ApiResponse::Ok,
        ));
    }

    #[test]
    fn an_exec_error_with_an_unsaved_record_keeps_its_outage_answer() {
        // Only a result from the guest is evidence the command ran; a failed
        // exec answers exactly as before.
        let exec = execute_with_unsaved_record(tarit_vmm_client::ApiResponse::Err {
            msg: "injected exec failure".into(),
            code: None,
        });
        assert_eq!(exec.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            exec.headers.get(header::RETRY_AFTER).unwrap(),
            &cluster::FLEET_OUTAGE_RETRY_AFTER_SECS.to_string()
        );
        assert_eq!(exec.body, br#"{"error":"service unavailable"}"#);
        assert!(matches!(
            exec.request,
            tarit_vmm_client::ApiRequest::Exec { .. }
        ));
        assert_eq!(exec.usage, 0);
        assert!(exec.exec_audits.is_empty());
        assert_eq!(exec.unsaved, 0);
    }

    #[test]
    fn postgres_a_completed_command_returns_its_result_while_executions_are_locked() {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|s| !s.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        let Some(url) = url else {
            return;
        };
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let (mut state, mut writes) = test_state_with_audit();
        // Past the record write's deadline, so the answer is not a 504.
        state.config.api_request_timeout_ms = 30_000;
        let vm = Uuid::new_v4();
        insert_vm(&state, vm, "tenant-a", VmStatus::Running);
        let record = state.vm_cache.read().unwrap().get(&vm).unwrap().clone();
        test_runtime().block_on(async {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            fleet.upsert_vm(&record).await.unwrap();
            state.fleet = Some(Arc::clone(&fleet));
            // A write-only stall: ownership still reads, record writes wait.
            let (locker, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
                .await
                .unwrap();
            tokio::spawn(connection);
            locker
                .batch_execute("BEGIN; LOCK TABLE fleet_executions IN ACCESS EXCLUSIVE MODE")
                .await
                .unwrap();
            let started = std::time::Instant::now();
            let exec = execute_through_fake_socket(
                &state,
                &mut writes,
                vm,
                tarit_vmm_client::ApiResponse::Exec {
                    exit_code: 0,
                    stdout: "ran\n".into(),
                    stderr: String::new(),
                    duration_ms: 3,
                },
            )
            .await;
            assert_eq!(
                exec.status,
                StatusCode::OK,
                "{}",
                String::from_utf8_lossy(&exec.body)
            );
            assert!(started.elapsed() >= cluster::FLEET_LOOKUP_DEADLINE);
            assert!(exec.headers.get(header::RETRY_AFTER).is_none());
            let body: serde_json::Value = serde_json::from_slice(&exec.body).unwrap();
            assert_eq!(body["status"], "completed");
            assert_eq!(body["stdout"], "ran\n");
            assert_eq!(exec.usage, 1);
            assert_eq!(exec.exec_audits, [audit_outcome::OK]);
            assert_eq!(exec.unsaved, 1);
            let id = Uuid::parse_str(body["id"].as_str().unwrap()).unwrap();
            let saved = locker
                .query_one(
                    "SELECT count(*) FROM fleet_executions WHERE id = $1",
                    &[&id],
                )
                .await
                .unwrap()
                .get::<_, i64>(0);
            assert_eq!(saved, 0);
            locker.batch_execute("ROLLBACK").await.unwrap();
            // Other tests count this tenant's VMs in the shared store.
            fleet.delete_vm(&record).await.unwrap();
        });
    }

    #[test]
    fn queued_execution_rejects_replaced_vm_before_wake_and_after_gate_wait() {
        let state = test_state();
        test_runtime().block_on(async {
            let id = Uuid::new_v4();
            insert_vm(&state, id, "tenant-a", VmStatus::Running);
            let expected = state.vm_cache.read().unwrap().get(&id).unwrap().clone();
            state
                .supervisor
                .install_test_control_runtime(id, PathBuf::from("must-not-receive-exec.sock"));
            let gate = state.supervisor.operation_gate(id).unwrap();
            let held = gate.lock_owned().await;
            let queued = ops::exec_local(
                &state,
                "tenant-a",
                &expected,
                "private command".into(),
                1000,
                None,
            );
            tokio::pin!(queued);
            assert!(futures_util::poll!(&mut queued).is_pending());
            {
                let mut cache = state.vm_cache.write().unwrap();
                let replacement = cache.get_mut(&id).unwrap();
                replacement.owner_key = Some("tenant-b".into());
                replacement.created_at += time::SignedDuration::seconds(1);
            }
            drop(held);
            assert!(matches!(queued.await, Err(OrchError::Conflict(_))));
            state.vm_cache.write().unwrap().get_mut(&id).unwrap().status = VmStatus::Hibernated;
            assert!(matches!(
                ops::exec_local(
                    &state,
                    "tenant-a",
                    &expected,
                    "private command".into(),
                    1000,
                    None
                )
                .await,
                Err(OrchError::Conflict(_))
            ));
            assert!(state.lifecycle.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn execution_owner_survives_vm_reuse_eviction_and_legacy_rows_fail_closed() {
        let state = test_state();
        let vm = Uuid::new_v4();
        insert_vm(&state, vm, "tenant-a", VmStatus::Running);
        test_runtime().block_on(async {
            let identity = state.config.api_keys.resolve("tenant-a-key").unwrap();
            let record = test_execution(vm, ExecutionStatus::Completed);
            persist_exec(&state, &record, &identity).await.unwrap();
            let mut replacement = state.vm_cache.read().unwrap().get(&vm).unwrap().clone();
            replacement.owner_key = Some("tenant-b".into());
            replacement.created_at += time::SignedDuration::seconds(1);
            state.store.lock().unwrap().delete_vm(vm).unwrap();
            state.store.lock().unwrap().insert_vm(&replacement).unwrap();
            state.vm_cache.write().unwrap().insert(vm, replacement);
            let app = router(state.clone());
            for evict in [false, true] {
                if evict {
                    state.exec_cache.write().unwrap().clear();
                }
                for (key, expected) in [
                    ("tenant-b-key", StatusCode::FORBIDDEN),
                    ("tenant-a-key", StatusCode::OK),
                ] {
                    let response = request_json(
                        app.clone(),
                        "GET",
                        &format!("/v1/executions/{}", record.id),
                        key,
                        serde_json::json!({}),
                    )
                    .await;
                    assert_eq!(response.status(), expected);
                    if expected == StatusCode::OK {
                        let json = response_json(response).await;
                        assert!(json.get("owner_key").is_none());
                        assert!(json.get("vm_created_at").is_none());
                    }
                }
            }
            let mut legacy = test_execution(vm, ExecutionStatus::Completed);
            legacy.owner_key = None;
            legacy.vm_created_at = None;
            state
                .store
                .lock()
                .unwrap()
                .insert_execution(&legacy)
                .unwrap();
            assert_eq!(
                request_json(
                    app,
                    "GET",
                    &format!("/v1/executions/{}", legacy.id),
                    "tenant-b-key",
                    serde_json::json!({})
                )
                .await
                .status(),
                StatusCode::FORBIDDEN
            );
        });
    }

    #[test]
    fn postgres_execution_retention_rejects_rehydration_and_prunes_authority() {
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|s| !s.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        let Some(url) = url else {
            return;
        };
        let mut state = test_state();
        test_runtime().block_on(async {
            state.fleet = Some(Arc::new(
                tarit_fleet::PostgresFleet::connect(&url).await.unwrap(),
            ));
            let identity = state.config.api_keys.resolve("tenant-a-key").unwrap();
            let mut old = test_execution(Uuid::new_v4(), ExecutionStatus::Completed);
            old.updated_at -= time::SignedDuration::hours(48);
            old.created_at = old.updated_at;
            persist_exec(&state, &old, &identity).await.unwrap();
            assert!(state
                .fleet
                .as_ref()
                .unwrap()
                .get_execution(old.id)
                .await
                .unwrap()
                .is_some());
            assert!(!state.exec_cache.read().unwrap().contains_key(&old.id));
            let app = router(state.clone());
            assert_eq!(
                request_json(
                    app,
                    "GET",
                    &format!("/v1/executions/{}", old.id),
                    "tenant-a-key",
                    serde_json::json!({})
                )
                .await
                .status(),
                StatusCode::NOT_FOUND
            );
            assert!(!state.exec_cache.read().unwrap().contains_key(&old.id));
            let recent = test_execution(old.vm_id, ExecutionStatus::Completed);
            persist_exec(&state, &recent, &identity).await.unwrap();
            let mut running = test_execution(old.vm_id, ExecutionStatus::Running);
            running.updated_at = old.updated_at;
            persist_exec(&state, &running, &identity).await.unwrap();
            // Zero means disabled in both polling and cleanup.
            state.config.execution_retention_hours = 0;
            assert!(get_execution(
                State(state.clone()),
                Extension(identity.clone()),
                Path(old.id)
            )
            .await
            .is_ok());
            usage::prune_executions(&state, 0).await;
            assert!(state
                .fleet
                .as_ref()
                .unwrap()
                .get_execution(old.id)
                .await
                .unwrap()
                .is_some());
            state.config.execution_retention_hours = 24;
            usage::prune_executions(&state, 24).await;
            let fleet = state.fleet.as_ref().unwrap();
            assert!(fleet.get_execution(old.id).await.unwrap().is_none());
            assert!(state.store.lock().unwrap().get_execution(old.id).is_err());
            assert!(!state.exec_cache.read().unwrap().contains_key(&old.id));
            for record in [&recent, &running] {
                assert!(fleet.get_execution(record.id).await.unwrap().is_some());
                assert!(state.store.lock().unwrap().get_execution(record.id).is_ok());
            }
            // PG rehydration must not change the immutable local binding's
            // precision and prevent a later terminal transition from persisting.
            assert!(get_execution(
                State(state.clone()),
                Extension(identity.clone()),
                Path(running.id)
            )
            .await
            .is_ok());
            update_exec_status(&state, &identity, running.id, ExecutionStatus::Failed, None)
                .await
                .unwrap();
            assert_eq!(
                state
                    .store
                    .lock()
                    .unwrap()
                    .get_execution(running.id)
                    .unwrap()
                    .status,
                ExecutionStatus::Failed
            );
        });
    }

    #[test]
    fn asynchronous_admission_survives_202_and_queue_wait_expires() {
        let (mut state, mut writes) = test_state_with_audit();
        state.config.api_max_in_flight = 1;
        state.config.api_request_timeout_ms = 2_000;
        state.config.warm_pool.enabled = true;
        let request: CreateVmRequest = serde_json::from_value(serde_json::json!({})).unwrap();
        let vm_id = Uuid::new_v4();
        state
            .supervisor
            .seed_warm_for_test(
                vm_id,
                crate::supervisor::VmSpawnConfig::from_defaults(&state.config, &request),
            )
            .unwrap();
        test_runtime().block_on(async {
            tokio::spawn(async move {
                while let Some(write) = writes.recv().await {
                    if let StoreWrite::VmDurable(_, completion) = write {
                        let _ = completion.send(Ok(()));
                    }
                }
            });
            let app = router(state.clone());
            let created = request_json(
                app.clone(),
                "POST",
                "/v1/vms",
                "tenant-a-key",
                serde_json::json!({}),
            )
            .await;
            assert_eq!(created.status(), StatusCode::CREATED);
            let gate = state.supervisor.operation_gate(vm_id).unwrap();
            let _held = gate.lock_owned().await;
            let command =
                serde_json::json!({"vm_id":vm_id,"command":"echo queued","timeout_ms":3_600_000});
            let first = request_json(
                app.clone(),
                "POST",
                "/v1/execute_async",
                "tenant-a-key",
                command.clone(),
            )
            .await;
            assert_eq!(first.status(), StatusCode::ACCEPTED);
            let first = response_json(first).await;
            let id = Uuid::parse_str(first["id"].as_str().unwrap()).unwrap();
            let second = request_json(
                app.clone(),
                "POST",
                "/v1/execute_async",
                "tenant-a-key",
                command.clone(),
            )
            .await;
            assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(state.exec_cache.read().unwrap().len(), 1);
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if state
                        .exec_cache
                        .read()
                        .unwrap()
                        .get(&id)
                        .is_some_and(|rec| rec.status == ExecutionStatus::Failed)
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            // A queue timeout persists terminal state and releases admission.
            let third =
                request_json(app, "POST", "/v1/execute_async", "tenant-a-key", command).await;
            assert_eq!(third.status(), StatusCode::ACCEPTED);
        });
    }

    fn test_execution(vm_id: Uuid, status: ExecutionStatus) -> ExecutionRecord {
        let now = Timestamp::now();
        ExecutionRecord {
            id: Uuid::new_v4(),
            vm_id,
            owner_key: Some("tenant-a".into()),
            vm_created_at: Some(now),
            command: "echo cached".into(),
            timeout_ms: 1000,
            status,
            exit_code: None,
            stdout: Some("cached output".into()),
            stderr: None,
            duration_ms: None,
            error: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn bounded_execution_cache_preserves_polling_and_status_updates_after_eviction() {
        let state = test_state();
        let vm_id = Uuid::new_v4();
        insert_vm(&state, vm_id, "tenant-a", VmStatus::Running);
        test_runtime().block_on(async {
            let identity = state.config.api_keys.resolve("tenant-a-key").unwrap();
            let original = test_execution(vm_id, ExecutionStatus::Pending);
            persist_exec(&state, &original, &identity).await.unwrap();
            for _ in 0..EXECUTION_CACHE_MAX_ENTRIES {
                cache_execution(&state, &test_execution(vm_id, ExecutionStatus::Completed));
            }
            assert_eq!(
                state.exec_cache.read().unwrap().len(),
                EXECUTION_CACHE_MAX_ENTRIES
            );
            assert!(!state.exec_cache.read().unwrap().contains_key(&original.id));
            let response = request_json(
                router(state.clone()),
                "GET",
                &format!("/v1/executions/{}", original.id),
                "tenant-a-key",
                serde_json::json!({}),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            update_exec_status(
                &state,
                &identity,
                original.id,
                ExecutionStatus::Failed,
                Some("queue expired".into()),
            )
            .await
            .unwrap();
            assert_eq!(
                state
                    .store
                    .lock()
                    .unwrap()
                    .get_execution(original.id)
                    .unwrap()
                    .status,
                ExecutionStatus::Failed
            );
        });
        let mut cache = HashMap::new();
        let one = test_execution(vm_id, ExecutionStatus::Completed);
        let bytes = execution_cache_bytes(&one);
        cache_execution_with_limits(&mut cache, &one, 100, bytes);
        let two = test_execution(vm_id, ExecutionStatus::Completed);
        cache_execution_with_limits(&mut cache, &two, 100, bytes);
        assert_eq!(cache.len(), 1);
        assert!(cache.contains_key(&two.id));
        let mut oversized = test_execution(vm_id, ExecutionStatus::Completed);
        oversized.stdout = Some("x".repeat(bytes * 2));
        cache_execution_with_limits(&mut cache, &oversized, 100, bytes);
        assert!(!cache.contains_key(&oversized.id));
        assert!(cache.values().map(execution_cache_bytes).sum::<usize>() <= bytes);
    }

    #[test]
    fn execution_retention_evicts_cached_output_and_api_returns_not_found() {
        let state = test_state();
        let vm_id = Uuid::new_v4();
        insert_vm(&state, vm_id, "tenant-a", VmStatus::Running);
        let mut execution = test_execution(vm_id, ExecutionStatus::Completed);
        execution.created_at = Timestamp::now() - time::SignedDuration::days(2);
        execution.updated_at = execution.created_at;
        test_runtime().block_on(async {
            let identity = state.config.api_keys.resolve("tenant-a-key").unwrap();
            persist_exec(&state, &execution, &identity).await.unwrap();
            // Simulate a record cached while fresh that aged past retention.
            // New cache insertions already reject expired records immediately.
            state
                .exec_cache
                .write()
                .unwrap()
                .insert(execution.id, execution.clone());
            let (shutdown, receiver) = tokio::sync::watch::channel(None);
            let flusher =
                usage::spawn_outbox_flusher(state.clone(), 1, 90, 24, 0, receiver).unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if !state.exec_cache.read().unwrap().contains_key(&execution.id) {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            shutdown.send(Some("test complete")).unwrap();
            flusher.await.unwrap();
            assert!(state
                .store
                .lock()
                .unwrap()
                .get_execution(execution.id)
                .is_err());
            let response = request_json(
                router(state.clone()),
                "GET",
                &format!("/v1/executions/{}", execution.id),
                "tenant-a-key",
                serde_json::json!({}),
            )
            .await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        });
    }

    #[test]
    fn a_create_without_an_id_is_served_from_the_warm_pool() {
        let (mut state, mut writes) = test_state_with_audit();
        state.config.warm_pool.enabled = true;
        let request: CreateVmRequest = serde_json::from_value(serde_json::json!({})).unwrap();
        let warm_id = Uuid::new_v4();
        state
            .supervisor
            .seed_warm_for_test(
                warm_id,
                crate::supervisor::VmSpawnConfig::from_defaults(&state.config, &request),
            )
            .unwrap();
        let runtime = test_runtime();

        let created = runtime.block_on(async {
            tokio::spawn(async move {
                while let Some(write) = writes.recv().await {
                    if let StoreWrite::VmDurable(_, completion) = write {
                        let _ = completion.send(Ok(()));
                    }
                }
            });
            let response = request_json(
                router(state.clone()),
                "POST",
                "/v1/vms",
                "tenant-a-key",
                serde_json::json!({}),
            )
            .await;
            assert_eq!(response.status(), StatusCode::CREATED);
            response_json(response).await
        });

        assert_eq!(created["id"], warm_id.to_string());
        assert_eq!(created["startup_path"], "warm");
    }

    #[test]
    fn a_warm_only_create_of_a_tenant_at_its_quota_is_told_so() {
        let mut state = test_state();
        state.config.warm_pool.enabled = true;
        let runtime = test_runtime();
        let create = |state: &AppState| {
            let app = router(state.clone());
            let body = serde_json::json!({"warm_only": true});
            async move {
                let answer = request_json(app, "POST", "/v1/vms", "tenant-a-key", body).await;
                answer.status().as_u16()
            }
        };
        // A refusal reserves none of the quota, not even for a moment.
        let statements = Arc::new(Mutex::new(Vec::new()));
        let trace = |to| state.store.lock().unwrap().trace_statements(to).unwrap();
        trace(Some(Arc::clone(&statements)));
        assert_eq!(runtime.block_on(create(&state)), 429);
        trace(None);
        let reserved = |sql: &String| sql.contains("INSERT INTO vm_quota_reservations");
        assert!(!statements.lock().unwrap().iter().any(reserved));
        // With a VM waiting, the quota decides.
        let request = serde_json::from_value(serde_json::json!({})).unwrap();
        let spec = crate::supervisor::VmSpawnConfig::from_defaults(&state.config, &request);
        let waiting = Uuid::new_v4();
        state.supervisor.seed_warm_for_test(waiting, spec).unwrap();
        insert_vm(&state, Uuid::new_v4(), "tenant-a", VmStatus::Running);
        assert_eq!(runtime.block_on(create(&state)), 403);
    }

    #[test]
    fn overloaded_response_includes_retry_after() {
        let response = ApiError(OrchError::Overloaded {
            message: "cluster at capacity".into(),
            retry_after_secs: 7,
        })
        .into_response();

        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("7")
        );
    }

    #[test]
    fn store_conflict_maps_to_http_conflict() {
        let response = ApiError(store_err(tarit_store::StoreError::Conflict(
            "share slug already exists".into(),
        )))
        .into_response();

        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    fn snapshot_artifact(
        owner: &str,
        state: tarit_types::ArtifactReplicationState,
    ) -> tarit_types::ArtifactRecord {
        let now = Timestamp::now();
        tarit_types::ArtifactRecord {
            artifact_id: Uuid::new_v4(),
            owner_key: owner.into(),
            host_id: "test-host".into(),
            storage_locator: format!("/private/{}", Uuid::new_v4()),
            kind: tarit_types::ArtifactKind::VmSnapshot,
            status: tarit_types::ArtifactStatus::Available,
            content_digest: format!("sha256:{}", "1".repeat(64)),
            size_bytes: 4096,
            immutable_image_digest: format!("sha256:{}", "2".repeat(64)),
            agent_digest: format!("sha256:{}", "3".repeat(64)),
            boot_manifest_digest: format!("sha256:{}", "5".repeat(64)),
            parent_artifact_id: None,
            source_vm_id: None,
            creation_revision: 1,
            integrity_manifest_digest: format!("sha256:{}", "4".repeat(64)),
            chunk_size_bytes: 65536,
            chunk_count: 1,
            replication_state: state,
            reference_count: 0,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn branch_api_is_idempotent_tenant_scoped_cas_and_reference_safe() {
        let state = test_state();
        let first = snapshot_artifact("tenant-a", tarit_types::ArtifactReplicationState::Ready);
        let second = snapshot_artifact("tenant-a", tarit_types::ArtifactReplicationState::Ready);
        let pending = snapshot_artifact("tenant-a", tarit_types::ArtifactReplicationState::Pending);
        let foreign = snapshot_artifact("tenant-b", tarit_types::ArtifactReplicationState::Ready);
        {
            let store = state.store.lock().unwrap();
            for artifact in [&first, &second, &pending, &foreign] {
                store.insert_artifact(artifact).unwrap();
            }
        }
        let branch_id = Uuid::new_v4();
        let body = serde_json::json!({
            "branch_id": branch_id,
            "name": "main",
            "head_artifact_id": first.artifact_id,
        });
        let runtime = test_runtime();
        let app = router(state.clone());
        let created = runtime.block_on(request_json(
            app.clone(),
            "POST",
            "/v1/branches",
            "tenant-a-key",
            body.clone(),
        ));
        assert_eq!(created.status(), StatusCode::CREATED);
        let created = runtime.block_on(response_json(created));
        assert_eq!(created["branch_id"], branch_id.to_string());
        assert!(created.get("owner_key").is_none());

        let replay = runtime.block_on(request_json(
            app.clone(),
            "POST",
            "/v1/branches",
            "tenant-a-key",
            body,
        ));
        assert_eq!(replay.status(), StatusCode::OK);
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .get_artifact("tenant-a", first.artifact_id)
                .unwrap()
                .reference_count,
            1
        );

        for key in ["tenant-b-key", "admin-key"] {
            for action in ["restore", "fork"] {
                let response = runtime.block_on(request_json(
                    app.clone(),
                    "POST",
                    &format!("/v1/branches/{branch_id}/{action}"),
                    key,
                    serde_json::json!({}),
                ));
                assert_eq!(response.status(), StatusCode::NOT_FOUND);
            }
        }
        let foreign_get = runtime.block_on(request_json(
            app.clone(),
            "GET",
            &format!("/v1/branches/{branch_id}"),
            "tenant-b-key",
            serde_json::json!({}),
        ));
        assert_eq!(foreign_get.status(), StatusCode::NOT_FOUND);

        for (artifact_id, revision, expected) in [
            (foreign.artifact_id, 1, StatusCode::NOT_FOUND),
            (pending.artifact_id, 1, StatusCode::NOT_FOUND),
            (second.artifact_id, 0, StatusCode::BAD_REQUEST),
            (second.artifact_id, 1, StatusCode::OK),
            (first.artifact_id, 1, StatusCode::CONFLICT),
        ] {
            let response = runtime.block_on(request_json(
                app.clone(),
                "PUT",
                &format!("/v1/branches/{branch_id}"),
                "tenant-a-key",
                serde_json::json!({
                    "expected_revision": revision,
                    "head_artifact_id": artifact_id,
                }),
            ));
            assert_eq!(response.status(), expected);
        }
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .get_artifact("tenant-a", first.artifact_id)
                .unwrap()
                .reference_count,
            0
        );
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .get_artifact("tenant-a", second.artifact_id)
                .unwrap()
                .reference_count,
            1
        );

        let deleted = runtime.block_on(request_json(
            app,
            "DELETE",
            &format!("/v1/branches/{branch_id}"),
            "tenant-a-key",
            serde_json::json!({}),
        ));
        assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .get_artifact("tenant-a", second.artifact_id)
                .unwrap()
                .reference_count,
            0
        );
    }

    #[test]
    fn share_request_json_content_type_accepts_case_insensitive_media_type() {
        let request = Request::builder()
            .header(header::CONTENT_TYPE, "Application/JSON; charset=utf-8")
            .body(Body::from(r#"{"guest_port":8080}"#))
            .unwrap();
        let rt = test_runtime();

        let parsed = rt.block_on(parse_share_json::<serde_json::Value>(request));

        assert_eq!(parsed.ok(), Some(serde_json::json!({"guest_port": 8080})));
        drop(rt);
    }

    #[test]
    fn share_request_json_content_type_rejects_near_prefix_media_type() {
        let request = Request::builder()
            .header(header::CONTENT_TYPE, "application/jsonp; charset=utf-8")
            .body(Body::from(r#"{"guest_port":8080}"#))
            .unwrap();
        let rt = test_runtime();

        let parsed = rt.block_on(parse_share_json::<serde_json::Value>(request));

        assert!(parsed.is_err());
        drop(rt);
    }

    #[test]
    fn volume_create_answers_503_and_writes_nothing_when_the_fleet_store_is_unreachable() {
        let mut state = test_state();
        state.fleet = Some(cluster::unreachable_fleet());
        let app = router(state.clone());
        let runtime = test_runtime();
        let id = Uuid::new_v4();
        let response = runtime.block_on(request_json(
            app,
            "POST",
            "/v1/volumes",
            "tenant-a-key",
            serde_json::json!({
                "id": id,
                "name": format!("workspace-{}", id.simple()),
                "size_bytes": 4 * 1024 * 1024,
                "provider": "local_block",
            }),
        ));
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(response.headers().contains_key(header::RETRY_AFTER));
        assert!(matches!(
            state.store.lock().unwrap().get_volume("tenant-a", id),
            Err(tarit_store::StoreError::NotFound)
        ));
    }

    /// What a client keeps or has deleted is on disk before it is told so: a
    /// host reset right after must not take it back.
    #[test]
    fn a_change_that_must_last_fails_when_it_cannot_be_put_on_disk() {
        let state = test_state();
        let runtime = test_runtime();
        let app = router(state.clone());
        let send = |method: &str, path: &str, body: serde_json::Value| {
            runtime
                .block_on(request_json(
                    app.clone(),
                    method,
                    path,
                    "tenant-a-key",
                    body,
                ))
                .status()
        };
        let fail_next_sync = || {
            let mut faults = state.lifecycle_faults.lock().unwrap();
            assert!(faults.is_empty(), "the last sync was never reached");
            faults.push(LifecycleFault::CommitSync);
        };
        let vm = Uuid::new_v4();
        insert_vm(&state, vm, "tenant-a", VmStatus::Running);
        let volume = Uuid::new_v4();
        let create = serde_json::json!({
            "id": volume, "name": volume.to_string(), "size_bytes": 4 * 1024 * 1024,
        });
        fail_next_sync();
        assert_eq!(
            send("POST", "/v1/volumes", create.clone()),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        // The volume is there, and the retry says so.
        assert_eq!(send("POST", "/v1/volumes", create), StatusCode::OK);

        let share = runtime.block_on(async {
            let request = serde_json::json!({"vm_id": vm, "guest_port": 8080});
            let created =
                request_json(app.clone(), "POST", "/v1/shares", "tenant-a-key", request).await;
            response_json(created).await["id"]
                .as_str()
                .unwrap()
                .to_owned()
        });
        let key = Uuid::new_v4();
        let recording = Uuid::new_v4();
        let artifact = snapshot_artifact("tenant-a", tarit_types::ArtifactReplicationState::Ready);
        let branch = Uuid::new_v4();
        let now = Timestamp::now();
        {
            let store = state.store.lock().unwrap();
            store
                .insert_ssh_key(&tarit_types::SshKeyRecord {
                    id: key,
                    owner_key: "tenant-a".into(),
                    fingerprint: format!("SHA256:{key}"),
                    public_key: "key".into(),
                    key_type: "ssh-ed25519".into(),
                    created_at: now,
                    is_active: true,
                })
                .unwrap();
            let spec = tarit_store::SecretSpec {
                hosts: vec!["api.example.com".into()],
                header: "authorization".into(),
                format: "{value}".into(),
            };
            let sealed = tarit_store::SealedValue {
                nonce: Vec::new(),
                ciphertext: Vec::new(),
            };
            store
                .put_secret("tenant-a", "llm", &spec, now, |_| Ok(sealed))
                .unwrap();
            store
                .insert_recording(&tarit_store::RecordingRecord {
                    id: recording,
                    vm_id: vm,
                    owner_key: "tenant-a".into(),
                    kind: "exec".into(),
                    summary: "true".into(),
                    started_at: now,
                    ended_at: None,
                    bytes: 0,
                    truncated: false,
                })
                .unwrap();
            store.insert_artifact(&artifact).unwrap();
        }
        assert_eq!(
            send(
                "POST",
                "/v1/branches",
                serde_json::json!({
                    "branch_id": branch, "name": "main", "head_artifact_id": artifact.artifact_id,
                }),
            ),
            StatusCode::CREATED
        );
        for path in [
            format!("/v1/volumes/{volume}"),
            format!("/v1/shares/{share}"),
            format!("/v1/ssh-keys/{key}"),
            "/v1/secrets/llm".into(),
            format!("/v1/vms/{vm}/recordings/{recording}"),
            format!("/v1/branches/{branch}"),
        ] {
            fail_next_sync();
            let status = send("DELETE", &path, serde_json::json!({}));
            assert!(status.is_server_error(), "{path}: {status}");
        }
        assert!(state.lifecycle_faults.lock().unwrap().is_empty());
    }

    /// A policy or secret that was changed is not taken back when the change
    /// cannot be put on disk: the caller gets an error, and the new one stays.
    #[test]
    fn a_changed_policy_or_secret_stays_in_force_when_it_cannot_be_put_on_disk() {
        let mut state = test_state();
        state.vault = Arc::new(crate::vault::Vault::for_tests());
        state.config.enable_net = true;
        let runtime = test_runtime();
        let app = router(state.clone());
        let vm = Uuid::new_v4();
        insert_vm(&state, vm, "tenant-a", VmStatus::Hibernated);
        let send = |method: &str, path: &str, body: serde_json::Value| {
            runtime.block_on(async {
                let response = request_json(app.clone(), method, path, "tenant-a-key", body).await;
                (response.status(), response_json(response).await)
            })
        };
        let policy = format!("/v1/vms/{vm}/egress-policy");
        let bound = format!("/v1/vms/{vm}/secrets");
        let secret = serde_json::json!({ "value": "old", "hosts": ["api.example.com"] });
        let ok = |(status, body): (StatusCode, serde_json::Value)| {
            assert!(status.is_success(), "{status}: {body}");
            body
        };
        ok(send(
            "PUT",
            &policy,
            serde_json::json!({
                "expected_revision": 1, "allowlist": ["1.1.1.1"], "allow_existing": true,
            }),
        ));
        ok(send("PUT", "/v1/secrets/llm", secret.clone()));
        ok(send(
            "PUT",
            &bound,
            serde_json::json!({ "secrets": ["llm"] }),
        ));

        for (method, path, body, read, field, now) in [
            (
                "PUT",
                policy.clone(),
                serde_json::json!({
                    "expected_revision": 2, "allowlist": ["8.8.8.8"], "allow_existing": false,
                }),
                &policy,
                "allowlist",
                serde_json::json!(["8.8.8.8"]),
            ),
            (
                "PATCH",
                format!("/v1/egress/vm/{vm}"),
                serde_json::json!({ "allowlist": [], "allow_existing": false }),
                &policy,
                "allowlist",
                serde_json::json!([]),
            ),
            (
                "PUT",
                "/v1/secrets/llm".to_owned(),
                secret,
                &"/v1/secrets/llm".to_owned(),
                "version",
                serde_json::json!(2),
            ),
            (
                "PUT",
                bound.clone(),
                serde_json::json!({ "secrets": [] }),
                &bound,
                "secrets",
                serde_json::json!([]),
            ),
        ] {
            assert_ne!(ok(send("GET", read, serde_json::json!({})))[field], now);
            state
                .lifecycle_faults
                .lock()
                .unwrap()
                .push(LifecycleFault::CommitSync);
            let (status, _) = send(method, &path, body);
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{method} {path}");
            assert!(state.lifecycle_faults.lock().unwrap().is_empty());
            assert_eq!(ok(send("GET", read, serde_json::json!({})))[field], now);
        }
    }

    #[test]
    fn volume_replay_never_releases_a_copy_or_recreates_missing_storage() {
        let state = test_state();
        let app = router(state.clone());
        let runtime = test_runtime();
        let id = Uuid::new_v4();
        let create = || {
            runtime.block_on(request_json(
            app.clone(), "POST", "/v1/volumes", "tenant-a-key",
            serde_json::json!({"id": id, "name": id.to_string(), "size_bytes": 4 * 1024 * 1024}),
        )).status()
        };
        assert_eq!(create(), StatusCode::CREATED);
        let key = state
            .store
            .lock()
            .unwrap()
            .get_volume("tenant-a", id)
            .unwrap()
            .backing_key;
        runtime
            .block_on(reserve_copy_source(&state, "tenant-a", id, key))
            .unwrap();
        assert_eq!(create(), StatusCode::CONFLICT);
        let read = || {
            runtime
                .block_on(read_volume(&state, "tenant-a", id))
                .unwrap()
        };
        assert_eq!(read().status, VolumeStatus::Copying);
        runtime
            .block_on(release_copy_source(&state, "tenant-a", id, key))
            .unwrap();
        let before = read();
        let path = volume_backing(&state, id);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(create(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!path.exists());
        assert_eq!(read(), before);
    }

    /// A rollback prepared before a VM used the destination disk must not
    /// discard what that VM wrote: granting a writable attachment advances
    /// the disk's revision, so the old `expected_revision` is stale.
    fn stale_rollback_after_a_writable_attachment_is_refused(
        state: AppState,
        runtime: tokio::runtime::Runtime,
    ) {
        let app = router(state.clone());
        let identity = state.config.api_keys.resolve("tenant-a-key").unwrap();
        let create = |id: Uuid| {
            let response = runtime.block_on(request_json(
                app.clone(),
                "POST",
                "/v1/volumes",
                "tenant-a-key",
                serde_json::json!({
                    "id": id,
                    "name": format!("rollback-{}", id.simple()),
                    "size_bytes": 4 * 1024 * 1024,
                }),
            ));
            assert_eq!(response.status(), StatusCode::CREATED);
        };
        let (source, target) = (Uuid::new_v4(), Uuid::new_v4());
        create(source);
        create(target);
        let read = |id: Uuid| {
            runtime
                .block_on(read_volume(&state, "tenant-a", id))
                .unwrap()
        };
        let rollback = |expected_revision: u64| {
            runtime.block_on(rollback_volume(
                State(state.clone()),
                Extension(identity.clone()),
                Path(target),
                Json(RollbackVolumeRequest {
                    source_volume_id: source,
                    expected_revision,
                }),
            ))
        };
        let stale = read(target).revision;

        // A VM boots with the disk writable, writes and is deleted.
        let vm_id = Uuid::new_v4();
        insert_vm(&state, vm_id, "tenant-a", VmStatus::Running);
        let vm = state.store.lock().unwrap().get_vm(vm_id).unwrap();
        let attachment = tarit_types::VmVolumeAttachmentRecord {
            vm_id,
            volume_id: target,
            device_index: 0,
            owner_key: "tenant-a".into(),
            mode: tarit_types::VolumeAttachmentMode::ReadWrite,
            volume_generation: read(target).generation,
            created_at: Timestamp::now(),
            backing_key: read(target).backing_key,
        };
        let mut granted = Vec::new();
        for _ in 0..2 {
            // The second bind is a replay and grants nothing new.
            if let Some(fleet) = &state.fleet {
                runtime.block_on(fleet.upsert_vm(&vm)).unwrap();
                runtime
                    .block_on(fleet.bind_vm_volumes(std::slice::from_ref(&attachment)))
                    .unwrap();
            }
            state
                .store
                .lock()
                .unwrap()
                .bind_vm_volumes(std::slice::from_ref(&attachment), true)
                .unwrap();
            granted.push(read(target).revision);
        }
        let path = volume_backing(&state, target);
        let written = b"written by the VM after the revision was read";
        {
            use std::io::{Seek, Write};
            let mut disk = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            disk.seek(std::io::SeekFrom::Start(0)).unwrap();
            disk.write_all(written).unwrap();
            disk.sync_all().unwrap();
        }
        if let Some(fleet) = &state.fleet {
            runtime
                .block_on(fleet.unbind_vm_volumes("tenant-a", vm_id))
                .unwrap();
            runtime.block_on(fleet.delete_vm(&vm)).unwrap();
        }
        state
            .store
            .lock()
            .unwrap()
            .unbind_vm_volumes("tenant-a", vm_id)
            .unwrap();

        let refused = rollback(stale).expect_err("a stale rollback must be refused");
        let (status, body) = runtime.block_on(snapshot_error_response(refused));
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(body.contains("stale rollback revision"), "{body}");
        assert!(std::fs::read(&path).unwrap().starts_with(written));
        assert_eq!(granted, [stale + 1, stale + 1]);

        let fresh = read(target).revision;
        let rolled_back = rollback(fresh).unwrap_or_else(|error| panic!("{}", error.0));
        assert_eq!(rolled_back.0.id, target);
        assert!(!std::fs::read(&path).unwrap().starts_with(written));
        for id in [source, target] {
            let deleted = runtime.block_on(request_json(
                app.clone(),
                "DELETE",
                &format!("/v1/volumes/{id}"),
                "tenant-a-key",
                serde_json::json!({}),
            ));
            assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
        }
    }

    #[test]
    fn stale_volume_rollback_is_refused_after_a_writable_attachment() {
        stale_rollback_after_a_writable_attachment_is_refused(test_state(), test_runtime());
    }

    #[test]
    fn stale_fleet_volume_rollback_is_refused_after_a_writable_attachment() {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        let Some(url) = url else { return };
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut state = test_state();
        let runtime = test_runtime();
        state.fleet = Some(Arc::new(
            runtime
                .block_on(tarit_fleet::PostgresFleet::connect(&url))
                .unwrap(),
        ));
        stale_rollback_after_a_writable_attachment_is_refused(state, runtime);
    }

    #[test]
    fn only_a_live_v020_worker_that_can_attach_the_disk_holds_back_a_rollback() {
        let now = Timestamp::now();
        let host =
            |serves_sandbox_routes: bool, healthy: bool, age_secs: i64| tarit_store::HostRecord {
                serves_sandbox_routes,
                healthy,
                last_heartbeat: now - time::SignedDuration::seconds(age_secs),
                ..tarit_fleet::host_record_from_capacity("old", Uuid::new_v4(), None, None, 0, 0, 0)
            };
        assert!(holds_back_rollback(&host(false, true, 1), now, None));
        assert!(holds_back_rollback(&host(false, true, 1), now, Some("old")));
        for (label, worker, disk_host) in [
            ("upgraded", host(true, true, 1), None),
            ("unhealthy", host(false, false, 1), None),
            ("heartbeat expired", host(false, true, 20), None),
            (
                "another host's local disk",
                host(false, true, 1),
                Some("new"),
            ),
        ] {
            assert!(!holds_back_rollback(&worker, now, disk_host), "{label}");
        }
    }

    #[test]
    fn a_disk_rollback_waits_until_every_worker_that_can_attach_it_is_upgraded() {
        // A v0.2.0 worker attaches a disk writable without advancing its
        // revision, so while one that can attach the disk is alive, a
        // matching revision does not show the disk is unwritten.
        let Some(url) = postgres_test_url() else {
            return;
        };
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut state = test_state();
        // Shared disks are placed by this configuration. An empty endpoint
        // makes the provider fail to open, the first step after the check,
        // so a rollback that passes the check stops there with nothing
        // changed and without an NFS server.
        state.config.shared_block = Some(crate::config::SharedBlockConfig {
            kind: crate::config::SharedBlockProviderKind::NfsV4_1,
            security: tarit_volume::NfsSecurityFlavor::Sys,
            endpoint: String::new(),
            export: "/tarit".into(),
            mount_root: std::env::temp_dir().join(format!("tarit-nfs-{}", Uuid::new_v4())),
            max_size_bytes: 4 * MIN_BLOCK_VOLUME_BYTES,
            operation_timeout_ms: 1_000,
        });
        let identity = state.config.api_keys.resolve("tenant-a-key").unwrap();
        let runtime = test_runtime();
        let fleet = Arc::new(
            runtime
                .block_on(tarit_fleet::PostgresFleet::connect(&url))
                .unwrap(),
        );
        state.fleet = Some(Arc::clone(&fleet));
        let now = Timestamp::now();
        let shared = |name: &str| VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            name: format!("{name}-{}", Uuid::new_v4().simple()),
            provider: "nfs_v4_1_block".into(),
            storage_class: VolumeStorageClass::Block,
            size_bytes: MIN_BLOCK_VOLUME_BYTES,
            status: VolumeStatus::Available,
            capabilities: VolumeCapabilities {
                read_only_many: false,
                read_write_once: true,
                read_write_many: false,
                snapshots: true,
                clones: true,
            },
            host_id: None,
            region: Some("local".into()),
            zone: None,
            generation: 1,
            revision: 1,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint: None,
            backing_key: None,
        };
        let (source, target) = (shared("source"), shared("target"));
        for disk in [&source, &target] {
            runtime.block_on(fleet.insert_volume(disk)).unwrap();
        }
        let rollback = |source: Uuid, target: Uuid, expected_revision: u64| {
            runtime.block_on(async {
                match rollback_volume(
                    State(state.clone()),
                    Extension(identity.clone()),
                    Path(target),
                    Json(RollbackVolumeRequest {
                        source_volume_id: source,
                        expected_revision,
                    }),
                )
                .await
                {
                    Ok(Json(disk)) => Ok(disk.id),
                    Err(error) => Err(snapshot_error_response(error).await),
                }
            })
        };
        let stored = |id: Uuid| {
            let disk = runtime.block_on(fleet.get_volume("tenant-a", id)).unwrap();
            (disk.status, disk.revision)
        };
        let unchanged = [(VolumeStatus::Available, 1); 2];

        // A v0.2.0 worker, alive, with its own heartbeat statement.
        let mut old = tarit_fleet::host_record_from_capacity(
            &format!("v020-attacher-{}", Uuid::new_v4()),
            Uuid::new_v4(),
            None,
            Some("http://127.0.0.1:9".into()),
            0,
            0,
            0,
        );
        runtime.block_on(fleet.upsert_host_as_v0_2_0(&old)).unwrap();
        let (status, body) = rollback(source.id, target.id, 1).unwrap_err();
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("every worker is upgraded"), "{body}");
        assert_eq!([stored(source.id), stored(target.id)], unchanged);

        // Not alive, or upgraded: the rollback goes on as before.
        let passes = |label: &str| {
            let (status, body) = rollback(source.id, target.id, 1).unwrap_err();
            // The provider cannot open: an internal error, whose text is
            // not shown.
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{label}: {body}");
            assert_eq!([stored(source.id), stored(target.id)], unchanged, "{label}");
        };
        old.healthy = false;
        runtime.block_on(fleet.upsert_host_as_v0_2_0(&old)).unwrap();
        passes("unhealthy v0.2.0 worker");
        old.healthy = true;
        runtime.block_on(fleet.upsert_host(&old)).unwrap();
        passes("upgraded worker");

        // A host-local disk is attached only on its own host, so a v0.2.0
        // worker elsewhere does not hold its rollback.
        runtime.block_on(fleet.upsert_host_as_v0_2_0(&old)).unwrap();
        let app = router(state.clone());
        let local = [Uuid::new_v4(), Uuid::new_v4()];
        for id in local {
            let response = runtime.block_on(request_json(
                app.clone(),
                "POST",
                "/v1/volumes",
                "tenant-a-key",
                serde_json::json!({
                    "id": id,
                    "name": format!("local-{}", id.simple()),
                    "size_bytes": 4 * 1024 * 1024,
                }),
            ));
            assert_eq!(response.status(), StatusCode::CREATED);
        }
        let revision = runtime
            .block_on(read_volume(&state, "tenant-a", local[1]))
            .unwrap()
            .revision;
        assert_eq!(rollback(local[0], local[1], revision), Ok(local[1]));

        old.healthy = false;
        runtime.block_on(fleet.upsert_host_as_v0_2_0(&old)).unwrap();
        for id in local {
            let deleted = runtime.block_on(request_json(
                app.clone(),
                "DELETE",
                &format!("/v1/volumes/{id}"),
                "tenant-a-key",
                serde_json::json!({}),
            ));
            assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
        }
        for disk in [&source, &target] {
            let deleting = runtime
                .block_on(fleet.begin_volume_delete(
                    "tenant-a",
                    disk.id,
                    VolumeStatus::Available,
                    1,
                    None,
                    Timestamp::now(),
                ))
                .unwrap();
            runtime
                .block_on(fleet.delete_volume_metadata(
                    "tenant-a",
                    disk.id,
                    deleting.revision,
                    None,
                ))
                .unwrap();
        }
    }

    #[test]
    fn volume_rollback_is_audited_with_an_action_released_sdks_read() {
        // v0.2.0 SDKs decode the audit action as a closed set that has
        // `rollback` but no volume-specific action.
        let (state, mut writes) = test_state_with_audit();
        let app = router(state.clone());
        let runtime = test_runtime();
        let identity = state.config.api_keys.resolve("tenant-a-key").unwrap();
        let (source, target) = (Uuid::new_v4(), Uuid::new_v4());
        for id in [source, target] {
            let response = runtime.block_on(request_json(
                app.clone(),
                "POST",
                "/v1/volumes",
                "tenant-a-key",
                serde_json::json!({
                    "id": id,
                    "name": format!("audited-{}", id.simple()),
                    "size_bytes": 4 * 1024 * 1024,
                }),
            ));
            assert_eq!(response.status(), StatusCode::CREATED);
        }
        let expected_revision = runtime
            .block_on(read_volume(&state, "tenant-a", target))
            .unwrap()
            .revision;
        let _rolled_back = runtime
            .block_on(rollback_volume(
                State(state.clone()),
                Extension(identity),
                Path(target),
                Json(RollbackVolumeRequest {
                    source_volume_id: source,
                    expected_revision,
                }),
            ))
            .unwrap_or_else(|error| panic!("{}", error.0));
        let detail = format!("volume_id={target};source_volume_id={source}");
        let mut events = Vec::new();
        while let Ok(write) = writes.try_recv() {
            if let StoreWrite::Audit(event) = write {
                if event.detail.as_deref() == Some(detail.as_str()) {
                    events.push(event);
                }
            }
        }
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, audit_action::ROLLBACK);
        assert_eq!(events[0].outcome, audit_outcome::OK);
        assert_eq!(events[0].vm_id, None);
        for id in [source, target] {
            let deleted = runtime.block_on(request_json(
                app.clone(),
                "DELETE",
                &format!("/v1/volumes/{id}"),
                "tenant-a-key",
                serde_json::json!({}),
            ));
            assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
        }
    }

    #[test]
    fn volume_api_is_idempotent_tenant_scoped_private_and_physically_deletes() {
        let state = test_state();
        let app = router(state.clone());
        let runtime = test_runtime();
        let id = Uuid::new_v4();
        let body = serde_json::json!({
            "id": id,
            "name": format!("workspace-{}", id.simple()),
            "size_bytes": 4 * 1024 * 1024,
            "provider": "local_block",
        });

        let created = runtime.block_on(request_json(
            app.clone(),
            "POST",
            "/v1/volumes",
            "tenant-a-key",
            body.clone(),
        ));
        let created_status = created.status();
        let created = runtime.block_on(response_json(created));
        assert_eq!(created_status, StatusCode::CREATED, "{created}");
        assert_eq!(created["id"], id.to_string());
        assert_eq!(created["status"], "available");
        assert_eq!(created["storage_class"], "block");
        for private in ["owner_key", "host_id", "last_error", "private_path"] {
            assert!(
                created.get(private).is_none(),
                "public volume leaked {private}"
            );
        }

        let replay = runtime.block_on(request_json(
            app.clone(),
            "POST",
            "/v1/volumes",
            "tenant-a-key",
            body,
        ));
        assert_eq!(replay.status(), StatusCode::OK);

        let foreign = runtime.block_on(request_json(
            app.clone(),
            "GET",
            &format!("/v1/volumes/{id}"),
            "tenant-b-key",
            serde_json::json!({}),
        ));
        assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
        for key in ["tenant-b-key", "admin-key"] {
            for mode in ["read_only", "read_write"] {
                let attach = runtime.block_on(request_json(
                    app.clone(),
                    "POST",
                    "/v1/vms",
                    key,
                    serde_json::json!({"volumes":[{"volume_id":id,"mode":mode}]}),
                ));
                assert_eq!(attach.status(), StatusCode::NOT_FOUND, "{mode}");
            }
        }
        let foreign_delete = runtime.block_on(request_json(
            app.clone(),
            "DELETE",
            &format!("/v1/volumes/{id}"),
            "tenant-b-key",
            serde_json::json!({}),
        ));
        assert_eq!(foreign_delete.status(), StatusCode::NOT_FOUND);

        let private_path = volume_backing(&state, id);
        assert!(private_path.is_file());
        let deleted = runtime.block_on(request_json(
            app.clone(),
            "DELETE",
            &format!("/v1/volumes/{id}"),
            "tenant-a-key",
            serde_json::json!({}),
        ));
        assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
        assert!(!private_path.exists());
        assert!(matches!(
            state.store.lock().unwrap().get_volume("tenant-a", id),
            Err(tarit_store::StoreError::NotFound)
        ));

        let invalid_id = Uuid::new_v4();
        let invalid = runtime.block_on(request_json(
            app,
            "POST",
            "/v1/volumes",
            "tenant-a-key",
            serde_json::json!({
                "id": invalid_id,
                "name": "too-small",
                "size_bytes": 4096,
            }),
        ));
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
        assert!(matches!(
            state
                .store
                .lock()
                .unwrap()
                .get_volume("tenant-a", invalid_id),
            Err(tarit_store::StoreError::NotFound)
        ));
    }

    #[test]
    fn a_volume_cannot_be_created_as_a_clone_of_itself() {
        let state = test_state();
        let app = router(state.clone());
        let runtime = test_runtime();
        let source = Uuid::new_v4();
        let body = |id: Uuid, source_volume_id: Option<Uuid>| {
            serde_json::json!({
                "id": id,
                "name": format!("workspace-{}", id.simple()),
                "size_bytes": 4 * 1024 * 1024,
                "provider": "local_block",
                "source_volume_id": source_volume_id,
            })
        };
        let post = |body: serde_json::Value| {
            runtime.block_on(request_json(
                app.clone(),
                "POST",
                "/v1/volumes",
                "tenant-a-key",
                body,
            ))
        };
        assert_eq!(post(body(source, None)).status(), StatusCode::CREATED);

        // Same name and size as the source, so only the id check stops it
        // from replaying the source as its own "copy".
        let itself = post(body(source, Some(source)));
        let status = itself.status();
        let error = runtime.block_on(response_json(itself));
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        let stored = state
            .store
            .lock()
            .unwrap()
            .get_volume("tenant-a", source)
            .unwrap();
        assert_eq!(stored.status, VolumeStatus::Available);

        // A clone with its own id, and a replay of it, answer as before.
        let clone = Uuid::new_v4();
        let created = post(body(clone, Some(source)));
        let created_status = created.status();
        let created = runtime.block_on(response_json(created));
        assert_eq!(created_status, StatusCode::CREATED, "{created}");
        assert_eq!(post(body(clone, Some(source))).status(), StatusCode::OK);
    }

    const IMMUTABLE_CONFLICT: &str = r#"{"error":"conflict: volume id or name already exists with different immutable properties"}"#;

    /// Post a volume create and return its status and body.
    fn post_volume(
        state: &AppState,
        runtime: &tokio::runtime::Runtime,
        key: &str,
        body: serde_json::Value,
    ) -> (StatusCode, String) {
        let response = runtime.block_on(request_json(
            router(state.clone()),
            "POST",
            "/v1/volumes",
            key,
            body,
        ));
        let status = response.status();
        let body = runtime
            .block_on(to_bytes(response.into_body(), usize::MAX))
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    /// The keyed file holding disk `id`'s storage; without one, the name a
    /// disk recorded before backing keys has.
    fn volume_backing(state: &AppState, id: Uuid) -> PathBuf {
        let dir = state.config.images_dir.join("volumes");
        let prefix = format!("{id}.");
        std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .find(|name| {
                name.strip_prefix(&prefix)
                    .and_then(|rest| rest.strip_suffix(".block"))
                    .is_some_and(|key| Uuid::parse_str(key).is_ok())
            })
            .map_or_else(|| dir.join(format!("{id}.block")), |name| dir.join(name))
    }

    fn mark_backing(state: &AppState, id: Uuid, marker: &[u8]) {
        use std::io::Write;
        let mut disk = std::fs::OpenOptions::new()
            .write(true)
            .open(volume_backing(state, id))
            .unwrap();
        disk.write_all(marker).unwrap();
        disk.sync_all().unwrap();
    }

    /// Record an `available` local volume with its backing, as an earlier
    /// create (or an older taritd) would have left it.
    fn seed_volume(
        state: &AppState,
        runtime: &tokio::runtime::Runtime,
        id: Uuid,
        snapshot: bool,
        host_id: Option<&str>,
        init_fingerprint: Option<String>,
    ) -> VolumeRecord {
        let provider = crate::volume_provider::open(&state.config, "local_block").unwrap();
        let capabilities = provider.capabilities();
        // What PostgreSQL keeps, so the seed compares equal to a fleet read.
        let now = Timestamp::now().to_microsecond_precision();
        let volume = VolumeRecord {
            id,
            owner_key: "tenant-a".into(),
            name: format!("seeded-{}", id.simple()),
            provider: "local_block".into(),
            storage_class: VolumeStorageClass::Block,
            size_bytes: 4 * 1024 * 1024,
            status: VolumeStatus::Available,
            capabilities: VolumeCapabilities {
                read_only_many: capabilities.read_only_many,
                read_write_once: !snapshot && capabilities.read_write_once,
                read_write_many: !snapshot && capabilities.read_write_many,
                snapshots: capabilities.snapshots,
                clones: capabilities.clones,
            },
            host_id: host_id.map(str::to_owned),
            region: Some(state.config.region.clone()),
            zone: Some(state.config.zone.clone()),
            generation: 1,
            revision: 2,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint,
            backing_key: None,
        };
        if let Some(fleet) = &state.fleet {
            runtime.block_on(fleet.insert_volume(&volume)).unwrap();
        }
        state.store.lock().unwrap().insert_volume(&volume).unwrap();
        provider
            .create(
                crate::volume_provider::backing_name(&volume),
                volume.size_bytes,
            )
            .unwrap();
        volume
    }

    fn fleet_test_state(runtime: &tokio::runtime::Runtime) -> Option<AppState> {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        let mut state = test_state();
        state.fleet = Some(Arc::new(
            runtime
                .block_on(tarit_fleet::PostgresFleet::connect(&url?))
                .unwrap(),
        ));
        Some(state)
    }

    /// Run a volume scenario on a single node, then with a PostgreSQL fleet.
    fn on_both_stores(scenario: fn(AppState, &tokio::runtime::Runtime)) {
        let runtime = test_runtime();
        scenario(test_state(), &runtime);
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(state) = fleet_test_state(&runtime) {
            scenario(state, &runtime);
        }
    }

    /// Reusing a volume's id and name for another source used to answer
    /// 200 with the original contents.
    fn reused_volume_id_with_another_source(state: AppState, runtime: &tokio::runtime::Runtime) {
        let post = |body: serde_json::Value| post_volume(&state, runtime, "tenant-a-key", body);
        let (source, id) = (Uuid::new_v4(), Uuid::new_v4());
        let size = 4 * 1024 * 1024;
        let name = format!("workspace-{}", id.simple());
        // The shape a v0.2.0 client sends.
        let blank = serde_json::json!({"id": id, "name": name, "size_bytes": size});
        let (status, body) = post(serde_json::json!({
            "id": source, "name": format!("source-{}", source.simple()), "size_bytes": size,
        }));
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (status, body) = post(blank.clone());
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert!(!body.contains("init_fingerprint"), "{body}");
        let marker = b"written into the blank disk";
        mark_backing(&state, id, marker);
        let before = runtime
            .block_on(read_volume(&state, "tenant-a", id))
            .unwrap();

        for other in [
            serde_json::json!({"id": id, "name": name, "source_volume_id": source}),
            serde_json::json!({"id": id, "name": name, "size_bytes": size, "source_volume_id": source}),
        ] {
            assert_eq!(
                post(other),
                (StatusCode::CONFLICT, IMMUTABLE_CONFLICT.to_owned())
            );
        }
        // A source today's checks refuse gets that refusal first, as a disk
        // never made does; one they accept gets the conflict.
        let fresh = Uuid::new_v4();
        let never_made = post(serde_json::json!({
            "id": fresh, "name": format!("never-{}", fresh.simple()), "source_image": "@default",
        }));
        let expected = if never_made.0.is_success() {
            (StatusCode::CONFLICT, IMMUTABLE_CONFLICT.to_owned())
        } else {
            never_made
        };
        assert_eq!(
            post(serde_json::json!({"id": id, "name": name, "source_image": "@default"})),
            expected
        );
        assert!(std::fs::read(volume_backing(&state, id))
            .unwrap()
            .starts_with(marker));
        let read = |id| {
            runtime
                .block_on(read_volume(&state, "tenant-a", id))
                .unwrap()
        };
        assert_eq!(read(id), before);
        assert_eq!(read(source).status, VolumeStatus::Available);

        // The original request still replays; without a size it is refused
        // exactly as before.
        let (status, body) = post(blank);
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!body.contains("init_fingerprint"), "{body}");
        assert_eq!(
            post(serde_json::json!({"id": id, "name": name})),
            (
                StatusCode::BAD_REQUEST,
                r#"{"error":"bad request: a blank volume needs size_bytes"}"#.to_owned()
            )
        );
        assert_eq!(read(id), before);

        // A v0.2.0-shaped clone is created, then replays.
        let clone = Uuid::new_v4();
        let v0_2_0_clone = serde_json::json!({
            "id": clone, "name": format!("clone-{}", clone.simple()),
            "size_bytes": size, "source_volume_id": source,
        });
        assert_eq!(post(v0_2_0_clone.clone()).0, StatusCode::CREATED);
        assert_eq!(post(v0_2_0_clone).0, StatusCode::OK);
        assert_eq!(
            post(serde_json::json!({"id": clone, "name": format!("clone-{}", clone.simple())})),
            (
                StatusCode::BAD_REQUEST,
                r#"{"error":"bad request: a blank volume needs size_bytes"}"#.to_owned()
            )
        );
        assert_eq!(
            post(serde_json::json!({
                "id": clone, "name": format!("clone-{}", clone.simple()), "size_bytes": size,
            })),
            (StatusCode::CONFLICT, IMMUTABLE_CONFLICT.to_owned())
        );
    }

    #[test]
    fn a_volume_id_reused_for_another_source_is_refused() {
        on_both_stores(reused_volume_id_with_another_source);
    }

    /// Rows from before the fingerprint, or with one this version did not
    /// write, answer every request exactly as before.
    fn unmarked_volume_rows(state: AppState, runtime: &tokio::runtime::Runtime) {
        let post = |body: serde_json::Value| post_volume(&state, runtime, "tenant-a-key", body);
        let source = Uuid::new_v4();
        let size = 4 * 1024 * 1024;
        let (status, body) = post(serde_json::json!({
            "id": source, "name": format!("source-{}", source.simple()), "size_bytes": size,
        }));
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let host = state.config.host_id.clone();
        for stored in [
            None,
            Some(format!(
                "v1;kind=volume;source={};vm=;snapshot=0",
                source.to_string().to_uppercase()
            )),
            Some("v1;kind=blank;source=;vm=;snapshot=0;".to_owned()),
            Some("v1;kind=image;source=ubuntu;vm=;snapshot=0".to_owned()),
            Some("v2;kind=blank;source=;vm=;snapshot=0".to_owned()),
        ] {
            let id = Uuid::new_v4();
            let seeded = seed_volume(&state, runtime, id, false, Some(&host), stored.clone());
            let marker = b"written before the replay";
            mark_backing(&state, id, marker);
            for body in [
                serde_json::json!({"id": id, "name": seeded.name, "size_bytes": size}),
                serde_json::json!({"id": id, "name": seeded.name, "source_volume_id": source}),
            ] {
                let (status, answer) = post(body);
                assert_eq!(status, StatusCode::OK, "{stored:?} {answer}");
            }
            let row = runtime
                .block_on(read_volume(&state, "tenant-a", id))
                .unwrap();
            assert_eq!(row, seeded, "{stored:?}");
            assert!(std::fs::read(volume_backing(&state, id))
                .unwrap()
                .starts_with(marker));
        }
    }

    #[test]
    fn unmarked_volume_rows_answer_as_before() {
        on_both_stores(unmarked_volume_rows);
    }

    /// Another tenant reusing an id sees what it saw before fingerprints,
    /// whatever the owner's row records.
    fn foreign_volume_id_reuse(state: AppState, runtime: &tokio::runtime::Runtime) {
        let size = 4 * 1024 * 1024;
        let own_source = Uuid::new_v4();
        let (status, body) = post_volume(
            &state,
            runtime,
            "tenant-b-key",
            serde_json::json!({
                "id": own_source, "name": format!("source-{}", own_source.simple()), "size_bytes": size,
            }),
        );
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let marked = Uuid::new_v4();
        let name = format!("workspace-{}", marked.simple());
        let (status, body) = post_volume(
            &state,
            runtime,
            "tenant-a-key",
            serde_json::json!({"id": marked, "name": name, "size_bytes": size}),
        );
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let host = state.config.host_id.clone();
        let legacy = seed_volume(&state, runtime, Uuid::new_v4(), false, Some(&host), None);
        let expected = if state.fleet.is_some() {
            (StatusCode::CONFLICT, IMMUTABLE_CONFLICT.to_owned())
        } else {
            (
                StatusCode::NOT_FOUND,
                r#"{"error":"not found: record not found"}"#.to_owned(),
            )
        };
        for (id, name) in [(marked, name), (legacy.id, legacy.name)] {
            for body in [
                serde_json::json!({"id": id, "name": name, "size_bytes": size}),
                serde_json::json!({"id": id, "name": name, "source_volume_id": own_source}),
                serde_json::json!({"id": id, "name": "other-name", "size_bytes": size}),
            ] {
                assert_eq!(post_volume(&state, runtime, "tenant-b-key", body), expected);
            }
        }

        // Another tenant's id with a name this tenant already uses answers
        // as an unused id with that name does, and so does this tenant's
        // own id paired with the name of its other disk.
        let own_name = format!("source-{}", own_source.simple());
        let named = |id: Uuid| {
            post_volume(
                &state,
                runtime,
                "tenant-b-key",
                serde_json::json!({"id": id, "name": own_name, "size_bytes": size}),
            )
        };
        let conflict = (StatusCode::CONFLICT, IMMUTABLE_CONFLICT.to_owned());
        assert_eq!(named(Uuid::new_v4()), conflict);
        assert_eq!(named(marked), conflict);
        assert_eq!(named(legacy.id), conflict);
        let second = Uuid::new_v4();
        let (status, body) = post_volume(
            &state,
            runtime,
            "tenant-b-key",
            serde_json::json!({"id": second, "name": format!("second-{}", second.simple()), "size_bytes": size}),
        );
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(named(second), conflict);
    }

    #[test]
    fn another_tenant_reusing_a_volume_id_sees_what_it_saw_before() {
        on_both_stores(foreign_volume_id_reuse);
    }

    #[test]
    fn volume_init_fingerprint_is_canonical_and_only_its_exact_form_counts() {
        let (id, source, vm) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let request = |body: serde_json::Value| -> CreateVolumeRequest {
            let mut fields = serde_json::json!({"id": id, "name": "disk"});
            fields
                .as_object_mut()
                .unwrap()
                .extend(body.as_object().unwrap().clone());
            serde_json::from_value(fields).unwrap()
        };
        let image = "v1;kind=image;source=ubuntu:latest;vm=;snapshot=0".to_owned();
        let cases = [
            (
                serde_json::json!({"size_bytes": 4096}),
                Some("v1;kind=blank;source=;vm=;snapshot=0".to_owned()),
            ),
            (
                serde_json::json!({"source_image": "ubuntu"}),
                Some(image.clone()),
            ),
            (
                serde_json::json!({"source_image": " ubuntu "}),
                Some(image.clone()),
            ),
            (
                serde_json::json!({"source_image": "ubuntu:latest"}),
                Some(image),
            ),
            (
                serde_json::json!({"source_image": "team/Ubuntu:24.04"}),
                Some("v1;kind=image;source=team/Ubuntu:24.04;vm=;snapshot=0".to_owned()),
            ),
            (
                serde_json::json!({"source_image": "@default"}),
                Some("v1;kind=image;source=@default;vm=;snapshot=0".to_owned()),
            ),
            (
                serde_json::json!({"source_volume_id": source}),
                Some(format!("v1;kind=volume;source={source};vm=;snapshot=0")),
            ),
            (
                serde_json::json!({"source_volume_id": source, "snapshot": true}),
                Some(format!("v1;kind=volume;source={source};vm=;snapshot=1")),
            ),
            (
                serde_json::json!({"source_volume_id": source, "source_vm_id": vm, "snapshot": true}),
                Some(format!(
                    "v1;kind=vm_disk;source={source};vm={vm};snapshot=1"
                )),
            ),
            (
                serde_json::json!({"source_volume_id": source, "source_vm_id": vm}),
                Some(format!(
                    "v1;kind=vm_disk;source={source};vm={vm};snapshot=0"
                )),
            ),
            // What today's checks refuse has no fingerprint.
            (serde_json::json!({"snapshot": true}), None),
            (
                serde_json::json!({"source_image": "ubuntu", "snapshot": true}),
                None,
            ),
            (
                serde_json::json!({"source_image": "ubuntu", "source_volume_id": source}),
                None,
            ),
            (serde_json::json!({"source_vm_id": vm}), None),
            (serde_json::json!({"source_volume_id": id}), None),
            (
                serde_json::json!({"name": "no spaces", "size_bytes": 4096}),
                None,
            ),
            (serde_json::json!({"source_image": "a:b:c"}), None),
            (serde_json::json!({"source_image": " @default"}), None),
        ];
        for (body, expected) in cases {
            let fingerprint = volume_init_fingerprint(&request(body.clone()));
            assert_eq!(fingerprint, expected, "{body}");
            if let Some(fingerprint) = fingerprint {
                assert_eq!(
                    definite_volume_init(Some(&fingerprint)),
                    Some(fingerprint.as_str())
                );
            }
        }
        for stored in [
            String::new(),
            "v1;".into(),
            "v2;kind=blank;source=;vm=;snapshot=0".into(),
            "v1;kind=blank;source=;vm=;snapshot=1".into(),
            "v1;kind=blank;source=;vm=;snapshot=2".into(),
            "v1;kind=blank;source=x;vm=;snapshot=0".into(),
            "v1;kind=blank;source=;vm=;snapshot=0;".into(),
            "v1;kind=other;source=;vm=;snapshot=0".into(),
            "v1;kind=image;source=ubuntu;vm=;snapshot=0".into(),
            "v1;kind=image;source=;vm=;snapshot=0".into(),
            "v1;kind=image;source=ubuntu:latest;vm=;snapshot=1".into(),
            format!("v1;kind=image;source=ubuntu:latest;vm={vm};snapshot=0"),
            format!("v1;kind=volume;source={source};vm=;snap"),
            format!("v1;kind=volume;source={source}"),
            format!("v1;kind=volume;source={};vm=;snapshot=0", source.simple()),
            format!(
                "v1;kind=volume;source={};vm=;snapshot=0",
                source.to_string().to_uppercase()
            ),
            format!("v1;kind=volume;source={source};vm={vm};snapshot=0"),
            format!("v1;kind=vm_disk;source={source};vm=;snapshot=1"),
            format!("v1;kind=vm_disk;source=;vm={vm};snapshot=1"),
            format!("V1;KIND=VOLUME;SOURCE={source};VM=;SNAPSHOT=0"),
        ] {
            assert_eq!(definite_volume_init(Some(&stored)), None, "{stored}");
        }
        assert_eq!(definite_volume_init(None), None);
    }

    /// Removes the fleet VM and retires the host a PostgreSQL test recorded,
    /// also when the test panics, so a failure cannot leave a VM that counts
    /// against another test's quota or a healthy host other tests route to.
    /// It uses its own connection: the test's runtime may be unwinding.
    struct FleetLeftovers {
        url: String,
        vms: Vec<VmRecord>,
        hosts: Vec<tarit_store::HostRecord>,
    }

    impl Drop for FleetLeftovers {
        fn drop(&mut self) {
            let (url, vms) = (self.url.clone(), std::mem::take(&mut self.vms));
            let hosts = std::mem::take(&mut self.hosts);
            let _ = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let fleet = tarit_fleet::PostgresFleet::unmigrated(&url).unwrap();
                    for vm in &vms {
                        if let Some(owner) = &vm.owner_key {
                            let _ = fleet.unbind_vm_volumes(owner, vm.id).await;
                        }
                        let _ = fleet.delete_vm(vm).await;
                    }
                    for mut host in hosts {
                        host.healthy = false;
                        let _ = fleet.upsert_host(&host).await;
                    }
                });
            })
            .join();
        }
    }

    /// One round of two clones of one source sent at once: the answers and
    /// the destination rows left behind.
    type CloneRound = (Vec<(StatusCode, String)>, Vec<Option<VolumeRecord>>);

    const COPY_BUSY: &str = "is attached or being copied; try again later";

    /// The answers a copy gets when another copy holds its source: refused
    /// at the reservation, or already at the source check.
    fn lost_the_source(status: StatusCode, body: &str) -> bool {
        status == StatusCode::CONFLICT
            && (body.contains(COPY_BUSY) || body.contains("is copying, not available"))
    }

    /// Rounds of two clones of one source sent at once, into two new disks
    /// or twice into the same one. After every round the source is
    /// `available` in every store; at the end it can still be copied,
    /// attached and deleted, and so can every destination left.
    fn simultaneous_clones(
        fleet: bool,
        same_destination: bool,
        rounds: usize,
    ) -> (Vec<CloneRound>, Vec<(Uuid, StatusCode)>) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let state = if fleet {
            match fleet_test_state(&runtime) {
                Some(state) => state,
                None => return (Vec::new(), Vec::new()),
            }
        } else {
            test_state()
        };
        let app = router(state.clone());
        let post = |app: Router, id: Uuid, source: Option<Uuid>| async move {
            let body = match source {
                Some(source) => serde_json::json!({
                    "id": id, "name": format!("clone-{}", id.simple()), "source_volume_id": source,
                }),
                None => serde_json::json!({
                    "id": id, "name": format!("source-{}", id.simple()), "size_bytes": 4 * 1024 * 1024,
                }),
            };
            let response = request_json(app, "POST", "/v1/volumes", "tenant-a-key", body).await;
            let status = response.status();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8_lossy(&body).into_owned())
        };
        let source_available = |source: Uuid| {
            let local = state
                .store
                .lock()
                .unwrap()
                .get_volume("tenant-a", source)
                .unwrap();
            let authoritative = runtime
                .block_on(read_volume(&state, "tenant-a", source))
                .unwrap();
            (local.status, authoritative.status)
                == (VolumeStatus::Available, VolumeStatus::Available)
        };
        let source = Uuid::new_v4();
        assert_eq!(
            runtime.block_on(post(app.clone(), source, None)).0,
            StatusCode::CREATED
        );
        let mut results = Vec::new();
        for _ in 0..rounds {
            let first = Uuid::new_v4();
            let ids = [
                first,
                if same_destination {
                    first
                } else {
                    Uuid::new_v4()
                },
            ];
            let answers = runtime.block_on(async {
                let barrier = Arc::new(tokio::sync::Barrier::new(2));
                let tasks = ids.map(|id| {
                    let (app, barrier) = (app.clone(), Arc::clone(&barrier));
                    tokio::spawn(async move {
                        barrier.wait().await;
                        post(app, id, Some(source)).await
                    })
                });
                let mut answers = Vec::new();
                for task in tasks {
                    answers.push(task.await.unwrap());
                }
                answers
            });
            let rows: Vec<_> = ids
                .iter()
                .map(|id| runtime.block_on(read_volume(&state, "tenant-a", *id)).ok())
                .collect();
            assert!(
                source_available(source),
                "the source stayed reserved: {answers:?}"
            );
            results.push((answers, rows));
        }
        // The source still copies, attaches and deletes.
        let copy = Uuid::new_v4();
        assert_eq!(
            runtime.block_on(post(app.clone(), copy, Some(source))).0,
            StatusCode::CREATED
        );
        let vm_id = Uuid::new_v4();
        insert_vm(&state, vm_id, "tenant-a", VmStatus::Running);
        let vm = state.store.lock().unwrap().get_vm(vm_id).unwrap();
        let attachment = tarit_types::VmVolumeAttachmentRecord {
            vm_id,
            volume_id: source,
            device_index: 0,
            owner_key: "tenant-a".into(),
            mode: tarit_types::VolumeAttachmentMode::ReadWrite,
            volume_generation: 1,
            created_at: Timestamp::now(),
            backing_key: state
                .store
                .lock()
                .unwrap()
                .get_volume("tenant-a", source)
                .unwrap()
                .backing_key,
        };
        if let Some(fleet) = &state.fleet {
            let _leftovers = FleetLeftovers {
                url: std::env::var("TARIT_TEST_DATABASE_URL").unwrap(),
                vms: vec![vm.clone()],
                hosts: Vec::new(),
            };
            runtime.block_on(fleet.upsert_vm(&vm)).unwrap();
            runtime
                .block_on(fleet.bind_vm_volumes(std::slice::from_ref(&attachment)))
                .unwrap();
            runtime
                .block_on(fleet.unbind_vm_volumes("tenant-a", vm_id))
                .unwrap();
            runtime.block_on(fleet.delete_vm(&vm)).unwrap();
        }
        {
            let store = state.store.lock().unwrap();
            store
                .bind_vm_volumes(std::slice::from_ref(&attachment), true)
                .unwrap();
            store.unbind_vm_volumes("tenant-a", vm_id).unwrap();
        }
        let delete = |id: Uuid| {
            runtime
                .block_on(request_json(
                    app.clone(),
                    "DELETE",
                    &format!("/v1/volumes/{id}"),
                    "tenant-a-key",
                    serde_json::json!({}),
                ))
                .status()
        };
        let left: std::collections::BTreeSet<Uuid> = results
            .iter()
            .flat_map(|(_, rows)| rows.iter().flatten().map(|row| row.id))
            .chain([copy, source])
            .collect();
        let undeletable: Vec<_> = left
            .iter()
            .filter_map(|id| {
                let status = delete(*id);
                (status != StatusCode::NO_CONTENT).then_some((*id, status))
            })
            .collect();
        println!(
            "fleet={fleet} same_destination={same_destination}: {} of {} disks could not be deleted",
            undeletable.len(),
            left.len()
        );
        (results, undeletable)
    }

    /// Per-outcome counts over the rounds, printed for the record.
    fn clone_round_counts(label: &str, rounds: &[CloneRound]) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for (answers, rows) in rounds {
            let mut statuses: Vec<_> = answers.iter().map(|(status, _)| status.as_u16()).collect();
            statuses.sort_unstable();
            *counts.entry(format!("answers {statuses:?}")).or_default() += 1;
            if answers.iter().any(|(_, body)| body.contains(COPY_BUSY)) {
                *counts.entry("a reservation refused".into()).or_default() += 1;
            }
            let mut seen = std::collections::BTreeSet::new();
            for row in rows.iter().flatten().filter(|row| seen.insert(row.id)) {
                *counts
                    .entry(format!("row {}", row.status.as_str()))
                    .or_default() += 1;
            }
        }
        println!("{label} ({} rounds): {counts:?}", rounds.len());
        counts
    }

    /// Two different copies of one source at once: the one that loses the
    /// source records nothing and says to try again; no `creating` row is
    /// left behind that DELETE refuses.
    fn assert_simultaneous_clones_leave_no_stranded_disk(fleet: bool) {
        let (rounds, undeletable) = simultaneous_clones(fleet, false, 200);
        if rounds.is_empty() {
            return;
        }
        let counts = clone_round_counts(&format!("different, fleet={fleet}"), &rounds);
        assert!(undeletable.is_empty(), "{undeletable:?}");
        assert!(
            counts.contains_key("a reservation refused"),
            "no round refused a source reservation, so nothing was tested"
        );
        for (answers, rows) in &rounds {
            for ((status, body), row) in answers.iter().zip(rows) {
                if lost_the_source(*status, body) {
                    assert!(row.is_none(), "{body} {row:?}");
                } else {
                    assert_eq!(*status, StatusCode::CREATED, "{body}");
                    let row = row.as_ref().unwrap();
                    assert_eq!(row.status, VolumeStatus::Available, "{row:?}");
                }
            }
        }
    }

    #[test]
    fn simultaneous_clones_of_one_source_leave_no_stranded_disk() {
        assert_simultaneous_clones_leave_no_stranded_disk(false);
    }

    #[test]
    fn simultaneous_fleet_clones_of_one_source_leave_no_stranded_disk() {
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        assert_simultaneous_clones_leave_no_stranded_disk(true);
    }

    /// A copy into a new disk that is refused after it took its source (here
    /// its name is taken) gives the source back and records nothing.
    fn refused_copy_releases_its_source(state: AppState, runtime: &tokio::runtime::Runtime) {
        let post = |body: serde_json::Value| post_volume(&state, runtime, "tenant-a-key", body);
        let size = 4 * 1024 * 1024;
        let (source, taken) = (Uuid::new_v4(), Uuid::new_v4());
        for (id, name) in [(source, "source"), (taken, "taken")] {
            let (status, body) = post(serde_json::json!({
                "id": id, "name": format!("{name}-{}", id.simple()), "size_bytes": size,
            }));
            assert_eq!(status, StatusCode::CREATED, "{body}");
        }
        let copy = Uuid::new_v4();
        assert_eq!(
            post(serde_json::json!({
                "id": copy, "name": format!("taken-{}", taken.simple()), "source_volume_id": source,
            })),
            (StatusCode::CONFLICT, IMMUTABLE_CONFLICT.to_owned())
        );
        assert!(runtime
            .block_on(read_volume(&state, "tenant-a", copy))
            .is_err());
        let source_row = runtime
            .block_on(read_volume(&state, "tenant-a", source))
            .unwrap();
        assert_eq!(source_row.status, VolumeStatus::Available);
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .get_volume("tenant-a", source)
                .unwrap()
                .status,
            VolumeStatus::Available
        );
        let (status, body) = post(serde_json::json!({
            "id": copy, "name": format!("copy-{}", copy.simple()), "source_volume_id": source,
        }));
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    #[test]
    fn a_refused_copy_gives_its_source_back() {
        on_both_stores(refused_copy_releases_its_source);
    }

    /// A copy that waited for its source while its disk was finished by
    /// another request and then deleted, or deleted and recorded again,
    /// writes nothing: no file is left where a later disk with that id would
    /// find it, and a disk recorded again is left to its own request.
    fn copy_into_a_changed_disk(
        state: AppState,
        runtime: &tokio::runtime::Runtime,
        recorded_again: bool,
    ) {
        let size = 4 * 1024 * 1024;
        let host = state.config.host_id.clone();
        let make = |key: &str, marker: &[u8]| {
            let id = Uuid::new_v4();
            let (status, body) = post_volume(
                &state,
                runtime,
                key,
                serde_json::json!({"id": id, "name": format!("source-{}", id.simple()), "size_bytes": size}),
            );
            assert_eq!(status, StatusCode::CREATED, "{body}");
            mark_backing(&state, id, marker);
            id
        };
        let first = make("tenant-a-key", b"contents of the first source");
        // The disk as an earlier identical request recorded it.
        let template = seed_volume(&state, runtime, Uuid::new_v4(), false, Some(&host), None);
        let id = Uuid::new_v4();
        let disk = VolumeRecord {
            id,
            name: format!("copy-{}", id.simple()),
            status: VolumeStatus::Creating,
            revision: 1,
            init_fingerprint: Some(format!("v1;kind=volume;source={first};vm=;snapshot=0")),
            backing_key: Some(Uuid::new_v4()),
            ..template
        };
        if let Some(fleet) = &state.fleet {
            runtime.block_on(fleet.insert_volume(&disk)).unwrap();
        }
        state.store.lock().unwrap().insert_volume(&disk).unwrap();
        let copy = serde_json::json!({"id": id, "name": disk.name, "source_volume_id": first});
        // This request waits before it takes the source.
        let pause = ops::pause_lifecycle(&state, LifecyclePause::VolumeCopy);
        let app = router(state.clone());
        let body = copy.clone();
        let waiting = runtime.spawn(async move {
            let response = request_json(app, "POST", "/v1/volumes", "tenant-a-key", body).await;
            let status = response.status();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        });
        runtime.block_on(pause.entered.notified());
        state
            .lifecycle_pauses
            .lock()
            .unwrap()
            .remove(&LifecyclePause::VolumeCopy);
        let (status, body) = post_volume(&state, runtime, "tenant-a-key", copy);
        assert!(
            [StatusCode::OK, StatusCode::CREATED].contains(&status),
            "{body}"
        );
        let deleted = runtime.block_on(request_json(
            router(state.clone()),
            "DELETE",
            &format!("/v1/volumes/{id}"),
            "tenant-a-key",
            serde_json::json!({}),
        ));
        assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
        let again = recorded_again.then(|| {
            let other = make("tenant-a-key", b"contents of another source");
            let now = Timestamp::now().to_microsecond_precision();
            let again = VolumeRecord {
                init_fingerprint: Some(format!("v1;kind=volume;source={other};vm=;snapshot=0")),
                created_at: now,
                updated_at: now,
                ..disk.clone()
            };
            if let Some(fleet) = &state.fleet {
                runtime.block_on(fleet.insert_volume(&again)).unwrap();
            }
            state.store.lock().unwrap().insert_volume(&again).unwrap();
            again
        });
        pause.release.notify_one();
        let answer = runtime.block_on(waiting).unwrap();
        assert!(!volume_backing(&state, id).exists(), "{answer:?}");
        if let Some(again) = again {
            assert_eq!(
                answer,
                (
                    StatusCode::CONFLICT,
                    r#"{"error":"conflict: stale volume transition"}"#.to_owned()
                )
            );
            let row = runtime
                .block_on(read_volume(&state, "tenant-a", id))
                .unwrap();
            assert_eq!(row, again);
            return;
        }
        assert_eq!(answer.0, StatusCode::NOT_FOUND, "{}", answer.1);
        // Another tenant's disk with this id holds its own source's bytes.
        let theirs = make("tenant-b-key", b"contents of tenant-b's source");
        let (status, body) = post_volume(
            &state,
            runtime,
            "tenant-b-key",
            serde_json::json!({"id": id, "name": format!("copy-{}", id.simple()), "source_volume_id": theirs}),
        );
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert!(std::fs::read(volume_backing(&state, id))
            .unwrap()
            .starts_with(b"contents of tenant-b's source"));
    }

    fn copy_into_a_deleted_disk(state: AppState, runtime: &tokio::runtime::Runtime) {
        copy_into_a_changed_disk(state, runtime, false);
    }

    fn copy_into_a_disk_recorded_again(state: AppState, runtime: &tokio::runtime::Runtime) {
        copy_into_a_changed_disk(state, runtime, true);
    }

    #[test]
    fn a_copy_into_a_deleted_disk_writes_nothing() {
        on_both_stores(copy_into_a_deleted_disk);
    }

    #[test]
    fn a_copy_into_a_disk_recorded_again_writes_nothing() {
        on_both_stores(copy_into_a_disk_recorded_again);
    }

    /// A copy that finds its disk changed answers that, even when its
    /// source cannot be given back: the source is left to a restart.
    #[test]
    fn a_stale_copy_keeps_its_answer_when_its_source_cannot_be_released() {
        let runtime = test_runtime();
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Only the fleet's release can fail: the local one skips a missing row.
        let Some(state) = fleet_test_state(&runtime) else {
            return;
        };
        let fleet = state.fleet.clone().unwrap();
        let size = 4 * 1024 * 1024;
        let source = Uuid::new_v4();
        let (status, body) = post_volume(
            &state,
            &runtime,
            "tenant-a-key",
            serde_json::json!({"id": source, "name": format!("source-{}", source.simple()), "size_bytes": size}),
        );
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let host = state.config.host_id.clone();
        let template = seed_volume(&state, &runtime, Uuid::new_v4(), false, Some(&host), None);
        let id = Uuid::new_v4();
        let disk = VolumeRecord {
            id,
            name: format!("copy-{}", id.simple()),
            status: VolumeStatus::Creating,
            revision: 1,
            init_fingerprint: Some(format!("v1;kind=volume;source={source};vm=;snapshot=0")),
            backing_key: Some(Uuid::new_v4()),
            ..template
        };
        runtime.block_on(fleet.insert_volume(&disk)).unwrap();
        state.store.lock().unwrap().insert_volume(&disk).unwrap();
        let pause = ops::pause_lifecycle(&state, LifecyclePause::VolumeCopyCheck);
        let app = router(state.clone());
        let copy = serde_json::json!({"id": id, "name": disk.name, "source_volume_id": source});
        let waiting = runtime.spawn(async move {
            let response = request_json(app, "POST", "/v1/volumes", "tenant-a-key", copy).await;
            let status = response.status();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        });
        runtime.block_on(pause.entered.notified());
        // While the source is held, the disk moves on and the source's row
        // goes away, so giving the source back fails.
        let transition = |id, from: VolumeStatus, revision, to| {
            runtime
                .block_on(
                    fleet.transition_volume(
                        "tenant-a",
                        id,
                        VolumeTransition {
                            expected_status: from,
                            expected_revision: revision,
                            status: to,
                            last_error: None,
                            updated_at: Timestamp::now(),
                            expected_backing_key: runtime
                                .block_on(fleet.get_volume("tenant-a", id))
                                .unwrap()
                                .backing_key,
                        },
                    ),
                )
                .unwrap()
        };
        transition(id, VolumeStatus::Creating, 1, VolumeStatus::Error);
        let held = runtime
            .block_on(fleet.get_volume("tenant-a", source))
            .unwrap();
        assert_eq!(held.status, VolumeStatus::Copying);
        let deleting = transition(
            source,
            VolumeStatus::Copying,
            held.revision,
            VolumeStatus::Deleting,
        );
        runtime
            .block_on(fleet.delete_volume_metadata(
                "tenant-a",
                source,
                deleting.revision,
                deleting.backing_key,
            ))
            .unwrap();
        pause.release.notify_one();
        let answer = runtime.block_on(waiting).unwrap();
        assert_eq!(
            answer,
            (
                StatusCode::CONFLICT,
                r#"{"error":"conflict: stale volume transition"}"#.to_owned()
            )
        );
        assert!(!volume_backing(&state, id).exists());
    }

    /// The same clone sent twice at once makes one disk: at least one
    /// caller is told it exists, the other at worst to try again, and the
    /// disk ends `available` with this source recorded.
    fn assert_a_clone_sent_twice_at_once_is_created(fleet: bool) {
        let (rounds, undeletable) = simultaneous_clones(fleet, true, 200);
        if rounds.is_empty() {
            return;
        }
        clone_round_counts(&format!("identical, fleet={fleet}"), &rounds);
        assert!(undeletable.is_empty(), "{undeletable:?}");
        for (answers, rows) in &rounds {
            assert!(
                answers
                    .iter()
                    .any(|(status, _)| [StatusCode::CREATED, StatusCode::OK].contains(status)),
                "{answers:?}"
            );
            for (status, body) in answers {
                assert!(
                    [StatusCode::CREATED, StatusCode::OK].contains(status)
                        || lost_the_source(*status, body),
                    "{status} {body}"
                );
            }
            let row = rows[0].as_ref().expect("the clone exists");
            assert_eq!(row.status, VolumeStatus::Available, "{row:?}");
            assert!(
                row.init_fingerprint
                    .as_deref()
                    .is_some_and(|init| init.starts_with("v1;kind=volume;")),
                "{row:?}"
            );
        }
    }

    #[test]
    fn a_clone_sent_twice_at_once_is_created() {
        assert_a_clone_sent_twice_at_once_is_created(false);
    }

    #[test]
    fn a_fleet_clone_sent_twice_at_once_is_created() {
        let _guard = API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        assert_a_clone_sent_twice_at_once_is_created(true);
    }

    #[test]
    fn unknown_api_key_returns_401() {
        let app = router(test_state());
        let rt = test_runtime();
        let response = rt
            .block_on(
                app.clone().oneshot(
                    Request::builder()
                        .uri("/v1/vms")
                        .header("X-API-Key", "unknown")
                        .body(Body::empty())
                        .unwrap(),
                ),
            )
            .unwrap();
        drop(rt);

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn restore_and_wake_require_the_source_tenant_for_every_role() {
        let state = test_state();
        let snapshot = snapshot_fixture(&state, "tenant-b", false);
        let id = Uuid::new_v4();
        insert_vm(&state, id, "tenant-b", VmStatus::Hibernated);
        let app = router(state);
        let rt = test_runtime();
        for key in ["tenant-a-key", "admin-key"] {
            let response = rt.block_on(request_json(
                app.clone(),
                "POST",
                "/v1/restore",
                key,
                serde_json::json!({"snapshot_id":snapshot.snapshot_id}),
            ));
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            let wake = rt.block_on(request_json(
                app.clone(),
                "POST",
                &format!("/v1/vms/{id}/resume"),
                key,
                serde_json::json!({}),
            ));
            assert_eq!(wake.status(), StatusCode::FORBIDDEN);
        }
    }

    #[test]
    fn live_fork_rejects_foreign_and_nonrunning_sources_before_vmm_access() {
        let state = test_state();
        let foreign = Uuid::new_v4();
        let paused = Uuid::new_v4();
        insert_vm(&state, foreign, "tenant-b", VmStatus::Running);
        insert_vm(&state, paused, "tenant-a", VmStatus::Paused);
        let app = router(state);
        let rt = test_runtime();

        for key in ["tenant-a-key", "admin-key"] {
            for action in ["fork", "snapshot", "hibernate"] {
                let response = rt.block_on(request_json(
                    app.clone(),
                    "POST",
                    &format!("/v1/vms/{foreign}/{action}"),
                    key,
                    serde_json::json!({}),
                ));
                assert_eq!(response.status(), StatusCode::FORBIDDEN, "{action}");
            }
        }

        let paused_response = rt.block_on(request_json(
            app,
            "POST",
            &format!("/v1/vms/{paused}/fork"),
            "tenant-a-key",
            serde_json::json!({}),
        ));
        assert_eq!(paused_response.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn fleet_fork_incarnation_fence_uses_postgres_microsecond_precision() {
        let persisted = Timestamp::from_timestamp(1_700_000_000, 123_456_000).unwrap();
        let local_cache = Timestamp::from_timestamp(1_700_000_000, 123_456_789).unwrap();
        assert!(fork_child_incarnation_matches(true, persisted, local_cache));
        assert!(!fork_child_incarnation_matches(
            false,
            persisted,
            local_cache
        ));
    }

    #[test]
    fn interrupted_live_fork_recovers_and_replays_exact_child_without_source() {
        let state = test_state();
        let source_id = Uuid::new_v4();
        let child_id = Uuid::new_v4();
        let now = Timestamp::now();
        let operation = ForkOperationRecord {
            child_vm_id: child_id,
            source_vm_id: source_id,
            owner_key: "tenant-a".into(),
            source_host_id: state.config.host_id.clone(),
            target_host_id: state.config.host_id.clone(),
            target_boot_session_id: Some(state.config.host_session_id),
            status: ForkOperationStatus::Preparing,
            child_created_at: None,
            created_at: now,
            updated_at: now,
        };
        {
            let store = state.store.lock().unwrap();
            assert_eq!(
                store
                    .claim_fork_operation(&operation, 2, now + time::SignedDuration::minutes(1))
                    .unwrap(),
                tarit_store::ForkOperationClaimOutcome::New
            );
        }
        insert_vm(&state, child_id, "tenant-a", VmStatus::Running);
        let child_created_at = state
            .vm_cache
            .read()
            .unwrap()
            .get(&child_id)
            .unwrap()
            .created_at;
        let state_check = state.clone();
        let app = router(state);
        let rt = test_runtime();
        let replay = rt.block_on(request_json(
            app.clone(),
            "POST",
            &format!("/v1/vms/{source_id}/fork"),
            "tenant-a-key",
            serde_json::json!({"id": child_id}),
        ));
        assert_eq!(replay.status(), StatusCode::OK);
        let recovered = state_check
            .store
            .lock()
            .unwrap()
            .get_fork_operation(child_id)
            .unwrap()
            .unwrap();
        assert_eq!(recovered.status, ForkOperationStatus::Committed);
        assert_eq!(recovered.child_created_at, Some(child_created_at));

        let replay_again = rt.block_on(request_json(
            app.clone(),
            "POST",
            &format!("/v1/vms/{source_id}/fork"),
            "tenant-a-key",
            serde_json::json!({"id": child_id}),
        ));
        assert_eq!(replay_again.status(), StatusCode::OK);

        let wrong_source = rt.block_on(request_json(
            app.clone(),
            "POST",
            &format!("/v1/vms/{}/fork", Uuid::new_v4()),
            "tenant-a-key",
            serde_json::json!({"id": child_id}),
        ));
        assert_eq!(wrong_source.status(), StatusCode::CONFLICT);

        let foreign = rt.block_on(request_json(
            app.clone(),
            "POST",
            &format!("/v1/vms/{source_id}/fork"),
            "tenant-b-key",
            serde_json::json!({"id": child_id}),
        ));
        assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn failed_local_fork_replays_as_conflict_only_for_its_owner_and_source() {
        let state = test_state();
        let source = Uuid::new_v4();
        let child = Uuid::new_v4();
        let now = Timestamp::now();
        let operation = ForkOperationRecord {
            child_vm_id: child,
            source_vm_id: source,
            owner_key: "tenant-a".into(),
            source_host_id: state.config.host_id.clone(),
            target_host_id: state.config.host_id.clone(),
            target_boot_session_id: Some(state.config.host_session_id),
            status: ForkOperationStatus::Preparing,
            child_created_at: None,
            created_at: now,
            updated_at: now,
        };
        state
            .store
            .lock()
            .unwrap()
            .claim_fork_operation(&operation, 3, now + time::SignedDuration::minutes(1))
            .unwrap();
        let app = router(state.clone());
        let rt = test_runtime();
        let replay = |source, key| {
            rt.block_on(request_json(
                app.clone(),
                "POST",
                &format!("/v1/vms/{source}/fork"),
                key,
                serde_json::json!({"id": child}),
            ))
        };

        insert_vm(&state, child, "tenant-a", VmStatus::Creating);
        assert_eq!(
            replay(source, "tenant-a-key").status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let mut record = state.store.lock().unwrap().get_vm(child).unwrap();
        record.status = VmStatus::Error;
        record.revision += 1;
        record.updated_at = Timestamp::now();
        state.store.lock().unwrap().insert_vm(&record).unwrap();
        state.vm_cache.write().unwrap().insert(child, record);
        for _ in 0..2 {
            let response = replay(source, "tenant-a-key");
            assert_eq!(response.status(), StatusCode::CONFLICT);
            let body = rt
                .block_on(to_bytes(response.into_body(), usize::MAX))
                .unwrap();
            assert!(std::str::from_utf8(&body)
                .unwrap()
                .contains("use a new child id"));
        }
        assert_eq!(replay(source, "admin-key").status(), StatusCode::NOT_FOUND);
        let response = replay(Uuid::new_v4(), "tenant-a-key");
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = rt
            .block_on(to_bytes(response.into_body(), usize::MAX))
            .unwrap();
        assert!(std::str::from_utf8(&body)
            .unwrap()
            .contains("bound to source"));
    }

    #[test]
    fn interrupted_live_fork_is_reclaimed_only_by_a_new_session_on_its_target() {
        let state = test_state();
        let source_id = Uuid::new_v4();
        let child_id = Uuid::new_v4();
        let now = Timestamp::now();
        insert_vm(&state, source_id, "tenant-a", VmStatus::Running);
        let old_session = Uuid::new_v4();
        assert_ne!(old_session, state.config.host_session_id);
        let operation = ForkOperationRecord {
            child_vm_id: child_id,
            source_vm_id: source_id,
            owner_key: "tenant-a".into(),
            source_host_id: state.config.host_id.clone(),
            target_host_id: state.config.host_id.clone(),
            target_boot_session_id: Some(old_session),
            status: ForkOperationStatus::Preparing,
            child_created_at: None,
            created_at: now,
            updated_at: now,
        };
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .claim_fork_operation(&operation, 2, now + time::SignedDuration::minutes(1))
                .unwrap(),
            tarit_store::ForkOperationClaimOutcome::New
        );

        let state_check = state.clone();
        let app = router(state);
        let rt = test_runtime();
        let response = rt.block_on(request_json(
            app,
            "POST",
            &format!("/v1/vms/{source_id}/fork"),
            "tenant-a-key",
            serde_json::json!({"id": child_id}),
        ));
        assert_ne!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            state_check
                .store
                .lock()
                .unwrap()
                .get_fork_operation(child_id)
                .unwrap()
                .unwrap()
                .target_boot_session_id,
            Some(state_check.config.host_session_id)
        );

        let foreign_target_child = Uuid::new_v4();
        let foreign_target = ForkOperationRecord {
            child_vm_id: foreign_target_child,
            target_host_id: "another-target".into(),
            target_boot_session_id: Some(old_session),
            ..operation
        };
        state_check
            .store
            .lock()
            .unwrap()
            .claim_fork_operation(
                &foreign_target,
                2,
                Timestamp::now() + time::SignedDuration::minutes(1),
            )
            .unwrap();
        let response = rt.block_on(request_json(
            router(state_check),
            "POST",
            &format!("/v1/vms/{source_id}/fork"),
            "tenant-a-key",
            serde_json::json!({"id": foreign_target_child}),
        ));
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn unknown_route_returns_404_without_auth() {
        let app = router(test_state());
        let rt = test_runtime();

        // An unauthenticated request to an unknown path (e.g. a share host
        // pointed at the control listener) must not be dispatched and must not
        // require a credential to receive a not-found answer.
        let unknown = rt
            .block_on(
                app.clone().oneshot(
                    Request::builder()
                        .uri("/")
                        .header(header::HOST, "some-share.shares.example.test")
                        .body(Body::empty())
                        .unwrap(),
                ),
            )
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

        // A known protected route without a credential still requires auth.
        let protected = rt
            .block_on(
                app.clone().oneshot(
                    Request::builder()
                        .uri("/v1/vms")
                        .body(Body::empty())
                        .unwrap(),
                ),
            )
            .unwrap();
        assert_eq!(protected.status(), StatusCode::UNAUTHORIZED);
        drop(rt);
    }

    #[test]
    fn user_lists_only_own_tenant_vms_admin_lists_all() {
        let state = test_state();
        let tenant_a_id = Uuid::new_v4();
        insert_vm(&state, tenant_a_id, "tenant-a", VmStatus::Running);
        insert_vm(&state, Uuid::new_v4(), "tenant-b", VmStatus::Running);
        let app = router(state);
        let rt = test_runtime();

        let user_response = rt
            .block_on(
                app.clone().oneshot(
                    Request::builder()
                        .uri("/v1/vms")
                        .header("X-API-Key", "tenant-a-key")
                        .body(Body::empty())
                        .unwrap(),
                ),
            )
            .unwrap();
        assert_eq!(user_response.status(), StatusCode::OK);
        let body = rt
            .block_on(to_bytes(user_response.into_body(), usize::MAX))
            .unwrap();
        let user_vms: Vec<PublicVmRecord> = serde_json::from_slice(&body).unwrap();
        assert_eq!(user_vms.len(), 1);
        assert_eq!(user_vms[0].id, tenant_a_id);
        let user_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        for internal_field in [
            "host_id",
            "owner_key",
            "api_key_id",
            "kernel_path",
            "rootfs_path",
            "cmdline",
            "socket_path",
            "pid",
        ] {
            assert!(
                user_json[0].get(internal_field).is_none(),
                "public VM response leaked {internal_field}"
            );
        }

        let admin_response = rt
            .block_on(
                app.clone().oneshot(
                    Request::builder()
                        .uri("/v1/vms")
                        .header("X-API-Key", "admin-key")
                        .body(Body::empty())
                        .unwrap(),
                ),
            )
            .unwrap();
        assert_eq!(admin_response.status(), StatusCode::OK);
        let body = rt
            .block_on(to_bytes(admin_response.into_body(), usize::MAX))
            .unwrap();
        let admin_vms: Vec<PublicVmRecord> = serde_json::from_slice(&body).unwrap();
        assert_eq!(admin_vms.len(), 2);
        drop(rt);
    }

    #[test]
    fn unauthorized_flood_is_bounded_without_draining_tenant_rate_limit() {
        let mut state = test_state();
        state.config.api_requests_per_second = 1;
        let app = router(state);
        let rt = test_runtime();

        let first = rt
            .block_on(
                app.clone().oneshot(
                    Request::builder()
                        .uri("/v1/vms")
                        .body(Body::empty())
                        .unwrap(),
                ),
            )
            .unwrap();
        assert_eq!(first.status(), StatusCode::UNAUTHORIZED);

        let second = rt
            .block_on(
                app.clone().oneshot(
                    Request::builder()
                        .uri("/v1/vms")
                        .body(Body::empty())
                        .unwrap(),
                ),
            )
            .unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        let authenticated = rt
            .block_on(
                app.oneshot(
                    Request::builder()
                        .uri("/v1/vms")
                        .header("X-API-Key", "tenant-a-key")
                        .body(Body::empty())
                        .unwrap(),
                ),
            )
            .unwrap();
        assert_eq!(authenticated.status(), StatusCode::OK);
        drop(rt);
    }

    #[test]
    fn busy_vm_controls_release_admission_without_mutating_the_vm() {
        let (mut state, _writes) = test_state_with_audit();
        state.config.api_max_in_flight = 4;
        state.config.api_request_timeout_ms = 100;
        let id = Uuid::new_v4();
        insert_vm(&state, id, "tenant-a", VmStatus::Running);
        state
            .supervisor
            .install_test_control_runtime(id, PathBuf::from("must-not-receive-controls.sock"));
        let before = state.vm_cache.read().unwrap().get(&id).unwrap().clone();
        let app = router(state.clone());
        test_runtime().block_on(async {
            // Models committed lifecycle work holding the operation gate.
            // DELETE may cancel registered exec, but must preserve this work.
            let held = state
                .supervisor
                .operation_gate(id)
                .unwrap()
                .lock_owned()
                .await;
            let vm = request_json(
                app.clone(),
                "GET",
                &format!("/v1/vms/{id}"),
                "tenant-a-key",
                serde_json::json!({}),
            )
            .await;
            assert_eq!(vm.status(), StatusCode::OK);
            for _ in 0..3 {
                for (method, suffix, body) in [
                    ("GET", "/balloon", serde_json::json!({})),
                    ("PUT", "/balloon", serde_json::json!({"target_mib": 0})),
                    ("POST", "/snapshot", serde_json::json!({"diff": false})),
                    ("POST", "/pause", serde_json::json!({})),
                    ("POST", "/suspend", serde_json::json!({})),
                    ("POST", "/hibernate", serde_json::json!({})),
                    ("DELETE", "", serde_json::json!({})),
                ] {
                    let response = request_json(
                        app.clone(),
                        method,
                        &format!("/v1/vms/{id}{suffix}"),
                        "tenant-a-key",
                        body,
                    )
                    .await;
                    assert_eq!(response.status(), StatusCode::CONFLICT, "{method} {suffix}");
                }
            }
            let other = request_json(
                app.clone(),
                "GET",
                "/v1/vms",
                "tenant-b-key",
                serde_json::json!({}),
            )
            .await;
            assert_eq!(other.status(), StatusCode::OK);
            let after = state.vm_cache.read().unwrap().get(&id).unwrap().clone();
            assert_eq!(before.status, after.status);
            assert_eq!(before.revision, after.revision);
            assert!(state
                .supervisor
                .operation_gate(id)
                .unwrap()
                .try_lock_owned()
                .is_err());
            drop(held);
            // The gate and its existing owner survive every rejected request.
            assert!(state
                .supervisor
                .operation_gate(id)
                .unwrap()
                .try_lock_owned()
                .is_ok());
        });
    }

    #[test]
    fn tenant_rate_budgets_are_shared_by_keys_and_isolated_between_tenants() {
        let mut state = test_state();
        state.config.api_requests_per_second = 1;
        state.config.api_keys = ApiKeyRegistry::from_plaintext_entries(vec![
            ("a-one".into(), "tenant-a".into(), ApiRole::User, 1),
            ("a-two".into(), "tenant-a".into(), ApiRole::User, 1),
            ("b".into(), "tenant-b".into(), ApiRole::User, 1),
        ])
        .unwrap();
        let limits = ApiTrafficLimits::new(&state.config);
        assert_eq!(limits.tenants.len(), 2);
        let app = router(state);
        let rt = test_runtime();
        rt.block_on(async {
            for (key, expected) in [
                ("a-one", StatusCode::OK),
                ("a-two", StatusCode::TOO_MANY_REQUESTS),
                ("b", StatusCode::OK),
            ] {
                let response = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri("/v1/vms")
                            .header("X-API-Key", key)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected);
            }
        });
    }

    fn service_test_state() -> AppState {
        let mut state = test_state();
        state.config.api_keys = ApiKeyRegistry::from_plaintext_entries(vec![
            ("tenant-a-key".into(), "tenant-a".into(), ApiRole::User, 1),
            ("tenant-b-key".into(), "tenant-b".into(), ApiRole::User, 2),
            ("admin-key".into(), "admin".into(), ApiRole::Admin, 0),
            ("alice-key".into(), "svc.alice".into(), ApiRole::User, 1),
            ("service-key".into(), "svc".into(), ApiRole::Service, 3),
        ])
        .unwrap();
        state
    }

    fn acting_for(state: &AppState, tenant: &str) -> ApiIdentity {
        state
            .config
            .api_keys
            .resolve_acting("service-key", &[tenant.as_bytes()])
            .unwrap()
    }

    async fn send_as(
        app: &Router,
        method: &str,
        uri: &str,
        api_key: &str,
        on_behalf_of: &[&str],
        body: Option<serde_json::Value>,
    ) -> Response {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("X-API-Key", api_key);
        for tenant in on_behalf_of {
            request = request.header("X-Tarit-On-Behalf-Of", *tenant);
        }
        let body = match body {
            Some(body) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        app.clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    #[test]
    fn service_key_is_refused_without_a_tenant_in_its_namespace() {
        let app = router(service_test_state());
        let overlong = format!("svc.{}", "a".repeat(4096));
        test_runtime().block_on(async {
            for (key, tenants, expected) in [
                (
                    "service-key",
                    &[overlong.as_str()][..],
                    StatusCode::BAD_REQUEST,
                ),
                ("service-key", &[][..], StatusCode::FORBIDDEN),
                ("service-key", &["svc"][..], StatusCode::FORBIDDEN),
                ("service-key", &["tenant-a"][..], StatusCode::FORBIDDEN),
                ("service-key", &["admin"][..], StatusCode::FORBIDDEN),
                (
                    "service-key",
                    &["svc.a", "svc.b"][..],
                    StatusCode::BAD_REQUEST,
                ),
                ("service-key", &["svc.a/b"][..], StatusCode::BAD_REQUEST),
                ("tenant-a-key", &["svc.alice"][..], StatusCode::OK),
                ("admin-key", &["svc.alice"][..], StatusCode::OK),
                ("unknown-key", &["svc.alice"][..], StatusCode::UNAUTHORIZED),
                // Unchanged: existing keys without the header.
                ("tenant-a-key", &[][..], StatusCode::OK),
                ("admin-key", &[][..], StatusCode::OK),
                ("service-key", &["svc.alice"][..], StatusCode::OK),
            ] {
                let response = send_as(&app, "GET", "/v1/vms", key, tenants, None).await;
                assert_eq!(response.status(), expected, "{key} {tenants:?}");
            }
        });
    }

    #[test]
    fn service_tenants_get_the_same_ownership_checks_as_their_own_keys() {
        let state = service_test_state();
        let alice_vm = Uuid::new_v4();
        let bob_vm = Uuid::new_v4();
        insert_vm(&state, alice_vm, "svc.alice", VmStatus::Running);
        insert_vm(&state, bob_vm, "svc.bob", VmStatus::Hibernated);
        let mut result = test_execution(bob_vm, ExecutionStatus::Completed);
        result.owner_key = Some("svc.bob".into());
        cache_execution(&state, &result);
        let app = router(state.clone());
        test_runtime().block_on(async {
            let private_share = serde_json::json!({
                "vm_id": bob_vm,
                "guest_port": 8002,
                "visibility": "private"
            });
            for (key, headers) in [
                ("service-key", &["svc.alice"][..]),
                ("alice-key", &["svc.bob"][..]),
            ] {
                let listed = send_as(&app, "GET", "/v1/vms", key, headers, None).await;
                assert_eq!(listed.status(), StatusCode::OK);
                let records: Vec<PublicVmRecord> =
                    serde_json::from_value(response_json(listed).await).unwrap();
                assert_eq!(
                    records.iter().map(|vm| vm.id).collect::<Vec<_>>(),
                    [alice_vm]
                );
                for (method, uri, body) in [
                    ("GET", format!("/v1/vms/{bob_vm}"), None),
                    ("GET", format!("/v1/executions/{}", result.id), None),
                    ("POST", format!("/v1/vms/{bob_vm}/resume"), None),
                    ("POST", "/v1/shares".into(), Some(private_share.clone())),
                ] {
                    let res = send_as(&app, method, &uri, key, headers, body).await;
                    assert_eq!(res.status(), StatusCode::FORBIDDEN, "{uri}");
                }
            }
            assert_eq!(
                ops::get_local(&state, bob_vm).unwrap().status,
                VmStatus::Hibernated
            );
        });
    }

    #[test]
    fn service_tenants_have_per_tenant_quota_and_no_admin_bypass() {
        let state = service_test_state();
        insert_vm(&state, Uuid::new_v4(), "svc.alice", VmStatus::Running);
        let alice = acting_for(&state, "svc.alice");
        let bob = acting_for(&state, "svc.bob");
        let rt = test_runtime();
        // Alice's own limit is stricter than the service default.
        assert_eq!(alice.max_vms, Some(1));
        assert_eq!(bob.max_vms, Some(3));
        assert!(matches!(
            rt.block_on(reserve_vm_quota(&state, &alice, Uuid::new_v4())),
            Err(OrchError::Forbidden(_))
        ));
        assert!(rt
            .block_on(reserve_vm_quota(&state, &bob, Uuid::new_v4()))
            .unwrap());

        assert!(!alice.is_admin());
        assert!(require_admin(&alice).is_err());
        let mut req = CreateVmRequest {
            boot_memory_mib: None,
            id: None,
            owner_key: None,
            api_key_id: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: Some("/dev/mem".into()),
            image: None,
            rootfs_path: None,
            cmdline: None,
            volumes: Vec::new(),
            egress: None,
            idle_timeout_secs: None,
            secrets: Vec::new(),
            egress_exit: None,
            env: Default::default(),
            labels: Default::default(),
            record: false,
            warm_only: false,
        };
        assert!(matches!(
            enforce_create_path_policy(&alice, &req),
            Err(OrchError::Forbidden(_))
        ));
        req.kernel_path = None;
        req.rootfs_path = Some("/etc/shadow".into());
        assert!(matches!(
            enforce_create_path_policy(&alice, &req),
            Err(OrchError::Forbidden(_))
        ));
        req.rootfs_path = None;
        let signed_policy = crate::image::ImageAdmissionPolicy {
            require_signature: true,
            cosign_key: Some("trusted.pub".into()),
        };
        assert!(matches!(
            enforce_image_admission_policy(&alice, &req, &signed_policy),
            Err(OrchError::Unprocessable(_))
        ));
        let admin = state.config.api_keys.resolve("admin-key").unwrap();
        assert!(enforce_image_admission_policy(&admin, &req, &signed_policy).is_ok());
    }

    #[test]
    fn service_tenants_cannot_restore_another_tenants_snapshot() {
        let state = service_test_state();
        let bob_snapshot = snapshot_fixture(&state, "svc.bob", false);
        let admin_snapshot = snapshot_fixture(&state, "admin", false);
        let tenant_snapshot = snapshot_fixture(&state, "tenant-a", false);
        let alice = acting_for(&state, "svc.alice");
        test_runtime().block_on(async {
            let restore = |snapshot_id| {
                restore_vm(
                    State(state.clone()),
                    Extension(alice.clone()),
                    Json(RestoreRequest {
                        target_memory_mib: None,
                        snapshot_id,
                        id: None,
                    }),
                )
            };
            let missing =
                snapshot_error_response(restore(Uuid::new_v4()).await.err().unwrap()).await;
            assert_eq!(missing.0, StatusCode::NOT_FOUND);
            for snapshot in [&bob_snapshot, &admin_snapshot, &tenant_snapshot] {
                let foreign =
                    snapshot_error_response(restore(snapshot.snapshot_id).await.err().unwrap())
                        .await;
                assert_eq!(foreign, missing);
            }
        });
        // Customer snapshots restore only into their own tenant, admin included.
        let admin = state.config.api_keys.resolve("admin-key").unwrap();
        assert!(test_runtime()
            .block_on(resolve_snapshot_locator_for(
                &state,
                &admin.tenant,
                bob_snapshot.snapshot_id
            ))
            .is_err());
    }

    #[test]
    fn native_shell_routes_refuse_service_tenants_by_default() {
        let state = service_test_state();
        let alice_vm = Uuid::new_v4();
        insert_vm(&state, alice_vm, "svc.alice", VmStatus::Running);
        let app = router(state.clone());
        let ssh_key = serde_json::json!({
            "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g test@example"
        });
        // The operator can enable native shells for service tenants.
        let mut enabled = service_test_state();
        enabled.config.api_keys = enabled
            .config
            .api_keys
            .clone()
            .with_service_shell_access(true);
        let enabled = router(enabled);
        test_runtime().block_on(async {
            for (method, uri, body) in [
                (
                    "POST",
                    "/v1/execute".to_owned(),
                    serde_json::json!({"vm_id": alice_vm, "command": "id"}),
                ),
                (
                    "POST",
                    "/v1/execute_async".to_owned(),
                    serde_json::json!({"vm_id": alice_vm, "command": "id"}),
                ),
                (
                    "POST",
                    format!("/v1/vms/{alice_vm}/pty/sessions"),
                    serde_json::json!({"cols": 80, "rows": 24}),
                ),
                ("POST", "/v1/ssh-keys".to_owned(), ssh_key.clone()),
            ] {
                let response = send_as(
                    &app,
                    method,
                    &uri,
                    "service-key",
                    &["svc.alice"],
                    Some(body),
                )
                .await;
                assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");
            }
            let listed = send_as(
                &app,
                "GET",
                &format!("/v1/vms/{alice_vm}/pty/sessions"),
                "service-key",
                &["svc.alice"],
                None,
            )
            .await;
            assert_eq!(listed.status(), StatusCode::FORBIDDEN);
            assert!(state.pty_registry.list(alice_vm).is_empty());
            // A direct tenant key keeps its SSH key registration.
            let direct = send_as(
                &app,
                "POST",
                "/v1/ssh-keys",
                "tenant-a-key",
                &[],
                Some(ssh_key.clone()),
            )
            .await;
            assert_eq!(direct.status(), StatusCode::CREATED);

            let response = send_as(
                &enabled,
                "POST",
                "/v1/ssh-keys",
                "service-key",
                &["svc.alice"],
                Some(ssh_key),
            )
            .await;
            assert_eq!(response.status(), StatusCode::CREATED);
        });
    }

    #[test]
    fn service_tenants_have_separate_rate_budgets_shared_with_their_direct_keys() {
        let mut state = service_test_state();
        state.config.api_requests_per_second = 1;
        let app = router(state);
        test_runtime().block_on(async {
            for (key, tenants, expected) in [
                ("service-key", &["svc.alice"][..], StatusCode::OK),
                ("alice-key", &[][..], StatusCode::TOO_MANY_REQUESTS),
                ("service-key", &["svc.bob"][..], StatusCode::OK),
                (
                    "service-key",
                    &["svc.bob"][..],
                    StatusCode::TOO_MANY_REQUESTS,
                ),
                ("service-key", &["svc.carol"][..], StatusCode::OK),
                ("invalid-key", &[][..], StatusCode::UNAUTHORIZED),
                ("tenant-a-key", &[][..], StatusCode::OK),
            ] {
                let response = send_as(&app, "GET", "/v1/vms", key, tenants, None).await;
                assert_eq!(response.status(), expected, "{key} {tenants:?}");
            }
        });
    }

    #[test]
    fn one_tenant_with_two_keys_can_use_the_full_authenticated_budget() {
        let mut state = test_state();
        state.config.api_max_in_flight = 5;
        state.config.api_keys = ApiKeyRegistry::from_plaintext_entries(vec![
            ("one".into(), "solo".into(), ApiRole::User, 1),
            ("two".into(), "solo".into(), ApiRole::Admin, 1),
        ])
        .unwrap();
        let limits = ApiTrafficLimits::new(&state.config);
        assert_eq!(limits.tenants["solo"].concurrency.available_permits(), 5);
        assert_eq!(limits.unauthenticated.concurrency.available_permits(), 2);
    }

    #[test]
    fn tenant_concurrency_preserves_capacity_for_other_tenants() {
        let mut state = test_state();
        state.config.api_max_in_flight = 4;
        let limits = ApiTrafficLimits::new(&state.config);
        let release = Arc::new(tokio::sync::Notify::new());
        let entered = Arc::new(tokio::sync::Semaphore::new(0));
        let app = Router::new()
            .route(
                "/slow",
                get({
                    let release = release.clone();
                    let entered = entered.clone();
                    move || {
                        let release = release.clone();
                        let entered = entered.clone();
                        async move {
                            entered.add_permits(1);
                            release.notified().await;
                            StatusCode::OK
                        }
                    }
                }),
            )
            .route("/fast", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(
                limits.clone(),
                enforce_api_traffic,
            ));
        let rt = test_runtime();
        rt.block_on(async {
            let request = |path, key| {
                Request::builder()
                    .uri(path)
                    .header("X-API-Key", key)
                    .body(Body::empty())
                    .unwrap()
            };
            let mut tasks = Vec::new();
            for _ in 0..2 {
                tasks.push(tokio::spawn(
                    app.clone().oneshot(request("/slow", "tenant-a-key")),
                ));
            }
            entered.acquire_many(2).await.unwrap().forget();
            let rejected = app
                .clone()
                .oneshot(request("/fast", "tenant-a-key"))
                .await
                .unwrap();
            assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);
            // Invalid credentials use their own bounded pool, even while one
            // tenant's entire budget is occupied by slow work.
            for _ in 0..2 {
                tasks.push(tokio::spawn(
                    app.clone().oneshot(request("/slow", "invalid-key")),
                ));
            }
            entered.acquire_many(2).await.unwrap().forget();
            let invalid = app
                .clone()
                .oneshot(request("/fast", "another-invalid-key"))
                .await
                .unwrap();
            assert_eq!(invalid.status(), StatusCode::TOO_MANY_REQUESTS);
            let other = app.oneshot(request("/fast", "tenant-b-key")).await.unwrap();
            assert_eq!(other.status(), StatusCode::OK);
            assert_eq!(limits.concurrency.available_permits(), 2);
            release.notify_waiters();
            for task in tasks {
                assert_eq!(task.await.unwrap().unwrap().status(), StatusCode::OK);
            }
            assert_eq!(limits.concurrency.available_permits(), 4);
        });
    }

    #[test]
    fn peer_admission_keeps_its_global_rate_budget_regardless_of_api_key() {
        let mut state = test_state();
        state.config.api_requests_per_second = 1;
        let limits = ApiTrafficLimits::new_peer(&state.config);
        assert_eq!(
            limits.unauthenticated.concurrency.available_permits(),
            state.config.api_max_in_flight
        );
        let app = Router::new()
            .route("/peer", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(limits, enforce_api_traffic));
        test_runtime().block_on(async {
            for (key, expected) in [
                ("tenant-a-key", StatusCode::OK),
                ("tenant-b-key", StatusCode::TOO_MANY_REQUESTS),
            ] {
                let response = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri("/peer")
                            .header("X-API-Key", key)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected);
            }
        });
    }

    #[test]
    fn timed_out_mutation_retains_its_permits_until_completion() {
        let mut state = test_state();
        state.config.api_max_in_flight = 4;
        state.config.api_request_timeout_ms = 10;
        let limits = ApiTrafficLimits::new(&state.config);
        let release = Arc::new(tokio::sync::Notify::new());
        let completed = Arc::new(tokio::sync::Semaphore::new(0));
        let app = Router::new()
            .route(
                "/mutate",
                get({
                    let release = release.clone();
                    let completed = completed.clone();
                    move || {
                        let release = release.clone();
                        let completed = completed.clone();
                        async move {
                            release.notified().await;
                            completed.add_permits(1);
                            StatusCode::OK
                        }
                    }
                }),
            )
            .layer(middleware::from_fn_with_state(
                limits.clone(),
                enforce_api_traffic,
            ));
        test_runtime().block_on(async {
            let response = app
                .oneshot(
                    Request::builder()
                        .uri("/mutate")
                        .header("X-API-Key", "tenant-a-key")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
            assert_eq!(limits.concurrency.available_permits(), 3);
            assert_eq!(
                limits.tenants["tenant-a"].concurrency.available_permits(),
                1
            );
            release.notify_one();
            tokio::time::timeout(Duration::from_secs(1), async {
                completed.acquire().await.unwrap().forget();
                while limits.concurrency.available_permits() != 4 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("timed-out mutation must complete rather than be cancelled");
            assert_eq!(
                limits.tenants["tenant-a"].concurrency.available_permits(),
                2
            );
        });
    }

    #[test]
    fn invalid_pty_connect_tokens_are_subject_to_global_rate_limit() {
        let mut state = test_state();
        state.config.api_requests_per_second = 1;
        let app = router(state);
        let rt = test_runtime();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move { axum::serve(listener, app).await });
            let uri = format!(
                "ws://{address}/v1/vms/{}/pty/{}/connect?token=invalid",
                Uuid::new_v4(),
                Uuid::new_v4()
            );
            let first = tokio_tungstenite::connect_async(&uri)
                .await
                .expect_err("invalid PTY token must reject the WebSocket handshake");
            let tokio_tungstenite::tungstenite::Error::Http(first) = first else {
                panic!("expected an HTTP handshake rejection");
            };
            assert_eq!(first.status().as_u16(), StatusCode::UNAUTHORIZED.as_u16());

            let second = tokio_tungstenite::connect_async(&uri)
                .await
                .expect_err("second invalid PTY token must be rate limited");
            let tokio_tungstenite::tungstenite::Error::Http(second) = second else {
                panic!("expected an HTTP rate-limit response");
            };
            assert_eq!(
                second.status().as_u16(),
                StatusCode::TOO_MANY_REQUESTS.as_u16()
            );
            server.abort();
        });
        drop(rt);
    }

    #[test]
    fn public_runtime_status_drops_vmm_configuration() {
        let status = public_vm_runtime_status(serde_json::json!({
            "state": "running",
            "uptime_ms": 10,
            "vcpus": 1,
            "mem_mib": 256,
            "volumes": 1,
            "nets": 1,
            "kernel": "/srv/tarit/private/vmlinux",
            "vcpu_alive": true
        }))
        .unwrap();
        let value = serde_json::to_value(status).unwrap();
        assert!(value.get("kernel").is_none());
        assert!(value.get("volumes").is_none());
        assert!(value.get("nets").is_none());
    }

    #[test]
    fn public_errors_hide_internal_paths_and_peer_addresses() {
        let rt = test_runtime();
        let internal = ApiError(OrchError::Internal(
            "peer https://node.internal /srv/tarit/vm.sock".into(),
        ))
        .into_response();
        let value = rt.block_on(response_json(internal));
        assert_eq!(value["error"], "internal error");

        let unavailable = ApiError(OrchError::Unavailable(
            "owner host node-private is stale".into(),
        ))
        .into_response();
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        let value = rt.block_on(response_json(unavailable));
        assert_eq!(value["error"], "service unavailable");

        // A classified VMM failure is redacted like any other VMM failure.
        let reflink = OrchError::ReflinkRequired(
            "atomic live disk snapshot requires reflink/FICLONE for /srv/tarit/disk".into(),
        );
        assert_eq!(public_operation_error(&reflink), "VM operation failed");
        let response = ApiError(reflink).into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let value = rt.block_on(response_json(response));
        assert_eq!(value["error"], "VM operation failed");
    }

    #[test]
    fn busy_vm_conflict_adds_the_busy_code_and_keeps_its_text() {
        let rt = test_runtime();
        let id = Uuid::new_v4();
        let busy = ApiError(OrchError::vm_busy(id)).into_response();
        assert_eq!(busy.status(), StatusCode::CONFLICT);
        let value = rt.block_on(response_json(busy));
        assert_eq!(
            value,
            serde_json::json!({
                "error": format!("conflict: VM {id} is busy with another operation"),
                "code": "busy",
            })
        );

        // Every other error keeps the plain envelope.
        let conflict =
            ApiError(OrchError::Conflict(format!("VM {id} already exists"))).into_response();
        let value = rt.block_on(response_json(conflict));
        assert_eq!(
            value,
            serde_json::json!({ "error": format!("conflict: VM {id} already exists") })
        );
    }

    #[test]
    fn stopped_vms_are_deleted_from_public_list_semantics() {
        let state = test_state();
        insert_vm(&state, Uuid::new_v4(), "tenant-a", VmStatus::Stopped);
        let app = router(state);
        let rt = test_runtime();
        let response = rt
            .block_on(
                app.oneshot(
                    Request::builder()
                        .uri("/v1/vms")
                        .header("X-API-Key", "tenant-a-key")
                        .body(Body::empty())
                        .unwrap(),
                ),
            )
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = rt
            .block_on(to_bytes(response.into_body(), usize::MAX))
            .unwrap();
        let vms: Vec<PublicVmRecord> = serde_json::from_slice(&body).unwrap();
        assert!(vms.is_empty());
    }

    #[test]
    fn tenant_quota_blocks_create_before_spawn() {
        let state = test_state();
        insert_vm(&state, Uuid::new_v4(), "tenant-a", VmStatus::Running);
        let app = router(state);
        let rt = test_runtime();

        let response = rt
            .block_on(
                app.clone().oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/vms")
                        .header("X-API-Key", "tenant-a-key")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"memory_mib":256,"vcpus":1}"#))
                        .unwrap(),
                ),
            )
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = rt
            .block_on(to_bytes(response.into_body(), usize::MAX))
            .unwrap();
        let error: ErrorBody = serde_json::from_slice(&body).unwrap();
        assert!(error.error.contains("quota"));
        drop(rt);
    }

    #[test]
    fn a_failed_create_audits_the_public_error_not_the_internal_cause() {
        let (mut state, mut writes) = test_state_with_audit();
        state.fleet = Some(cluster::unreachable_fleet());
        let app = router(state);
        let rt = test_runtime();

        let response = rt.block_on(request_json(
            app,
            "POST",
            "/v1/vms",
            "tenant-a-key",
            serde_json::json!({"memory_mib": 256, "vcpus": 1}),
        ));

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let audit = std::iter::from_fn(|| writes.try_recv().ok())
            .find_map(|write| match write {
                StoreWrite::Audit(event) if event.action == audit_action::CREATE => Some(event),
                _ => None,
            })
            .expect("the failed create must emit an audit event");
        assert_eq!(audit.outcome, audit_outcome::ERROR);
        assert_eq!(audit.detail.as_deref(), Some("service unavailable"));
        drop(rt);
    }

    #[test]
    fn shutdown_rejects_vm_create_before_cluster_placement() {
        let (mut state, mut writes) = test_state_with_audit();
        state.config.admission_timeout_ms = 60_000;
        state.supervisor.begin_shutdown();
        let app = router(state);
        let rt = test_runtime();

        let response = rt
            .block_on(async {
                tokio::time::timeout(
                    Duration::from_millis(100),
                    request_json(
                        app,
                        "POST",
                        "/v1/vms",
                        "admin-key",
                        serde_json::json!({"memory_mib": 256, "vcpus": 1}),
                    ),
                )
                .await
            })
            .expect("shutdown must reject create without waiting for placement");

        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            rt.block_on(response_json(response)),
            serde_json::json!({"error": "taritd is shutting down"})
        );
        let StoreWrite::Audit(event) = writes
            .try_recv()
            .expect("the rejected create must emit one audit event")
        else {
            panic!("shutdown rejection emitted a non-audit store write");
        };
        assert_eq!(event.action, audit_action::CREATE);
        assert_eq!(event.outcome, audit_outcome::ERROR);
        assert!(writes.try_recv().is_err());
        drop(rt);
    }

    #[test]
    fn shutdown_ends_a_create_waiting_for_capacity() {
        let (mut state, _writes) = test_state_with_audit();
        state.config.admission_timeout_ms = 60_000;
        for _ in 0..state.config.max_vms {
            state.supervisor.reserve_existing_for_test(Uuid::new_v4());
        }
        let app = router(state.clone());
        let rt = test_runtime();

        let response = rt.block_on(async {
            let create = tokio::spawn(request_json(
                app,
                "POST",
                "/v1/vms",
                "admin-key",
                serde_json::json!({"memory_mib": 256, "vcpus": 1}),
            ));
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!create.is_finished(), "the create waits for a slot");
            state.supervisor.begin_shutdown();
            tokio::time::timeout(Duration::from_secs(5), create)
                .await
                .expect("shutdown must end the wait instead of the admission deadline")
                .unwrap()
        });

        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        drop(rt);
    }

    #[test]
    fn user_cannot_call_admin_cluster_route() {
        let app = router(test_state());
        let rt = test_runtime();
        let response = rt
            .block_on(
                app.clone().oneshot(
                    Request::builder()
                        .uri("/v1/cluster")
                        .header("X-API-Key", "tenant-a-key")
                        .body(Body::empty())
                        .unwrap(),
                ),
            )
            .unwrap();
        drop(rt);

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn admin_can_query_warm_pool_status() {
        let app = router(test_state());
        let rt = test_runtime();
        let response = rt
            .block_on(
                app.clone().oneshot(
                    Request::builder()
                        .uri("/v1/warm-pool")
                        .header("X-API-Key", "admin-key")
                        .body(Body::empty())
                        .unwrap(),
                ),
            )
            .unwrap();
        let body = rt
            .block_on(async { axum::body::to_bytes(response.into_body(), usize::MAX).await })
            .unwrap();
        drop(rt);

        assert!(std::str::from_utf8(&body)
            .unwrap()
            .contains("\"replenish_concurrency\""));
    }

    #[test]
    fn access_and_quota_helpers_enforce_tenant_policy() {
        let state = test_state();
        let vm_id = Uuid::new_v4();
        insert_vm(&state, vm_id, "tenant-a", VmStatus::Running);
        let user_a = state.config.api_keys.resolve("tenant-a-key").unwrap();
        let user_b = ApiIdentity {
            tenant: "tenant-b".into(),
            role: ApiRole::User,
            max_vms: Some(1),
            api_key_id: "test-key-b".into(),
        };
        let admin = state.config.api_keys.resolve("admin-key").unwrap();
        let vm = ops::get_local(&state, vm_id).unwrap();

        assert!(identity_can_access_vm(&user_a, &vm));
        assert!(!identity_can_access_vm(&user_b, &vm));
        assert!(identity_can_access_vm(&admin, &vm));
        let rt = test_runtime();
        assert!(matches!(
            rt.block_on(enforce_vm_quota(&state, &user_a)),
            Err(OrchError::Forbidden(_))
        ));
        drop(rt);
        assert!(require_admin(&user_a).is_err());
        assert!(require_admin(&admin).is_ok());
    }

    #[test]
    fn non_admin_create_requests_cannot_override_host_paths() {
        let user = ApiIdentity {
            tenant: "tenant-a".into(),
            role: ApiRole::User,
            max_vms: None,
            api_key_id: "key-a".into(),
        };
        let admin = ApiIdentity {
            role: ApiRole::Admin,
            ..user.clone()
        };

        let mut req = CreateVmRequest {
            boot_memory_mib: None,
            id: None,
            owner_key: None,
            api_key_id: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: Some("/dev/mem".into()),
            image: None,
            rootfs_path: None,
            cmdline: None,
            volumes: Vec::new(),
            egress: None,
            idle_timeout_secs: None,
            secrets: Vec::new(),
            egress_exit: None,
            env: Default::default(),
            labels: Default::default(),
            record: false,
            warm_only: false,
        };
        assert!(matches!(
            enforce_create_path_policy(&user, &req),
            Err(OrchError::Forbidden(_))
        ));
        assert!(enforce_create_path_policy(&admin, &req).is_ok());

        req.kernel_path = None;
        req.rootfs_path = Some("/etc/shadow".into());
        assert!(matches!(
            enforce_create_path_policy(&user, &req),
            Err(OrchError::Forbidden(_))
        ));

        req.rootfs_path = None;
        req.image = Some("node20".into());
        assert!(enforce_create_path_policy(&user, &req).is_ok());

        let signed_policy = crate::image::ImageAdmissionPolicy {
            require_signature: true,
            cosign_key: Some("trusted.pub".into()),
        };
        req.image = None;
        assert!(matches!(
            enforce_image_admission_policy(&user, &req, &signed_policy),
            Err(OrchError::Unprocessable(_))
        ));
        assert!(enforce_image_admission_policy(&admin, &req, &signed_policy).is_ok());
        req.image = Some("ubuntu:24.04".into());
        assert!(enforce_image_admission_policy(&user, &req, &signed_policy).is_ok());
    }

    #[test]
    fn tenant_cannot_create_share_for_foreign_vm() {
        let (state, _audits) = test_state_with_audit();
        let vm_id = Uuid::new_v4();
        insert_vm(&state, vm_id, "tenant-b", VmStatus::Running);
        let rt = test_runtime();

        let response = rt.block_on(request_json(
            router(state.clone()),
            "POST",
            "/v1/shares",
            "tenant-a-key",
            serde_json::json!({
                "vm_id": vm_id,
                "guest_port": 8080,
                "visibility": "public",
            }),
        ));

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let audits = durable_audits(&state);
        assert_eq!(audits.len(), 2);
        assert_eq!(audits[0].action, audit_action::CREATE_SHARE);
        assert_eq!(audits[0].outcome, audit_outcome::ATTEMPT);
        assert_eq!(audits[0].vm_id, Some(vm_id));
        assert!(audits[0]
            .detail
            .as_deref()
            .unwrap()
            .contains("guest_port=8080"));
        assert_eq!(audits[1].action, audit_action::CREATE_SHARE);
        assert_eq!(audits[1].outcome, audit_outcome::DENIED);
        assert_eq!(audits[1].vm_id, Some(vm_id));
        assert!(audits[1]
            .detail
            .as_deref()
            .unwrap()
            .contains("guest_port=8080"));
        drop(rt);
    }

    #[tokio::test]
    async fn a_disconnected_caller_cannot_dispatch_a_queued_command() {
        let (caller, waiting) = tokio::sync::oneshot::channel();
        COMMAND_CALLER
            .scope(caller, async {
                assert!(ensure_command_requested().is_ok());
                drop(waiting);
                assert!(matches!(
                    ensure_command_requested(),
                    Err(OrchError::Unavailable(_))
                ));
                // Detached async jobs have already been accepted.
                assert!(tokio::spawn(async { ensure_command_requested() })
                    .await
                    .unwrap()
                    .is_ok());
            })
            .await;
    }

    #[test]
    fn exec_timeout_is_bounded_and_sync_exec_fits_the_request_deadline() {
        validate_exec_timeout(MAX_EXEC_TIMEOUT_MS, None).unwrap();
        for timeout_ms in [MAX_EXEC_TIMEOUT_MS + 1, u64::MAX] {
            assert!(matches!(
                validate_exec_timeout(timeout_ms, None),
                Err(OrchError::BadRequest(_))
            ));
            assert!(matches!(
                validate_exec_timeout(timeout_ms, Some(u64::MAX)),
                Err(OrchError::BadRequest(_))
            ));
        }
        validate_exec_timeout(180_000, Some(180_000)).unwrap();
        let error = validate_exec_timeout(180_001, Some(180_000)).unwrap_err();
        assert!(matches!(error, OrchError::BadRequest(_)));
        assert!(error.to_string().contains("/v1/execute_async"));

        // Validation precedes owner resolution, so no VM is needed.
        let (state, _audits) = test_state_with_audit();
        let rt = test_runtime();
        let sync = rt.block_on(request_json(
            router(state.clone()),
            "POST",
            "/v1/execute",
            "tenant-a-key",
            serde_json::json!({
                "vm_id": Uuid::new_v4(),
                "command": "true",
                "timeout_ms": state.config.api_request_timeout_ms + 1,
            }),
        ));
        assert_eq!(sync.status(), StatusCode::BAD_REQUEST);
        let not_found = rt.block_on(request_json(
            router(state.clone()),
            "POST",
            "/v1/execute",
            "tenant-a-key",
            serde_json::json!({
                "vm_id": Uuid::new_v4(),
                "command": "true",
                "timeout_ms": state.config.api_request_timeout_ms,
            }),
        ));
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
        let background = rt.block_on(request_json(
            router(state.clone()),
            "POST",
            "/v1/execute_async",
            "tenant-a-key",
            serde_json::json!({
                "vm_id": Uuid::new_v4(),
                "command": "true",
                "timeout_ms": u64::MAX,
            }),
        ));
        assert_eq!(background.status(), StatusCode::BAD_REQUEST);
        drop(rt);
    }

    #[test]
    fn share_routes_enforce_lifecycle_statuses_and_keep_tokens_out_of_audits() {
        let (mut state, _audits) = test_state_with_audit();
        state.config.share_token_key = Some([7; 32]);
        let vm_id = Uuid::new_v4();
        insert_vm(&state, vm_id, "tenant-a", VmStatus::Running);
        let rt = test_runtime();

        let create = rt.block_on(request_json(
            router(state.clone()),
            "POST",
            "/v1/shares",
            "tenant-a-key",
            serde_json::json!({"vm_id": vm_id, "guest_port": 8080}),
        ));
        assert_eq!(create.status(), StatusCode::CREATED);
        let created = rt.block_on(response_json(create));
        let share_id = created["id"].as_str().unwrap().to_owned();
        assert_eq!(created["vm_id"], vm_id.to_string());
        assert_eq!(created["guest_port"], 8080);
        assert_eq!(created["visibility"], "private");
        let audits = durable_audits(&state);
        assert_eq!(audits.len(), 2);
        let create_attempt = &audits[0];
        assert_eq!(create_attempt.action, audit_action::CREATE_SHARE);
        assert_eq!(create_attempt.outcome, audit_outcome::ATTEMPT);
        assert_eq!(create_attempt.vm_id, Some(vm_id));
        let create_attempt_detail = create_attempt.detail.as_deref().unwrap();
        assert!(create_attempt_detail.contains("guest_port=8080"));
        assert!(create_attempt_detail.contains("visibility=private"));
        assert!(!create_attempt_detail.contains("share_id="));
        let create_audit = &audits[1];
        assert_eq!(create_audit.action, audit_action::CREATE_SHARE);
        assert_eq!(create_audit.vm_id, Some(vm_id));
        assert_eq!(create_audit.outcome, audit_outcome::OK);
        assert_share_audit_detail(create_audit, &share_id, 8080, "private");

        let list = rt.block_on(request_json(
            router(state.clone()),
            "GET",
            "/v1/shares",
            "tenant-a-key",
            serde_json::json!({}),
        ));
        assert_eq!(list.status(), StatusCode::OK);
        let listed = rt.block_on(response_json(list));
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["id"], share_id);

        let get = rt.block_on(request_json(
            router(state.clone()),
            "GET",
            &format!("/v1/shares/{share_id}"),
            "tenant-a-key",
            serde_json::json!({}),
        ));
        assert_eq!(get.status(), StatusCode::OK);

        let foreign_get = rt.block_on(request_json(
            router(state.clone()),
            "GET",
            &format!("/v1/shares/{share_id}"),
            "tenant-b-key",
            serde_json::json!({}),
        ));
        assert_eq!(foreign_get.status(), StatusCode::FORBIDDEN);

        let missing_get = rt.block_on(request_json(
            router(state.clone()),
            "GET",
            &format!("/v1/shares/{}", Uuid::new_v4()),
            "tenant-a-key",
            serde_json::json!({}),
        ));
        assert_eq!(missing_get.status(), StatusCode::NOT_FOUND);

        let invalid_update = rt.block_on(request_json(
            router(state.clone()),
            "PATCH",
            &format!("/v1/shares/{share_id}"),
            "tenant-a-key",
            serde_json::json!({"guest_port": 0}),
        ));
        assert_eq!(invalid_update.status(), StatusCode::BAD_REQUEST);
        let audits = durable_audits(&state);
        assert_eq!(audits.len(), 4);
        assert_eq!(audits[2].action, audit_action::UPDATE_SHARE);
        assert_eq!(audits[2].outcome, audit_outcome::ATTEMPT);
        let invalid_update_audit = &audits[3];
        assert_eq!(invalid_update_audit.action, audit_action::UPDATE_SHARE);
        assert_eq!(invalid_update_audit.outcome, audit_outcome::ERROR);
        let invalid_update_detail = invalid_update_audit.detail.as_deref().unwrap();
        assert!(invalid_update_detail.contains(&format!("share_id={share_id}")));
        assert!(invalid_update_detail.contains("guest_port=0"));

        let token = rt.block_on(request_json(
            router(state.clone()),
            "POST",
            &format!("/v1/shares/{share_id}/tokens"),
            "tenant-a-key",
            serde_json::json!({}),
        ));
        assert_eq!(token.status(), StatusCode::OK);
        let token_response = rt.block_on(response_json(token));
        let token = token_response["token"].as_str().unwrap();
        let token_fields = token_response.as_object().unwrap();
        assert_eq!(token_fields.len(), 2);
        assert!(token_fields.contains_key("token"));
        assert!(token_fields.contains_key("expires_at"));
        let audits = durable_audits(&state);
        assert_eq!(audits.len(), 6);
        assert_eq!(audits[4].action, audit_action::ISSUE_SHARE_TOKEN);
        assert_eq!(audits[4].outcome, audit_outcome::ATTEMPT);
        let token_audit = &audits[5];
        assert_eq!(token_audit.action, audit_action::ISSUE_SHARE_TOKEN);
        assert_eq!(token_audit.outcome, audit_outcome::OK);
        assert_share_audit_detail(token_audit, &share_id, 8080, "private");
        assert!(!token_audit.detail.as_deref().unwrap().contains(token));

        let update = rt.block_on(request_json(
            router(state.clone()),
            "PATCH",
            &format!("/v1/shares/{share_id}"),
            "tenant-a-key",
            serde_json::json!({"guest_port": 9090, "visibility": "public"}),
        ));
        assert_eq!(update.status(), StatusCode::OK);
        let updated = rt.block_on(response_json(update));
        assert_eq!(updated["guest_port"], 9090);
        assert_eq!(updated["visibility"], "public");
        let audits = durable_audits(&state);
        assert_eq!(audits.len(), 8);
        assert_eq!(audits[6].action, audit_action::UPDATE_SHARE);
        assert_eq!(audits[6].outcome, audit_outcome::ATTEMPT);
        let update_audit = &audits[7];
        assert_eq!(update_audit.action, audit_action::UPDATE_SHARE);
        assert_eq!(update_audit.outcome, audit_outcome::OK);
        assert_share_audit_detail(update_audit, &share_id, 9090, "public");

        let public_token = rt.block_on(request_json(
            router(state.clone()),
            "POST",
            &format!("/v1/shares/{share_id}/tokens"),
            "tenant-a-key",
            serde_json::json!({}),
        ));
        assert_eq!(public_token.status(), StatusCode::BAD_REQUEST);
        let audits = durable_audits(&state);
        assert_eq!(audits.len(), 10);
        assert_eq!(audits[8].action, audit_action::ISSUE_SHARE_TOKEN);
        assert_eq!(audits[8].outcome, audit_outcome::ATTEMPT);
        let public_token_audit = &audits[9];
        assert_eq!(public_token_audit.action, audit_action::ISSUE_SHARE_TOKEN);
        assert_eq!(public_token_audit.outcome, audit_outcome::ERROR);
        assert_share_audit_detail(public_token_audit, &share_id, 9090, "public");
        assert!(!public_token_audit
            .detail
            .as_deref()
            .unwrap()
            .contains(token));

        let revoke = rt.block_on(request_json(
            router(state.clone()),
            "DELETE",
            &format!("/v1/shares/{share_id}"),
            "tenant-a-key",
            serde_json::json!({}),
        ));
        assert_eq!(revoke.status(), StatusCode::NO_CONTENT);
        let audits = durable_audits(&state);
        assert_eq!(audits.len(), 12);
        assert_eq!(audits[10].action, audit_action::REVOKE_SHARE);
        assert_eq!(audits[10].outcome, audit_outcome::ATTEMPT);
        let revoke_audit = &audits[11];
        assert_eq!(revoke_audit.action, audit_action::REVOKE_SHARE);
        assert_eq!(revoke_audit.outcome, audit_outcome::OK);
        assert_share_audit_detail(revoke_audit, &share_id, 9090, "public");
        assert!(audits
            .iter()
            .all(|audit| { !audit.detail.as_deref().unwrap_or_default().contains(token) }));
        drop(rt);
    }

    #[test]
    fn share_routes_reject_owner_override_and_admin_uses_service_ownership() {
        let (state, _audits) = test_state_with_audit();
        let tenant_a_vm = Uuid::new_v4();
        let tenant_b_vm = Uuid::new_v4();
        insert_vm(&state, tenant_a_vm, "tenant-a", VmStatus::Running);
        insert_vm(&state, tenant_b_vm, "tenant-b", VmStatus::Running);
        let rt = test_runtime();

        let owner_override = rt.block_on(request_json(
            router(state.clone()),
            "POST",
            "/v1/shares",
            "tenant-a-key",
            serde_json::json!({
                "vm_id": tenant_a_vm,
                "guest_port": 8080,
                "owner_key": "tenant-b",
            }),
        ));
        assert_eq!(owner_override.status(), StatusCode::BAD_REQUEST);

        let created = rt.block_on(request_json(
            router(state.clone()),
            "POST",
            "/v1/shares",
            "admin-key",
            serde_json::json!({
                "vm_id": tenant_b_vm,
                "guest_port": 8080,
                "visibility": "private",
            }),
        ));
        assert_eq!(created.status(), StatusCode::CREATED);
        let created = rt.block_on(response_json(created));
        let share_id = created["id"].as_str().unwrap();

        let admin_get = rt.block_on(request_json(
            router(state.clone()),
            "GET",
            &format!("/v1/shares/{share_id}"),
            "admin-key",
            serde_json::json!({}),
        ));
        assert_eq!(admin_get.status(), StatusCode::OK);

        let tenant_a_get = rt.block_on(request_json(
            router(state.clone()),
            "GET",
            &format!("/v1/shares/{share_id}"),
            "tenant-a-key",
            serde_json::json!({}),
        ));
        assert_eq!(tenant_a_get.status(), StatusCode::FORBIDDEN);

        let admin_list = rt.block_on(request_json(
            router(state.clone()),
            "GET",
            "/v1/shares",
            "admin-key",
            serde_json::json!({}),
        ));
        assert_eq!(admin_list.status(), StatusCode::OK);
        assert!(rt
            .block_on(response_json(admin_list))
            .as_array()
            .unwrap()
            .is_empty());

        let tenant_b_list = rt.block_on(request_json(
            router(state.clone()),
            "GET",
            "/v1/shares",
            "tenant-b-key",
            serde_json::json!({}),
        ));
        assert_eq!(tenant_b_list.status(), StatusCode::OK);
        assert_eq!(
            rt.block_on(response_json(tenant_b_list))
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let admin_update = rt.block_on(request_json(
            router(state.clone()),
            "PATCH",
            &format!("/v1/shares/{share_id}"),
            "admin-key",
            serde_json::json!({"guest_port": 9090}),
        ));
        assert_eq!(admin_update.status(), StatusCode::OK);

        let admin_revoke = rt.block_on(request_json(
            router(state.clone()),
            "DELETE",
            &format!("/v1/shares/{share_id}"),
            "admin-key",
            serde_json::json!({}),
        ));
        assert_eq!(admin_revoke.status(), StatusCode::NO_CONTENT);
        drop(rt);
    }

    #[test]
    fn share_create_rejects_invalid_guest_port_json_as_bad_request() {
        let (state, _audits) = test_state_with_audit();
        let vm_id = Uuid::new_v4();
        insert_vm(&state, vm_id, "tenant-a", VmStatus::Running);
        let rt = test_runtime();

        for body in [
            format!(r#"{{"vm_id":"{vm_id}","guest_port":65536}}"#),
            format!(r#"{{"vm_id":"{vm_id}","guest_port":-1}}"#),
            format!(r#"{{"vm_id":"{vm_id}","guest_port":"8080"}}"#),
            r#"{"vm_id":"not-a-uuid","guest_port":8080}"#.into(),
            r#"{"vm_id":"not-a-uuid","guest_port":8080"#.into(),
        ] {
            let response = rt.block_on(request_raw(
                router(state.clone()),
                "POST",
                "/v1/shares",
                Some("tenant-a-key"),
                &body,
            ));
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
        }

        drop(rt);
    }

    #[test]
    fn share_update_rejects_invalid_guest_port_json_as_bad_request() {
        let (state, _audits) = test_state_with_audit();
        let share_id = Uuid::new_v4();
        let rt = test_runtime();
        rt.block_on(insert_share(&state, share_id, "tenant-a"));

        for body in [
            r#"{"guest_port":0}"#,
            r#"{"guest_port":65536}"#,
            r#"{"guest_port":-1}"#,
            r#"{"guest_port":false}"#,
            r#"{"guest_port":8080"#,
        ] {
            let response = rt.block_on(request_raw(
                router(state.clone()),
                "PATCH",
                &format!("/v1/shares/{share_id}"),
                Some("tenant-a-key"),
                body,
            ));
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
        }

        drop(rt);
    }

    #[test]
    fn share_routes_require_an_api_key() {
        let response = test_runtime().block_on(request_raw(
            router(test_state()),
            "GET",
            "/v1/shares",
            None,
            "",
        ));

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn foreign_tenant_cannot_update_share() {
        let (state, _audits) = test_state_with_audit();
        let share_id = Uuid::new_v4();
        let rt = test_runtime();
        rt.block_on(insert_share(&state, share_id, "tenant-b"));

        let response = rt.block_on(request_json(
            router(state.clone()),
            "PATCH",
            &format!("/v1/shares/{share_id}"),
            "tenant-a-key",
            serde_json::json!({"guest_port": 9090}),
        ));

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let audits = durable_audits(&state);
        assert_eq!(audits.len(), 2);
        assert_eq!(audits[0].outcome, audit_outcome::ATTEMPT);
        assert_eq!(audits[1].action, audit_action::UPDATE_SHARE);
        assert_eq!(audits[1].outcome, audit_outcome::DENIED);
        // Only the caller's own request fields; nothing about the share.
        for audit in &audits {
            assert_eq!(audit.vm_id, None);
            assert_eq!(
                audit.detail.as_deref(),
                Some(format!("share_id={share_id}; guest_port=9090").as_str())
            );
        }
        drop(rt);
    }

    #[test]
    fn foreign_tenant_cannot_revoke_share() {
        let (state, _audits) = test_state_with_audit();
        let share_id = Uuid::new_v4();
        let rt = test_runtime();
        rt.block_on(insert_share(&state, share_id, "tenant-b"));

        let response = rt.block_on(request_json(
            router(state.clone()),
            "DELETE",
            &format!("/v1/shares/{share_id}"),
            "tenant-a-key",
            serde_json::json!({}),
        ));

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let audits = durable_audits(&state);
        assert_eq!(audits.len(), 2);
        assert_eq!(audits[0].outcome, audit_outcome::ATTEMPT);
        assert_eq!(audits[1].action, audit_action::REVOKE_SHARE);
        assert_eq!(audits[1].outcome, audit_outcome::DENIED);
        assert_foreign_share_audits(&audits, share_id);

        let admin = rt.block_on(request_json(
            router(state.clone()),
            "DELETE",
            &format!("/v1/shares/{share_id}"),
            "admin-key",
            serde_json::json!({}),
        ));
        assert_eq!(admin.status(), StatusCode::NO_CONTENT);
        let admin_attempt = &durable_audits(&state)[2];
        assert_eq!(admin_attempt.outcome, audit_outcome::ATTEMPT);
        assert!(admin_attempt.vm_id.is_some());
        assert_share_audit_detail(admin_attempt, &share_id.to_string(), 8080, "private");
        drop(rt);
    }

    #[test]
    fn foreign_tenant_cannot_issue_share_token() {
        let (mut state, _audits) = test_state_with_audit();
        state.config.share_token_key = Some([7; 32]);
        let share_id = Uuid::new_v4();
        let rt = test_runtime();
        rt.block_on(insert_share(&state, share_id, "tenant-b"));

        let response = rt.block_on(request_json(
            router(state.clone()),
            "POST",
            &format!("/v1/shares/{share_id}/tokens"),
            "tenant-a-key",
            serde_json::json!({}),
        ));

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let audits = durable_audits(&state);
        assert_eq!(audits.len(), 2);
        assert_eq!(audits[0].outcome, audit_outcome::ATTEMPT);
        assert_eq!(audits[1].action, audit_action::ISSUE_SHARE_TOKEN);
        assert_eq!(audits[1].outcome, audit_outcome::DENIED);
        assert_foreign_share_audits(&audits, share_id);
        drop(rt);
    }

    #[test]
    fn share_route_rejects_malformed_uuid_paths() {
        let rt = test_runtime();
        for (method, path) in [
            ("GET", "/v1/shares/not-a-uuid"),
            ("PATCH", "/v1/shares/not-a-uuid"),
            ("DELETE", "/v1/shares/not-a-uuid"),
            ("POST", "/v1/shares/not-a-uuid/tokens"),
        ] {
            let response = rt.block_on(request_json(
                router(test_state()),
                method,
                path,
                "tenant-a-key",
                serde_json::json!({}),
            ));
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{method} {path}"
            );
            assert_eq!(
                rt.block_on(response_json(response))["error"],
                "invalid share request"
            );
        }
        drop(rt);
    }

    #[test]
    fn stale_share_update_returns_conflict() {
        let (state, _audits) = test_state_with_audit();
        let share_id = Uuid::new_v4();
        let rt = test_runtime();
        rt.block_on(insert_share(&state, share_id, "tenant-a"));

        let revoke = rt.block_on(request_json(
            router(state.clone()),
            "DELETE",
            &format!("/v1/shares/{share_id}"),
            "tenant-a-key",
            serde_json::json!({}),
        ));
        assert_eq!(revoke.status(), StatusCode::NO_CONTENT);

        let update = rt.block_on(request_json(
            router(state),
            "PATCH",
            &format!("/v1/shares/{share_id}"),
            "tenant-a-key",
            serde_json::json!({"guest_port": 9090}),
        ));
        assert_eq!(update.status(), StatusCode::CONFLICT);
        drop(rt);
    }

    #[test]
    fn share_create_does_not_rely_on_background_audit_channel() {
        let (state, audits) = test_state_with_audit();
        drop(audits);
        let vm_id = Uuid::new_v4();
        insert_vm(&state, vm_id, "tenant-a", VmStatus::Running);
        let rt = test_runtime();

        let response = rt.block_on(request_json(
            router(state.clone()),
            "POST",
            "/v1/shares",
            "tenant-a-key",
            serde_json::json!({"vm_id": vm_id, "guest_port": 8080}),
        ));
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(durable_audits(&state).len(), 2);
        drop(rt);
    }

    #[test]
    fn share_create_persists_durable_intent_and_outcome() {
        let (state, _audits) = test_state_with_audit();
        let vm_id = Uuid::new_v4();
        insert_vm(&state, vm_id, "tenant-a", VmStatus::Running);
        let rt = test_runtime();

        let response = rt.block_on(request_json(
            router(state.clone()),
            "POST",
            "/v1/shares",
            "tenant-a-key",
            serde_json::json!({"vm_id": vm_id, "guest_port": 8080, "visibility": "public"}),
        ));

        assert_eq!(response.status(), StatusCode::CREATED);
        let share_id = rt.block_on(response_json(response))["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let audits = state.store.lock().unwrap().list_unsent_audit(10).unwrap();
        assert_eq!(audits.len(), 2);
        assert_eq!(audits[0].action, audit_action::CREATE_SHARE);
        assert_eq!(audits[0].outcome, "attempt");
        assert_eq!(audits[0].vm_id, Some(vm_id));
        assert!(audits[0]
            .detail
            .as_deref()
            .unwrap()
            .contains(&format!("vm_id={vm_id}")));
        assert!(!audits[0].detail.as_deref().unwrap().contains("unknown"));
        assert_eq!(audits[1].action, audit_action::CREATE_SHARE);
        assert_eq!(audits[1].outcome, audit_outcome::OK);
        assert_eq!(audits[1].vm_id, Some(vm_id));
        assert_share_audit_detail(&audits[1], &share_id, 8080, "public");
        drop(rt);
    }

    #[test]
    fn durable_share_intent_exists_before_create_mutates() {
        let (mut state, _audits) = test_state_with_audit();
        let vm_id = Uuid::new_v4();
        insert_vm(&state, vm_id, "tenant-a", VmStatus::Running);
        let (intent_tx, intent_rx) = mpsc::channel();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        state.audit_outbox = Arc::new(BlockingFirstAuditOutbox {
            store: Arc::clone(&state.store),
            intent_tx,
            gate: Arc::clone(&gate),
            calls: AtomicUsize::default(),
        });
        let identity = state.config.api_keys.resolve("tenant-a-key").unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let response = rt.block_on(async {
            let request_state = state.clone();
            let request = tokio::spawn(async move {
                request_json(
                    router(request_state),
                    "POST",
                    "/v1/shares",
                    "tenant-a-key",
                    serde_json::json!({"vm_id": vm_id, "guest_port": 8080}),
                )
                .await
            });

            intent_rx
                .recv_timeout(std::time::Duration::from_secs(1))
                .expect("durable intent should be written before the mutation");
            let audits = durable_audits(&state);
            assert_eq!(audits.len(), 1);
            assert_eq!(audits[0].action, audit_action::CREATE_SHARE);
            assert_eq!(audits[0].outcome, audit_outcome::ATTEMPT);
            assert!(crate::shares::list(&state, &identity)
                .await
                .unwrap()
                .is_empty());

            let (released, wake) = &*gate;
            *released.lock().unwrap() = true;
            wake.notify_one();
            request.await.unwrap()
        });

        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(durable_audits(&state).len(), 2);
        drop(rt);
    }

    #[test]
    fn share_create_does_not_mutate_when_durable_intent_persistence_fails() {
        let (mut state, _audits) = test_state_with_audit();
        state.audit_outbox = Arc::new(AlwaysFailAuditOutbox);
        let vm_id = Uuid::new_v4();
        insert_vm(&state, vm_id, "tenant-a", VmStatus::Running);
        let rt = test_runtime();

        let response = rt.block_on(request_json(
            router(state.clone()),
            "POST",
            "/v1/shares",
            "tenant-a-key",
            serde_json::json!({"vm_id": vm_id, "guest_port": 8080}),
        ));

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            rt.block_on(response_json(response))["error"],
            "share audit unavailable"
        );
        assert!(rt
            .block_on(crate::shares::list(
                &state,
                &state.config.api_keys.resolve("tenant-a-key").unwrap()
            ))
            .unwrap()
            .is_empty());
        drop(rt);
    }

    #[test]
    fn share_create_returns_503_when_durable_outcome_persistence_fails() {
        let (mut state, _audits) = test_state_with_audit();
        state.audit_outbox = Arc::new(PersistFirstThenFailAuditOutbox {
            store: Arc::clone(&state.store),
            calls: AtomicUsize::default(),
        });
        let vm_id = Uuid::new_v4();
        insert_vm(&state, vm_id, "tenant-a", VmStatus::Running);
        let rt = test_runtime();

        let response = rt.block_on(request_json(
            router(state.clone()),
            "POST",
            "/v1/shares",
            "tenant-a-key",
            serde_json::json!({"vm_id": vm_id, "guest_port": 8080}),
        ));

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            rt.block_on(response_json(response))["error"],
            "share audit unavailable"
        );
        let audits = durable_audits(&state);
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].action, audit_action::CREATE_SHARE);
        assert_eq!(audits[0].outcome, audit_outcome::ATTEMPT);
        assert_eq!(audits[0].vm_id, Some(vm_id));
        assert!(audits[0]
            .detail
            .as_deref()
            .unwrap()
            .contains("guest_port=8080"));
        let shares = rt
            .block_on(crate::shares::list(
                &state,
                &state.config.api_keys.resolve("tenant-a-key").unwrap(),
            ))
            .unwrap();
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].vm_id, vm_id);
        assert_eq!(shares[0].guest_port, 8080);
        drop(rt);
    }

    #[test]
    fn malformed_share_requests_are_durably_audited_without_unknown_fields() {
        let (state, _audits) = test_state_with_audit();
        let share_id = Uuid::new_v4();
        let vm_id = Uuid::new_v4();
        let rt = test_runtime();
        rt.block_on(insert_share(&state, share_id, "tenant-a"));
        insert_vm(&state, vm_id, "tenant-a", VmStatus::Running);

        let malformed_create = rt.block_on(request_raw(
            router(state.clone()),
            "POST",
            "/v1/shares",
            Some("tenant-a-key"),
            &format!(r#"{{"vm_id":"{vm_id}","guest_port":65536}}"#),
        ));
        assert_eq!(malformed_create.status(), StatusCode::BAD_REQUEST);

        let malformed_body = rt.block_on(request_raw(
            router(state.clone()),
            "PATCH",
            &format!("/v1/shares/{share_id}"),
            Some("tenant-a-key"),
            r#"{"guest_port":8080"#,
        ));
        assert_eq!(malformed_body.status(), StatusCode::BAD_REQUEST);

        let malformed_id = rt.block_on(request_raw(
            router(state.clone()),
            "DELETE",
            "/v1/shares/not-a-uuid",
            Some("tenant-a-key"),
            "",
        ));
        assert_eq!(malformed_id.status(), StatusCode::BAD_REQUEST);

        let audits = state.store.lock().unwrap().list_unsent_audit(10).unwrap();
        assert_eq!(audits.len(), 6);
        assert_eq!(audits[0].action, audit_action::CREATE_SHARE);
        assert_eq!(audits[0].outcome, audit_outcome::ATTEMPT);
        assert_eq!(audits[0].vm_id, Some(vm_id));
        assert!(audits[0]
            .detail
            .as_deref()
            .unwrap()
            .contains("attempted_guest_port=65536"));
        assert_eq!(audits[1].outcome, audit_outcome::ERROR);
        assert_eq!(audits[2].action, audit_action::UPDATE_SHARE);
        assert_eq!(audits[2].outcome, audit_outcome::ATTEMPT);
        assert_share_audit_detail(&audits[2], &share_id.to_string(), 8080, "private");
        assert_eq!(audits[3].outcome, audit_outcome::ERROR);
        assert_eq!(audits[4].action, audit_action::REVOKE_SHARE);
        assert_eq!(audits[4].outcome, audit_outcome::ATTEMPT);
        assert_eq!(audits[4].vm_id, None);
        assert_eq!(audits[4].detail, None);
        assert_eq!(audits[5].outcome, audit_outcome::ERROR);
        assert_eq!(audits[5].detail, None);
        assert!(audits.iter().all(|audit| !audit
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("unknown")));
        drop(rt);
    }

    #[test]
    fn share_peer_unauthorized_is_owner_unavailable_and_audited_as_error() {
        let (state, _audits) = test_state_with_audit();
        let response = ShareApiError::from_service(OrchError::Unauthorized).into_response();
        let rt = test_runtime();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            rt.block_on(response_json(response))["error"],
            "owner_unavailable"
        );
        assert!(record_share_audit(
            &state,
            &state.config.api_keys.resolve("tenant-a-key").unwrap(),
            audit_action::CREATE_SHARE,
            ShareAuditFields::default(),
            audit_outcome_for(&OrchError::Unauthorized),
        )
        .is_ok());
        let audits = durable_audits(&state);
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].outcome, audit_outcome::ERROR);
        drop(rt);
    }

    #[test]
    fn share_internal_errors_are_unavailable_without_source_details() {
        let (mut state, _audits) = test_state_with_audit();
        state.config.share_token_key = Some([7; 32]);
        state.config.share_token_ttl_secs = 0;
        let share_id = Uuid::new_v4();
        let rt = test_runtime();
        rt.block_on(insert_share(&state, share_id, "tenant-a"));

        let response = rt.block_on(request_json(
            router(state),
            "POST",
            &format!("/v1/shares/{share_id}/tokens"),
            "tenant-a-key",
            serde_json::json!({}),
        ));

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let error = rt.block_on(response_json(response));
        assert_eq!(error["error"], "share service unavailable");
        assert!(!error["error"]
            .as_str()
            .unwrap()
            .contains("share token TTL must be positive"));

        let peer_response = ShareApiError::from_service(OrchError::Internal(
            "peer http://10.0.0.2:8443/internal/v1/vms upstream body: connection refused".into(),
        ))
        .into_response();
        assert_eq!(peer_response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let peer_error = rt.block_on(response_json(peer_response));
        assert_eq!(peer_error["error"], "share service unavailable");
        assert!(!peer_error["error"].as_str().unwrap().contains("10.0.0.2"));
        assert!(!peer_error["error"]
            .as_str()
            .unwrap()
            .contains("connection refused"));
        drop(rt);
    }

    struct AlwaysFailAuditOutbox;

    impl audit::DurableAuditOutbox for AlwaysFailAuditOutbox {
        fn enqueue(&self, _: &AuditEvent) -> Result<(), ()> {
            Err(())
        }
    }

    struct PersistFirstThenFailAuditOutbox {
        store: Arc<Mutex<Store>>,
        calls: AtomicUsize,
    }

    impl audit::DurableAuditOutbox for PersistFirstThenFailAuditOutbox {
        fn enqueue(&self, event: &AuditEvent) -> Result<(), ()> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                let store = self.store.lock().map_err(|_| ())?;
                store.enqueue_audit(event).map_err(|_| ())
            } else {
                Err(())
            }
        }
    }

    struct BlockingFirstAuditOutbox {
        store: Arc<Mutex<Store>>,
        intent_tx: mpsc::Sender<()>,
        gate: Arc<(Mutex<bool>, Condvar)>,
        calls: AtomicUsize,
    }

    impl audit::DurableAuditOutbox for BlockingFirstAuditOutbox {
        fn enqueue(&self, event: &AuditEvent) -> Result<(), ()> {
            {
                let store = self.store.lock().map_err(|_| ())?;
                store.enqueue_audit(event).map_err(|_| ())?;
            }
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                self.intent_tx.send(()).map_err(|_| ())?;
                let (released, wake) = &*self.gate;
                let mut released = released.lock().map_err(|_| ())?;
                while !*released {
                    released = wake.wait(released).map_err(|_| ())?;
                }
            }
            Ok(())
        }
    }

    pub(crate) fn test_state() -> AppState {
        test_state_with_audit().0
    }

    pub(crate) fn test_state_with_audit() -> (AppState, tokio::sync::mpsc::Receiver<StoreWrite>) {
        let test_root = PathBuf::from(format!("target/taritd-api-test-{}", unsafe {
            libc::geteuid()
        }));
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            api_keys: ApiKeyRegistry::from_plaintext_entries(vec![
                ("tenant-a-key".into(), "tenant-a".into(), ApiRole::User, 1),
                ("tenant-b-key".into(), "tenant-b".into(), ApiRole::User, 2),
                ("admin-key".into(), "admin".into(), ApiRole::Admin, 0),
            ])
            .unwrap(),
            host_id: "test-host".into(),
            host_session_id: Uuid::nil(),
            vmm_bin: test_root.join("vmm"),
            kernel: test_root.join("kernel"),
            rootfs: test_root.join("rootfs"),
            socket_dir: test_root.join("sockets"),
            db_path: test_root.join("fleet.db"),
            net_state_path: test_root.join("net-state.json"),
            images_dir: test_root.join("images"),
            shared_block: None,
            image_admission_policy: crate::image::ImageAdmissionPolicy::default(),
            max_vms: 4,
            max_vcpus: 4,
            max_memory_mib: 1024,
            peer_secret: "peer-secret".into(),
            peer_listen: None,
            peer_tls: None,
            database_url: None,
            rpc_addr: "http://127.0.0.1:0".into(),
            allow_insecure_peer_http: true,
            enable_net: false,
            guest_dns: Vec::new(),
            deny_egress_cidrs: Vec::new(),
            egress_exits: Default::default(),
            require_post_fork_hook: false,
            rootfs_read_only: false,
            metrics_expose_tenant_labels: false,
            api_max_in_flight: 128,
            async_execution_limits: Default::default(),
            execution_retention_hours: 24,
            max_concurrent_snapshots: 2,
            api_requests_per_second: 10_000,
            api_request_timeout_ms: 5_000,
            api_max_body_bytes: 1024 * 1024,
            vm_cgroup_parent: None,
            vm_jail: None,
            vm_cgroup_pids_max: 1024,
            vm_io_quota: crate::config::VmIoQuotaConfig::default(),
            vm_net_quota: crate::config::VmNetQuotaConfig::default(),
            disk_pressure: crate::config::DiskPressureConfig::default(),
            warm_pool: WarmPoolConfig::default(),
            admission_timeout_ms: 1,
            reap_on_shutdown: true,
            verified_files: Default::default(),
            region: "local".into(),
            zone: "local".into(),
            cloud: "onprem".into(),
            autoscale: AutoscaleConfig::default(),
            ssh_gateway_enabled: false,
            ssh_gateway_addr: "127.0.0.1:0".parse().unwrap(),
            ssh_gateway_host_key_path: test_root.join("ssh_host"),
            share_listen: None,
            share_domain: None,
            share_token_key: None,
            share_token_ttl_secs: 300,
            share_connect_timeout_ms: 10_000,
            share_idle_timeout_secs: 300,
            share_private_forward_headers: None,
        };
        let store = Arc::new(Mutex::new(Store::open(":memory:").unwrap()));
        let shares = ShareRepository::new(Arc::clone(&store), None);
        let (store_tx, store_rx) = tokio::sync::mpsc::channel(128);
        (
            AppState {
                config: config.clone(),
                audit_outbox: Arc::new(audit::LocalAuditOutbox::new(Arc::clone(&store))),
                store,
                exec_cache: Arc::new(RwLock::new(HashMap::new())),
                vm_cache: Arc::new(RwLock::new(HashMap::new())),
                store_tx,
                lifecycle: Arc::new(Mutex::new(HashMap::new())),
                activation_gates: Arc::new(Mutex::new(HashMap::new())),
                lifecycle_faults: Arc::new(Mutex::new(Vec::new())),
                lifecycle_pauses: Arc::new(Mutex::new(HashMap::new())),
                terminal_transition_gate: Arc::new(tokio::sync::Mutex::new(())),
                pty_registry: Arc::new(PtyRegistry::default()),
                activity: Default::default(),
                agent_limits: Default::default(),
                egress_names: Default::default(),
                vault: Default::default(),
                egress_proxy: Default::default(),
                events: Default::default(),
                supervisor: Arc::new(VmmSupervisor::new(config.clone())),
                scheduler: Arc::new(Scheduler::new(config)),
                peer: Arc::new(PeerClient::new("peer-secret".into())),
                shares,
                fleet: None,
                metrics: Arc::new(Metrics::default()),
                share_runtime: Arc::new(crate::share_gateway::ShareRuntime::default()),
            },
            store_rx,
        )
    }

    pub(crate) fn test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    pub(crate) fn insert_vm(state: &AppState, id: Uuid, tenant: &str, status: VmStatus) {
        let now = Timestamp::now();
        let record = VmRecord {
            id,
            host_id: state.config.host_id.clone(),
            owner_key: Some(tenant.into()),
            api_key_id: None,
            status,
            revision: 1,
            startup_path: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "kernel".into(),
            rootfs_path: None,
            rootfs_read_only: false,
            cmdline: "console=ttyS0".into(),
            runtime_layout: None,
            socket_path: None,
            pid: None,
            created_at: now,
            updated_at: now,
        };
        state.store.lock().unwrap().insert_vm(&record).unwrap();
        state.vm_cache.write().unwrap().insert(id, record);
    }

    pub(crate) async fn request_json(
        app: Router,
        method: &str,
        uri: &str,
        api_key: &str,
        body: serde_json::Value,
    ) -> Response {
        app.oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("X-API-Key", api_key)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
    }

    async fn request_raw(
        app: Router,
        method: &str,
        uri: &str,
        api_key: Option<&str>,
        body: &str,
    ) -> Response {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(api_key) = api_key {
            request = request.header("X-API-Key", api_key);
        }
        app.oneshot(request.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap()
    }

    async fn insert_share(state: &AppState, id: Uuid, owner_key: &str) {
        let now = Timestamp::now();
        state
            .shares
            .insert(&ShareRecord {
                id,
                slug: id.simple().to_string(),
                owner_key: owner_key.into(),
                vm_id: Uuid::new_v4(),
                guest_port: 8080,
                visibility: ShareVisibility::Private,
                token_version: 0,
                revoked_at: None,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
    }

    pub(crate) async fn response_json(response: Response) -> serde_json::Value {
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    fn durable_audits(state: &AppState) -> Vec<AuditEvent> {
        state.store.lock().unwrap().list_unsent_audit(100).unwrap()
    }

    /// A denied caller can read its audit trail back, so it must not learn the
    /// share's VM, port, or visibility from it.
    fn assert_foreign_share_audits(audits: &[AuditEvent], share_id: Uuid) {
        for audit in audits {
            assert_eq!(audit.vm_id, None);
            assert_eq!(
                audit.detail.as_deref(),
                Some(format!("share_id={share_id}").as_str())
            );
        }
    }

    fn assert_share_audit_detail(
        audit: &AuditEvent,
        share_id: &str,
        guest_port: u16,
        visibility: &str,
    ) {
        let detail = audit.detail.as_deref().unwrap();
        assert!(detail.contains(&format!("share_id={share_id}")));
        assert!(detail.contains(&format!("guest_port={guest_port}")));
        assert!(detail.contains(&format!("visibility={visibility}")));
    }

    /// A fork child's secret bindings are part of the fork, like its egress
    /// policy and exit: a child that cannot take them fails the inheritance,
    /// so the fork is not committed and the caller removes the child. The
    /// child here is missing from the store, as after a delete that won the
    /// race, so storing its bindings fails.
    #[test]
    fn a_fork_child_that_cannot_take_its_sources_secrets_fails_the_fork() {
        let state = test_state();
        let identity = ApiIdentity {
            tenant: "tenant-a".into(),
            role: ApiRole::User,
            max_vms: None,
            api_key_id: "key-a".into(),
        };
        let source = Uuid::new_v4();
        insert_vm(&state, source, "tenant-a", VmStatus::Running);
        let created_at = ops::get_local(&state, source).unwrap().created_at;
        state
            .store
            .lock()
            .unwrap()
            .set_vm_credentials(
                "tenant-a",
                source,
                created_at,
                &["llm".into()],
                Timestamp::now(),
            )
            .unwrap();
        let source_record = ops::get_local(&state, source).unwrap();
        let runtime = test_runtime();

        // Control: a child that exists takes the binding.
        let child = Uuid::new_v4();
        insert_vm(&state, child, "tenant-a", VmStatus::Running);
        runtime
            .block_on(inherit_fork_settings(
                &state,
                &identity,
                &source_record,
                true,
                child,
            ))
            .unwrap();
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .get_vm_credentials("tenant-a", child)
                .unwrap(),
            ["llm"]
        );

        // The child is known to the node but its row is gone.
        let orphan = Uuid::new_v4();
        let mut record = ops::get_local(&state, child).unwrap();
        record.id = orphan;
        state.vm_cache.write().unwrap().insert(orphan, record);
        let inherited = runtime.block_on(inherit_fork_settings(
            &state,
            &identity,
            &source_record,
            true,
            orphan,
        ));
        assert!(
            inherited.is_err(),
            "a child without its source's secrets was handed over: {inherited:?}"
        );
    }
}
