use axum::{
    extract::{
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
        Extension, Path, Query, Request, State,
    },
    http::StatusCode,
    response::Response,
    Json,
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};
use tarit_types::OrchError;
use tarit_types::Timestamp;
use tarit_types::VmRecord;
use tarit_vmm_client::{
    PtyResize, PtyStreamFrame, MAX_FRAME_LEN, TYPE_DATA, TYPE_ERROR, TYPE_EXIT, TYPE_RESIZE,
};
use time::SignedDuration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

use crate::{
    api::{ensure_vm_access, ApiError, AppState},
    cluster::Owner,
    config::{ApiIdentity, PtyConnectionLimits},
    ops,
};

#[derive(Debug)]
pub(crate) struct PtyRegistry {
    sessions: Mutex<HashMap<Uuid, PtySession>>,
    active_connections: Arc<ActiveConnectionState>,
}

const CONNECT_TOKEN_TTL_SECS: i64 = 5 * 60;
const MAX_PENDING_PTY_SESSIONS: usize = 4_096;
const MAX_PENDING_PTY_SESSIONS_PER_VM: usize = 32;
const MAX_PENDING_PTY_SESSIONS_PER_TENANT: usize = 128;
const MAX_SHELL_BYTES: usize = 4_096;
const PTY_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5 * 60);

impl Default for PtyRegistry {
    fn default() -> Self {
        Self::new(PtyConnectionLimits::default())
    }
}

#[derive(Debug, Default)]
struct ActiveConnectionCounts {
    total: usize,
    by_tenant: HashMap<String, usize>,
    by_vm: HashMap<Uuid, usize>,
}

#[derive(Debug)]
struct ActiveConnectionState {
    limits: PtyConnectionLimits,
    global: Arc<tokio::sync::Semaphore>,
    counts: Mutex<ActiveConnectionCounts>,
    rejected_global: AtomicU64,
    rejected_tenant: AtomicU64,
    rejected_vm: AtomicU64,
}

#[derive(Debug)]
pub(crate) struct PtyConnectionPermit {
    state: Arc<ActiveConnectionState>,
    tenant: String,
    vm_id: Uuid,
    _global: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for PtyConnectionPermit {
    fn drop(&mut self) {
        let mut counts = self
            .state
            .counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        counts.total = counts.total.saturating_sub(1);
        decrement_active_count(&mut counts.by_tenant, &self.tenant);
        decrement_active_count(&mut counts.by_vm, &self.vm_id);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PtyConnectionStats {
    pub(crate) active: usize,
    pub(crate) limit_global: usize,
    pub(crate) limit_per_tenant: usize,
    pub(crate) limit_per_vm: usize,
    pub(crate) rejected_global: u64,
    pub(crate) rejected_tenant: u64,
    pub(crate) rejected_vm: u64,
}

fn decrement_active_count<K>(counts: &mut HashMap<K, usize>, key: &K)
where
    K: Eq + std::hash::Hash,
{
    let remove = match counts.get_mut(key) {
        Some(count) if *count > 1 => {
            *count -= 1;
            false
        }
        Some(_) => true,
        None => false,
    };
    if remove {
        counts.remove(key);
    }
}

fn increment_rejection(counter: &AtomicU64) {
    crate::metrics::increment_counter(counter, 1);
}

#[derive(Debug, Clone)]
pub(crate) struct PtySession {
    pty_id: Uuid,
    vm_id: Uuid,
    cols: u16,
    rows: u16,
    shell: Option<String>,
    created_at: Timestamp,
    /// Unguessable, per-session token issued to the authenticated caller that
    /// created this session. The WebSocket upgrade authenticates with this
    /// token instead of the caller's long-lived API key, so the account
    /// credential never appears in a URL, proxy log, or browser history.
    connect_token: String,
    /// Identity of the caller that created the session, used to re-check VM
    /// access when the WebSocket connects.
    owner: ApiIdentity,
    connect_token_expires_at: Timestamp,
    active_connection: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreatePtySessionRequest {
    cols: u16,
    rows: u16,
    #[serde(default)]
    shell: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ResizePtySessionRequest {
    cols: u16,
    rows: u16,
}

#[derive(Debug, Serialize)]
pub(crate) struct CreatePtySessionResponse {
    pty_id: Uuid,
    cols: u16,
    rows: u16,
    /// Short-lived token to authenticate the WebSocket upgrade for this
    /// session. Pass it as the `token` query parameter on the connect URL.
    connect_token: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct PtyResizeResponse {
    pty_id: Uuid,
    cols: u16,
    rows: u16,
}

#[derive(Debug, Serialize)]
pub(crate) struct PtySessionResponse {
    pty_id: Uuid,
    vm_id: Uuid,
    cols: u16,
    rows: u16,
    shell: Option<String>,
    created_at: Timestamp,
}

#[derive(Debug, Serialize)]
pub(crate) struct ListPtySessionsResponse {
    sessions: Vec<PtySessionResponse>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct WsQuery {
    /// Per-session PTY connect token returned by the create-session call.
    token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WsControl {
    Resize { cols: u16, rows: u16 },
}

impl PtyRegistry {
    pub(crate) fn new(limits: PtyConnectionLimits) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            active_connections: Arc::new(ActiveConnectionState {
                limits,
                global: Arc::new(tokio::sync::Semaphore::new(limits.global)),
                counts: Mutex::new(ActiveConnectionCounts::default()),
                rejected_global: AtomicU64::new(0),
                rejected_tenant: AtomicU64::new(0),
                rejected_vm: AtomicU64::new(0),
            }),
        }
    }

    pub(crate) fn connection_stats(&self) -> PtyConnectionStats {
        let active = self
            .active_connections
            .counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .total;
        PtyConnectionStats {
            active,
            limit_global: self.active_connections.limits.global,
            limit_per_tenant: self.active_connections.limits.per_tenant,
            limit_per_vm: self.active_connections.limits.per_vm,
            rejected_global: self
                .active_connections
                .rejected_global
                .load(Ordering::Relaxed),
            rejected_tenant: self
                .active_connections
                .rejected_tenant
                .load(Ordering::Relaxed),
            rejected_vm: self.active_connections.rejected_vm.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn create(
        &self,
        vm_id: Uuid,
        cols: u16,
        rows: u16,
        shell: Option<String>,
        owner: ApiIdentity,
    ) -> Result<PtySession, OrchError> {
        validate_dimensions(cols, rows)?;
        validate_shell(shell.as_deref())?;
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| OrchError::Internal("pty registry lock".into()))?;
        purge_expired_sessions(&mut sessions);
        // Only sessions that are not connected count against the tenant's
        // pending cap. Established connections are bounded separately and
        // configurably by PtyConnectionLimits.per_tenant, so a tenant's live
        // shells neither block its own new sessions nor shrink this budget.
        if sessions
            .values()
            .filter(|session| !session.active_connection && session.owner.tenant == owner.tenant)
            .count()
            >= MAX_PENDING_PTY_SESSIONS_PER_TENANT
            || sessions.len() >= MAX_PENDING_PTY_SESSIONS
            || sessions
                .values()
                .filter(|session| session.vm_id == vm_id)
                .count()
                >= MAX_PENDING_PTY_SESSIONS_PER_VM
        {
            return Err(OrchError::Overloaded {
                message: "too many pending PTY sessions".into(),
                retry_after_secs: 1,
            });
        }
        let session = PtySession {
            pty_id: Uuid::new_v4(),
            vm_id,
            cols,
            rows,
            shell,
            created_at: Timestamp::now(),
            connect_token: generate_connect_token(),
            owner,
            connect_token_expires_at: Timestamp::now()
                + SignedDuration::seconds(CONNECT_TOKEN_TTL_SECS),
            active_connection: false,
        };
        sessions.insert(session.pty_id, session.clone());
        Ok(session)
    }

    pub(crate) fn list(&self, vm_id: Uuid) -> Vec<PtySession> {
        self.sessions
            .lock()
            .map(|mut sessions| {
                purge_expired_sessions(&mut sessions);
                sessions
                    .values()
                    .filter(|session| session.vm_id == vm_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn get(&self, vm_id: Uuid, pty_id: Uuid) -> Result<PtySession, OrchError> {
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| OrchError::Internal("pty registry lock".into()))?;
        purge_expired_sessions(&mut sessions);
        sessions
            .get(&pty_id)
            .filter(|session| session.vm_id == vm_id)
            .cloned()
            .ok_or_else(|| OrchError::NotFound(format!("pty session {pty_id} not found")))
    }

    pub(crate) fn delete(&self, vm_id: Uuid, pty_id: Uuid) -> Result<(), OrchError> {
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| OrchError::Internal("pty registry lock".into()))?;
        match sessions.get(&pty_id) {
            Some(session) if session.vm_id == vm_id => {
                if session.active_connection {
                    return Err(OrchError::Conflict("PTY session is connected".into()));
                }
                sessions.remove(&pty_id);
                Ok(())
            }
            _ => Err(OrchError::NotFound(format!(
                "pty session {pty_id} not found"
            ))),
        }
    }

    pub(crate) fn resize(
        &self,
        vm_id: Uuid,
        pty_id: Uuid,
        cols: u16,
        rows: u16,
    ) -> Result<PtySession, OrchError> {
        validate_dimensions(cols, rows)?;
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| OrchError::Internal("pty registry lock".into()))?;
        let session = sessions
            .get_mut(&pty_id)
            .filter(|session| session.vm_id == vm_id)
            .ok_or_else(|| OrchError::NotFound(format!("pty session {pty_id} not found")))?;
        session.cols = cols;
        session.rows = rows;
        Ok(session.clone())
    }

    pub(crate) fn finish_connection(&self, vm_id: Uuid, pty_id: Uuid) {
        let mut sessions = match self.sessions.lock() {
            Ok(sessions) => sessions,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(session) = sessions
            .get_mut(&pty_id)
            .filter(|session| session.vm_id == vm_id)
        {
            session.active_connection = false;
            session.connect_token_expires_at =
                Timestamp::now() + SignedDuration::seconds(CONNECT_TOKEN_TTL_SECS);
        }
        purge_expired_sessions(&mut sessions);
    }

    pub(crate) fn close_vm_sessions(&self, vm_id: Uuid) {
        let mut sessions = match self.sessions.lock() {
            Ok(sessions) => sessions,
            Err(poisoned) => poisoned.into_inner(),
        };
        sessions.retain(|_, session| session.vm_id != vm_id);
    }

    /// PTY and SSH connections open on the VM right now.
    pub(crate) fn vm_connections(&self, vm_id: Uuid) -> usize {
        self.active_connections
            .counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .by_vm
            .get(&vm_id)
            .copied()
            .unwrap_or_default()
    }

    pub(crate) fn try_acquire_connection(
        &self,
        tenant: &str,
        vm_id: Uuid,
    ) -> Result<PtyConnectionPermit, OrchError> {
        let global = match Arc::clone(&self.active_connections.global).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                increment_rejection(&self.active_connections.rejected_global);
                return Err(OrchError::Overloaded {
                    message: "too many active PTY connections".into(),
                    retry_after_secs: 1,
                });
            }
        };
        let mut counts = self
            .active_connections
            .counts
            .lock()
            .map_err(|_| OrchError::Internal("PTY active connection lock".into()))?;
        if counts.by_vm.get(&vm_id).copied().unwrap_or_default()
            >= self.active_connections.limits.per_vm
        {
            increment_rejection(&self.active_connections.rejected_vm);
            return Err(OrchError::Overloaded {
                message: "too many active PTY connections for VM".into(),
                retry_after_secs: 1,
            });
        }
        if counts.by_tenant.get(tenant).copied().unwrap_or_default()
            >= self.active_connections.limits.per_tenant
        {
            increment_rejection(&self.active_connections.rejected_tenant);
            return Err(OrchError::Overloaded {
                message: "too many active PTY connections for tenant".into(),
                retry_after_secs: 1,
            });
        }
        counts.total += 1;
        *counts.by_tenant.entry(tenant.to_string()).or_default() += 1;
        *counts.by_vm.entry(vm_id).or_default() += 1;
        drop(counts);
        Ok(PtyConnectionPermit {
            state: Arc::clone(&self.active_connections),
            tenant: tenant.to_string(),
            vm_id,
            _global: global,
        })
    }

    // Admission lookup is deliberately non-consuming. The upgrade still
    // reserves the session atomically in admit_connect, including race checks.
    fn connect_identity(&self, vm_id: Uuid, pty_id: Uuid, provided: &str) -> Option<ApiIdentity> {
        let sessions = self.sessions.lock().ok()?;
        let session = sessions.get(&pty_id)?;
        (session.vm_id == vm_id
            && !session.active_connection
            && session.connect_token_expires_at >= Timestamp::now()
            && !provided.is_empty()
            && connect_token_matches(provided, &session.connect_token))
        .then(|| session.owner.clone())
    }

    pub(crate) fn admit_connect(
        &self,
        vm_id: Uuid,
        pty_id: Uuid,
        provided: &str,
    ) -> Result<(PtySession, PtyConnectionPermit), OrchError> {
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| OrchError::Internal("pty registry lock".into()))?;
        purge_expired_sessions(&mut sessions);
        let Some(session) = sessions
            .get(&pty_id)
            .filter(|session| session.vm_id == vm_id)
        else {
            return Err(OrchError::Unauthorized);
        };
        if provided.is_empty() || !connect_token_matches(provided, &session.connect_token) {
            return Err(OrchError::Unauthorized);
        }
        if session.active_connection {
            return Err(OrchError::Conflict("PTY session already connected".into()));
        }

        // Validate the reconnect credential first, then atomically reserve every
        // active-connection scope before marking the session active. Capacity
        // exhaustion therefore leaves a valid session available for retry.
        let permit = self.try_acquire_connection(&session.owner.tenant, vm_id)?;
        let session = sessions
            .get_mut(&pty_id)
            .expect("session exists while its registry lock is held");
        session.active_connection = true;
        session.connect_token_expires_at =
            Timestamp::now() + SignedDuration::seconds(CONNECT_TOKEN_TTL_SECS);
        let session = session.clone();
        Ok((session, permit))
    }
}

struct PtyConnectionState {
    registry: Arc<PtyRegistry>,
    vm_id: Uuid,
    pty_id: Uuid,
}

impl Drop for PtyConnectionState {
    fn drop(&mut self) {
        self.registry.finish_connection(self.vm_id, self.pty_id);
    }
}

fn purge_expired_sessions(sessions: &mut HashMap<Uuid, PtySession>) {
    let now = Timestamp::now();
    sessions
        .retain(|_, session| session.active_connection || session.connect_token_expires_at >= now);
}

pub(crate) async fn create_session(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(vm_id): Path<Uuid>,
    Json(req): Json<CreatePtySessionRequest>,
) -> Result<(StatusCode, Json<CreatePtySessionResponse>), ApiError> {
    ensure_local_vm_for_pty(&state, vm_id, &identity).await?;
    let session =
        state
            .pty_registry
            .create(vm_id, req.cols, req.rows, req.shell, identity.clone())?;
    Ok((
        StatusCode::CREATED,
        Json(CreatePtySessionResponse {
            pty_id: session.pty_id,
            cols: session.cols,
            rows: session.rows,
            connect_token: session.connect_token,
        }),
    ))
}

pub(crate) async fn list_sessions(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(vm_id): Path<Uuid>,
) -> Result<Json<ListPtySessionsResponse>, ApiError> {
    ensure_local_vm_for_pty(&state, vm_id, &identity).await?;
    let sessions = state
        .pty_registry
        .list(vm_id)
        .iter()
        .map(PtySessionResponse::from)
        .collect();
    Ok(Json(ListPtySessionsResponse { sessions }))
}

pub(crate) async fn get_session(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path((vm_id, pty_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<PtySessionResponse>, ApiError> {
    ensure_local_vm_for_pty(&state, vm_id, &identity).await?;
    let session = state.pty_registry.get(vm_id, pty_id)?;
    Ok(Json(PtySessionResponse::from(&session)))
}

pub(crate) async fn delete_session(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path((vm_id, pty_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    ensure_local_vm_for_pty(&state, vm_id, &identity).await?;
    state.pty_registry.delete(vm_id, pty_id)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn resize_session(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path((vm_id, pty_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<ResizePtySessionRequest>,
) -> Result<Json<PtyResizeResponse>, ApiError> {
    ensure_local_vm_for_pty(&state, vm_id, &identity).await?;
    let session = state
        .pty_registry
        .resize(vm_id, pty_id, req.cols, req.rows)?;
    Ok(Json(PtyResizeResponse {
        pty_id: session.pty_id,
        cols: session.cols,
        rows: session.rows,
    }))
}

#[derive(Clone)]
pub(crate) struct ConnectIdentity(pub(crate) Option<ApiIdentity>);

/// Resolve only the credential accepted by this route. Even a valid API key
/// cannot charge a victim tenant for an invalid PTY token.
pub(crate) async fn identify_connect(
    State(state): State<AppState>,
    Path((vm_id, pty_id)): Path<(Uuid, Uuid)>,
    mut request: Request,
    next: axum::middleware::Next,
) -> Response {
    let identity = Query::<WsQuery>::try_from_uri(request.uri())
        .ok()
        .and_then(|Query(query)| query.token)
        .and_then(|token| state.pty_registry.connect_identity(vm_id, pty_id, &token));
    request.extensions_mut().insert(ConnectIdentity(identity));
    next.run(request).await
}

pub(crate) async fn connect_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Path((vm_id, pty_id)): Path<(Uuid, Uuid)>,
    Query(query): Query<WsQuery>,
) -> Result<Response, ApiError> {
    if state.fleet.is_some() && state.pty_registry.get(vm_id, pty_id).is_err() {
        // Until the owning worker accepts the token, the answer must not
        // depend on whether the VM exists or where it runs: an unknown VM, an
        // unknown session and a wrong token are all 401, as on one node. Only
        // a fleet store outage, which is the same for every id, stays 503.
        let token = query.token.as_deref().unwrap_or_default();
        if !is_well_formed_connect_token(token) {
            return Err(OrchError::Unauthorized.into());
        }
        let owner = match crate::cluster::resolve_owner(&state, vm_id).await {
            Ok(owner) => owner,
            Err(error) if crate::cluster::is_fleet_outage(&error) => return Err(error.into()),
            Err(_) => return Err(OrchError::Unauthorized.into()),
        };
        // An owner without the peer PTY route (v0.2.0) is answered locally,
        // as before forwarding existed: 401, since the session is not here.
        if let Owner::Remote(peer) = owner {
            if !peer.serves_sandbox_routes {
                return connect_local_ws(ws, State(state), Path((vm_id, pty_id)), Query(query))
                    .await;
            }
            let upstream = state
                .peer
                .connect_pty(&peer, vm_id, pty_id, token)
                .await
                .map_err(|error| match error {
                    // The owner answers 409 and its PTY admission 429 only
                    // after accepting the token. Its peer traffic limit can
                    // also answer 429 first, but that limit is shared by all
                    // callers of this worker, so it is kept for the retry hint.
                    OrchError::Conflict(_) | OrchError::Overloaded { .. } => error,
                    _ => OrchError::Unauthorized,
                })?;
            let shutdown = state.share_runtime.shutdown_receiver();
            return Ok(ws
                .max_frame_size(MAX_FRAME_LEN)
                .max_message_size(MAX_FRAME_LEN)
                .on_upgrade(move |socket| {
                    crate::share_gateway::bridge_websocket(
                        socket,
                        upstream,
                        PTY_IDLE_TIMEOUT,
                        state.metrics,
                        shutdown,
                    )
                }));
        }
    }
    connect_local_ws(ws, State(state), Path((vm_id, pty_id)), Query(query)).await
}

pub(crate) async fn connect_local_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Path((vm_id, pty_id)): Path<(Uuid, Uuid)>,
    Query(query): Query<WsQuery>,
) -> Result<Response, ApiError> {
    let provided = query.token.unwrap_or_default();
    let (session, connection_permit) =
        state.pty_registry.admit_connect(vm_id, pty_id, &provided)?;
    let connection_state = PtyConnectionState {
        registry: Arc::clone(&state.pty_registry),
        vm_id,
        pty_id,
    };
    Ok(ws
        .max_frame_size(MAX_FRAME_LEN)
        .max_message_size(MAX_FRAME_LEN)
        .on_upgrade(move |socket| {
            handle_ws(
                socket,
                state,
                vm_id,
                pty_id,
                session,
                connection_permit,
                connection_state,
            )
        }))
}

async fn handle_ws(
    mut socket: WebSocket,
    state: AppState,
    vm_id: Uuid,
    pty_id: Uuid,
    session: PtySession,
    _connection_permit: PtyConnectionPermit,
    _connection_state: PtyConnectionState,
) {
    // Authenticate the upgrade with a per-session connect token, not the
    // caller's long-lived API key. The token was handed to the authenticated
    // creator of this session, so we authorize against that recorded identity.
    let identity = session.owner.clone();

    let authorised = match ensure_local_vm_for_pty(&state, vm_id, &identity).await {
        Ok(vm) => vm,
        Err(error) => {
            tracing::warn!(vm = %vm_id, pty = %pty_id, %error, "PTY VM authorization failed");
            close_ws(&mut socket, 1013, "PTY session unavailable").await;
            return;
        }
    };

    let shell = session.shell.clone();
    let stream = match attach_bound_pty(&state, authorised, session.cols, session.rows, shell).await
    {
        Ok(stream) => stream,
        Err(error @ OrchError::NotFound(_)) => {
            tracing::warn!(vm = %vm_id, pty = %pty_id, %error, "PTY VM authorization failed");
            close_ws(&mut socket, 1013, "PTY session unavailable").await;
            return;
        }
        Err(error) => {
            tracing::warn!(vm = %vm_id, pty = %pty_id, %error, "VMM PTY attach failed");
            close_ws(&mut socket, 1011, "PTY attach failed").await;
            return;
        }
    };

    if let Err(error) = stream.set_nonblocking(true) {
        tracing::warn!(vm = %vm_id, pty = %pty_id, %error, "configure PTY stream failed");
        close_ws(&mut socket, 1011, "PTY attach failed").await;
        return;
    }
    let stream = match tokio::net::UnixStream::from_std(stream) {
        Ok(stream) => stream,
        Err(error) => {
            tracing::warn!(vm = %vm_id, pty = %pty_id, %error, "adopt PTY stream failed");
            close_ws(&mut socket, 1011, "PTY attach failed").await;
            return;
        }
    };

    let (mut vmm_reader, mut vmm_writer) = stream.into_split();
    let (mut ws_sender, mut ws_receiver) = socket.split();
    let resize_registry = Arc::clone(&state.pty_registry);
    let (activity_tx, mut activity_rx) = tokio::sync::watch::channel(tokio::time::Instant::now());
    let vmm_activity = activity_tx.clone();
    let ws_activity = activity_tx.clone();
    drop(activity_tx);

    let mut vmm_to_ws = tokio::spawn(async move {
        loop {
            let frame = read_vmm_stream_frame(&mut vmm_reader).await?;
            vmm_activity.send_replace(tokio::time::Instant::now());
            match frame.frame_type {
                TYPE_DATA => {
                    ws_sender
                        .send(Message::Binary(frame.payload.into()))
                        .await?;
                }
                TYPE_EXIT => {
                    let exit_code = decode_exit_code(&frame.payload)?;
                    let text =
                        serde_json::json!({ "type": "exit", "exit_code": exit_code }).to_string();
                    ws_sender.send(Message::Text(text.into())).await?;
                    let _ = ws_sender.send(Message::Close(None)).await;
                    break;
                }
                TYPE_ERROR => {
                    let message = decode_error_message(frame.payload)?;
                    tracing::warn!(
                        vm = %vm_id,
                        pty = %pty_id,
                        error = %message,
                        "guest PTY stream reported an error"
                    );
                    // The VMM/guest error can contain implementation details or
                    // guest-controlled text. Keep it in structured server logs
                    // and send only a stable public close reason.
                    let _ = ws_sender
                        .send(close_message(1011, "PTY stream failed"))
                        .await;
                    break;
                }
                TYPE_RESIZE => {}
                _ => {}
            }
        }
        Ok::<(), BridgeError>(())
    });

    let mut ws_to_vmm = tokio::spawn(async move {
        while let Some(message) = ws_receiver.next().await {
            ws_activity.send_replace(tokio::time::Instant::now());
            match message? {
                Message::Binary(data) => {
                    write_vmm_stream_frame(&mut vmm_writer, &data_frame(data.to_vec())).await?;
                }
                Message::Text(text) => {
                    if let Ok(WsControl::Resize { cols, rows }) =
                        serde_json::from_str::<WsControl>(text.as_str())
                    {
                        let _ = resize_registry.resize(vm_id, pty_id, cols, rows);
                        write_vmm_stream_frame(&mut vmm_writer, &resize_frame(cols, rows)).await?;
                    }
                }
                Message::Close(_) => break,
                Message::Ping(_) | Message::Pong(_) => {}
            }
        }
        Ok::<(), BridgeError>(())
    });

    let idle_watchdog = async move {
        loop {
            let deadline = *activity_rx.borrow() + PTY_IDLE_TIMEOUT;
            match tokio::time::timeout_at(deadline, activity_rx.changed()).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) => return,
                Err(_) => return,
            }
        }
    };
    tokio::pin!(idle_watchdog);
    tokio::select! {
        outcome = &mut vmm_to_ws => {
            match outcome {
                Ok(Err(error)) => {
                    tracing::debug!(vm = %vm_id, pty = %pty_id, %error, "VMM-to-WebSocket PTY bridge ended");
                }
                Err(error) => {
                    tracing::warn!(vm = %vm_id, pty = %pty_id, %error, "VMM-to-WebSocket PTY task failed");
                }
                Ok(Ok(())) => {}
            }
            ws_to_vmm.abort();
        }
        outcome = &mut ws_to_vmm => {
            match outcome {
                Ok(Err(error)) => {
                    tracing::debug!(vm = %vm_id, pty = %pty_id, %error, "WebSocket-to-VMM PTY bridge ended");
                }
                Err(error) => {
                    tracing::warn!(vm = %vm_id, pty = %pty_id, %error, "WebSocket-to-VMM PTY task failed");
                }
                Ok(Ok(())) => {}
            }
            vmm_to_ws.abort();
        }
        _ = &mut idle_watchdog => {
            tracing::debug!(vm = %vm_id, pty = %pty_id, "PTY WebSocket closed after idle timeout");
            vmm_to_ws.abort();
            ws_to_vmm.abort();
        }
    }
}

impl From<&PtySession> for PtySessionResponse {
    fn from(value: &PtySession) -> Self {
        Self {
            pty_id: value.pty_id,
            vm_id: value.vm_id,
            cols: value.cols,
            rows: value.rows,
            shell: value.shell.clone(),
            created_at: value.created_at,
        }
    }
}

/// Attach to the live runtime of the VM record that was authorised, never to
/// whatever VM holds its id when the queued attach runs.
/// The shell line a PTY runs, with the VM's environment ahead of the shell
/// (see `crate::vm_env`), and the shell as the caller asked for it, which is
/// all a recording may show: the line carries the variables' values.
fn pty_shell(
    env: &crate::vm_env::Env,
    requested: Option<String>,
) -> Result<(Option<String>, Option<String>), OrchError> {
    let run = match crate::vm_env::shell_line(env, requested.as_deref()) {
        Some(line) => {
            validate_shell(Some(&line)).map_err(|_| {
                OrchError::BadRequest(
                    "the shell and the VM's environment variables together exceed 4096 bytes"
                        .into(),
                )
            })?;
            Some(line)
        }
        None => requested.clone(),
    };
    Ok((run, requested))
}

pub(crate) async fn attach_bound_pty(
    state: &AppState,
    authorised: VmRecord,
    cols: u16,
    rows: u16,
    shell: Option<String>,
) -> Result<std::os::unix::net::UnixStream, OrchError> {
    let (shell, shown) = pty_shell(&crate::vm_env::of_vm(state, &authorised).await?, shell)?;
    let supervisor = Arc::clone(&state.supervisor);
    let check_state = state.clone();
    let vm = authorised.clone();
    let stream = tokio::task::spawn_blocking(move || {
        supervisor.attach_pty(authorised.id, cols, rows, shell, || {
            ops::ensure_authorised_incarnation(&check_state, &authorised)
        })
    })
    .await
    .map_err(|e| OrchError::Internal(format!("attach PTY join: {e}")))??;
    crate::recordings::tap_pty(state, &vm, stream, cols, rows, shown.as_deref())
}

/// Give the authorised VM's id a live runtime under another owner or
/// incarnation, then run the queued attach: it must be refused, answer like a
/// foreign VM and never open that runtime's socket.
#[cfg(test)]
pub(crate) fn check_attach_refuses_reassigned_id(
    state: &AppState,
    authorised: VmRecord,
    runtime: &tokio::runtime::Runtime,
) {
    use std::os::unix::net::UnixListener;
    let id = authorised.id;
    let socket = std::path::PathBuf::from(format!("/tmp/tarit-attach-bind-{id}.sock"));
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    state
        .supervisor
        .install_test_control_runtime(id, socket.clone());
    let set_record = |owner_key: Option<String>, created_at: Timestamp| {
        let mut cache = state.vm_cache.write().unwrap();
        let vm = cache.get_mut(&id).unwrap();
        vm.owner_key = owner_key;
        vm.created_at = created_at;
    };
    for (owner_key, created_at) in [
        (Some("tenant-b".to_string()), authorised.created_at),
        (
            authorised.owner_key.clone(),
            authorised.created_at + time::SignedDuration::seconds(1),
        ),
    ] {
        set_record(owner_key, created_at);
        let refused = runtime.block_on(attach_bound_pty(state, authorised.clone(), 80, 24, None));
        assert!(
            matches!(&refused, Err(OrchError::NotFound(message)) if message == &format!("vm {id} not found")),
            "{refused:?}"
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "the reassigned VM's runtime must never be opened"
        );
    }
    // Control: with the authorised record in place the same attach does
    // reach the runtime, so the refusals above came from the binding.
    set_record(authorised.owner_key.clone(), authorised.created_at);
    listener.set_nonblocking(false).unwrap();
    let server = std::thread::spawn(move || {
        drop(listener.accept().unwrap());
        listener
    });
    let _ = runtime.block_on(attach_bound_pty(state, authorised.clone(), 80, 24, None));
    let listener = server.join().unwrap();

    // The socket path is the id's, so a runtime started for another record
    // between the first check and the connect would answer it. Rebind the id
    // once the attach has connected; the check after the connect waits for
    // that, so the order is fixed, and must drop the connection.
    let (rebound_tx, rebound_rx) = std::sync::mpsc::channel();
    let cache = Arc::clone(&state.vm_cache);
    let server = std::thread::spawn(move || {
        use std::io::Read;
        let (mut connected, _) = listener.accept().unwrap();
        cache.write().unwrap().get_mut(&id).unwrap().owner_key = Some("tenant-b".into());
        let _ = rebound_tx.send(());
        connected
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let mut received = [0_u8; 64];
        connected.read(&mut received).unwrap_or(0)
    });
    let checks = std::cell::Cell::new(0);
    let refused = state.supervisor.attach_pty(id, 80, 24, None, || {
        checks.set(checks.get() + 1);
        if checks.get() == 2 {
            rebound_rx.recv().unwrap();
        }
        ops::ensure_authorised_incarnation(state, &authorised)
    });
    assert!(
        matches!(&refused, Err(OrchError::NotFound(message)) if message == &format!("vm {id} not found")),
        "a connection to a VM rebound while connecting is dropped: {refused:?}"
    );
    assert_eq!(
        server.join().unwrap(),
        0,
        "the rebound VM's runtime must receive nothing, not the attach request"
    );
    let _ = std::fs::remove_file(&socket);
}

async fn ensure_local_vm_for_pty(
    state: &AppState,
    vm_id: Uuid,
    identity: &ApiIdentity,
) -> Result<VmRecord, OrchError> {
    state.config.api_keys.ensure_native_shell(identity)?;
    match ops::resolve_owner_for_session(state, vm_id, identity).await? {
        Owner::Local => {
            let vm = ops::get_local_view(state, vm_id)?;
            ensure_vm_access(identity, &vm)?;
            ops::ensure_active_local_as(state, &vm, &identity.tenant).await
        }
        Owner::Remote(peer) if !peer.serves_sandbox_routes => Err(OrchError::Conflict(
            "PTY peer forwarding is not implemented yet; connect to the owning node".into(),
        )),
        Owner::Remote(_) => Err(OrchError::Conflict(
            "VM owner changed during PTY setup".into(),
        )),
    }
}

fn validate_dimensions(cols: u16, rows: u16) -> Result<(), OrchError> {
    if cols == 0 || rows == 0 {
        return Err(OrchError::BadRequest(
            "PTY cols and rows must be greater than zero".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_shell(shell: Option<&str>) -> Result<(), OrchError> {
    if shell.is_some_and(|shell| shell.len() > MAX_SHELL_BYTES || shell.contains('\0')) {
        return Err(OrchError::BadRequest(
            "PTY shell must be at most 4096 bytes and contain no NUL".into(),
        ));
    }
    Ok(())
}

/// Generate an unguessable per-session PTY connect token. Two v4 UUIDs give
/// roughly 244 bits of CSPRNG-backed entropy (uuid draws from `getrandom`),
/// rendered as hex without hyphens.
fn generate_connect_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// Whether `token` has the shape of one [`generate_connect_token`] issues.
fn is_well_formed_connect_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Constant-time comparison of PTY connect tokens (compare fixed-length SHA-256
/// digests so neither length nor an early mismatch leaks through timing).
fn connect_token_matches(provided: &str, expected: &str) -> bool {
    use sha2::{Digest, Sha256};
    let a = Sha256::digest(provided.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn close_ws(socket: &mut WebSocket, code: u16, reason: &str) {
    let _ = socket.send(close_message(code, reason)).await;
}

fn close_message(code: u16, reason: &str) -> Message {
    Message::Close(Some(CloseFrame {
        code,
        reason: truncate_close_reason(reason).into(),
    }))
}

fn truncate_close_reason(reason: &str) -> String {
    reason.chars().take(120).collect()
}

pub(crate) async fn read_vmm_stream_frame<R>(reader: &mut R) -> Result<PtyStreamFrame, BridgeError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 5];
    reader.read_exact(&mut header).await?;
    let frame_type = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_FRAME_LEN {
        return Err(BridgeError::Protocol("stream frame too large".into()));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(PtyStreamFrame {
        frame_type,
        payload,
    })
}

pub(crate) async fn write_vmm_stream_frame<W>(
    writer: &mut W,
    frame: &PtyStreamFrame,
) -> Result<(), BridgeError>
where
    W: AsyncWrite + Unpin,
{
    if frame.payload.len() > MAX_FRAME_LEN {
        return Err(BridgeError::Protocol("stream frame too large".into()));
    }
    let mut header = [0u8; 5];
    header[0] = frame.frame_type;
    header[1..5].copy_from_slice(&(frame.payload.len() as u32).to_be_bytes());
    writer.write_all(&header).await?;
    writer.write_all(&frame.payload).await?;
    writer.flush().await?;
    Ok(())
}

fn data_frame(data: Vec<u8>) -> PtyStreamFrame {
    PtyStreamFrame {
        frame_type: TYPE_DATA,
        payload: data,
    }
}

fn resize_frame(cols: u16, rows: u16) -> PtyStreamFrame {
    let payload =
        serde_json::to_vec(&PtyResize { cols, rows }).expect("serializing PtyResize cannot fail");
    PtyStreamFrame {
        frame_type: TYPE_RESIZE,
        payload,
    }
}

#[derive(Deserialize)]
struct ExitPayload {
    exit_code: i32,
}

pub(crate) fn decode_exit_code(payload: &[u8]) -> Result<i32, BridgeError> {
    serde_json::from_slice::<ExitPayload>(payload)
        .map(|exit| exit.exit_code)
        .map_err(|e| BridgeError::Protocol(format!("invalid exit frame: {e}")))
}

fn decode_error_message(payload: Vec<u8>) -> Result<String, BridgeError> {
    String::from_utf8(payload)
        .map_err(|e| BridgeError::Protocol(format!("invalid error frame: {e}")))
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum BridgeError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("websocket: {0}")]
    WebSocket(#[from] axum::Error),

    #[error("protocol: {0}")]
    Protocol(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recording_shows_the_requested_shell_never_the_environment() {
        let env = crate::vm_env::Env::from([
            (
                "API_TOKEN".to_owned(),
                "synthetic-sensitive-value".to_owned(),
            ),
            ("MODE".to_owned(), "ci".to_owned()),
        ]);
        for requested in [
            None,
            Some("/bin/bash".to_owned()),
            Some("tmux new -A -s main".to_owned()),
        ] {
            let (run, shown) = pty_shell(&env, requested.clone()).unwrap();
            // The guest gets the variables.
            assert!(run
                .as_deref()
                .unwrap()
                .contains("synthetic-sensitive-value"));
            // The recording gets what was asked for, and nothing of them.
            assert_eq!(shown, requested);
            assert!(!shown
                .unwrap_or_default()
                .contains("synthetic-sensitive-value"));
        }
        // Without variables the line run is the one asked for.
        let (run, shown) = pty_shell(&crate::vm_env::Env::new(), Some("/bin/sh".into())).unwrap();
        assert_eq!(
            (run.as_deref(), shown.as_deref()),
            (Some("/bin/sh"), Some("/bin/sh"))
        );
    }

    #[test]
    fn pty_activation_preserves_admin_access_and_rechecks_owner_after_waiting() {
        let state = crate::api::tests::test_state();
        let id = Uuid::new_v4();
        crate::api::tests::insert_vm(&state, id, "tenant-a", tarit_types::VmStatus::Running);
        let admin = state.config.api_keys.resolve("admin-key").unwrap();
        let tenant = state.config.api_keys.resolve("tenant-a-key").unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                // Admin identity's tenant differs from the authorized VM's owner.
                ensure_local_vm_for_pty(&state, id, &admin).await.unwrap();
                assert!(state.activation_gates.lock().unwrap().is_empty());
                let gate = crate::ops::activation_gate(&state, id).unwrap();
                let held = gate.lock().await;
                let activation = ensure_local_vm_for_pty(&state, id, &tenant);
                tokio::pin!(activation);
                assert!(futures_util::poll!(&mut activation).is_pending());
                {
                    let mut cache = state.vm_cache.write().unwrap();
                    let vm = cache.get_mut(&id).unwrap();
                    vm.owner_key = Some("tenant-b".into());
                    vm.status = tarit_types::VmStatus::Hibernated;
                }
                drop(held);
                assert!(matches!(activation.await, Err(OrchError::NotFound(_))));
                assert!(state.lifecycle.lock().unwrap().is_empty());
                // Only an admin may activate a legacy VM with no owner binding.
                {
                    let mut cache = state.vm_cache.write().unwrap();
                    let vm = cache.get_mut(&id).unwrap();
                    vm.owner_key = None;
                    vm.status = tarit_types::VmStatus::Running;
                }
                ensure_local_vm_for_pty(&state, id, &admin).await.unwrap();
                assert!(matches!(
                    ensure_local_vm_for_pty(&state, id, &tenant).await,
                    Err(OrchError::Forbidden(_))
                ));
            });
    }
    #[test]
    fn queued_pty_attach_is_bound_to_the_authorised_vm() {
        let state = crate::api::tests::test_state();
        let id = Uuid::new_v4();
        crate::api::tests::insert_vm(&state, id, "tenant-a", tarit_types::VmStatus::Running);
        let tenant = state.config.api_keys.resolve("tenant-a-key").unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let authorised = runtime
            .block_on(ensure_local_vm_for_pty(&state, id, &tenant))
            .unwrap();
        super::check_attach_refuses_reassigned_id(&state, authorised, &runtime);
    }

    use crate::config::ApiRole;

    fn test_identity() -> ApiIdentity {
        test_identity_for("tenant-a")
    }

    fn test_identity_for(tenant: &str) -> ApiIdentity {
        ApiIdentity {
            tenant: tenant.into(),
            role: ApiRole::User,
            max_vms: None,
            api_key_id: format!("{tenant}-key"),
        }
    }

    fn registry_with_limits(global: usize, per_tenant: usize, per_vm: usize) -> PtyRegistry {
        PtyRegistry::new(PtyConnectionLimits {
            global,
            per_tenant,
            per_vm,
        })
    }

    #[test]
    fn registry_creates_resizes_lists_and_deletes_sessions() {
        let registry = PtyRegistry::default();
        let vm_id = Uuid::new_v4();
        let other_vm_id = Uuid::new_v4();

        let session = registry
            .create(vm_id, 80, 24, Some("/bin/bash".into()), test_identity())
            .unwrap();
        assert_eq!(session.cols, 80);
        assert_eq!(session.rows, 24);
        assert_eq!(registry.list(vm_id).len(), 1);
        assert!(registry.list(other_vm_id).is_empty());

        let resized = registry.resize(vm_id, session.pty_id, 120, 40).unwrap();
        assert_eq!(resized.cols, 120);
        assert_eq!(resized.rows, 40);

        registry.delete(vm_id, session.pty_id).unwrap();
        assert!(registry.get(vm_id, session.pty_id).is_err());
    }

    #[test]
    fn registry_rejects_zero_dimensions() {
        let registry = PtyRegistry::default();
        assert!(matches!(
            registry.create(Uuid::new_v4(), 0, 24, None, test_identity()),
            Err(OrchError::BadRequest(_))
        ));
    }

    #[test]
    fn pending_tenant_cap_spans_vms_and_releases_deleted_and_expired_slots() {
        let registry = PtyRegistry::default();
        let mut sessions = Vec::new();
        for index in 0..MAX_PENDING_PTY_SESSIONS_PER_TENANT {
            let vm = if index % MAX_PENDING_PTY_SESSIONS_PER_VM == 0 {
                Uuid::new_v4()
            } else {
                sessions.last().map(|s: &PtySession| s.vm_id).unwrap()
            };
            sessions.push(
                registry
                    .create(vm, 80, 24, None, test_identity_for("noisy"))
                    .unwrap(),
            );
        }
        assert!(matches!(
            registry.create(Uuid::new_v4(), 80, 24, None, test_identity_for("noisy")),
            Err(OrchError::Overloaded { .. })
        ));
        registry
            .create(Uuid::new_v4(), 80, 24, None, test_identity_for("other"))
            .unwrap();
        let deleted = sessions.pop().unwrap();
        registry.delete(deleted.vm_id, deleted.pty_id).unwrap();
        let replacement = registry
            .create(Uuid::new_v4(), 80, 24, None, test_identity_for("noisy"))
            .unwrap();
        registry
            .sessions
            .lock()
            .unwrap()
            .get_mut(&replacement.pty_id)
            .unwrap()
            .connect_token_expires_at = Timestamp::now() - SignedDuration::seconds(1);
        registry
            .create(Uuid::new_v4(), 80, 24, None, test_identity_for("noisy"))
            .unwrap();
        assert!(registry.get(replacement.vm_id, replacement.pty_id).is_err());
    }

    #[test]
    fn pending_tenant_cap_ignores_established_connections() {
        let registry = registry_with_limits(1_024, MAX_PENDING_PTY_SESSIONS_PER_TENANT, 16);
        let identity = || test_identity_for("busy");
        // Fill the tenant's whole active-connection budget with established
        // sessions spread across VMs.
        let mut permits = Vec::new();
        let mut active_vm = Uuid::new_v4();
        for index in 0..MAX_PENDING_PTY_SESSIONS_PER_TENANT {
            if index % 16 == 0 {
                active_vm = Uuid::new_v4();
            }
            let session = registry
                .create(active_vm, 80, 24, None, identity())
                .unwrap();
            permits.push(
                registry
                    .admit_connect(session.vm_id, session.pty_id, &session.connect_token)
                    .unwrap(),
            );
        }

        // Established sessions must not consume the pending budget: the
        // tenant can still stage a full set of pending sessions.
        let mut pending_vm = Uuid::new_v4();
        for index in 0..MAX_PENDING_PTY_SESSIONS_PER_TENANT {
            if index % MAX_PENDING_PTY_SESSIONS_PER_VM == 0 {
                pending_vm = Uuid::new_v4();
            }
            registry
                .create(pending_vm, 80, 24, None, identity())
                .unwrap_or_else(|err| panic!("pending session {index} rejected: {err:?}"));
        }
        assert!(matches!(
            registry.create(Uuid::new_v4(), 80, 24, None, identity()),
            Err(OrchError::Overloaded { .. })
        ));
        registry
            .create(Uuid::new_v4(), 80, 24, None, test_identity_for("other"))
            .unwrap();
        drop(permits);
    }

    #[test]
    fn registry_bounds_pending_sessions_per_vm() {
        let registry = PtyRegistry::default();
        let vm_id = Uuid::new_v4();
        for _ in 0..MAX_PENDING_PTY_SESSIONS_PER_VM {
            registry
                .create(vm_id, 80, 24, None, test_identity())
                .unwrap();
        }
        assert!(matches!(
            registry.create(vm_id, 80, 24, None, test_identity()),
            Err(OrchError::Overloaded { .. })
        ));
    }

    #[test]
    fn registry_rejects_oversized_or_nul_shell() {
        let registry = PtyRegistry::default();
        assert!(matches!(
            registry.create(
                Uuid::new_v4(),
                80,
                24,
                Some("x".repeat(MAX_SHELL_BYTES + 1)),
                test_identity(),
            ),
            Err(OrchError::BadRequest(_))
        ));
        assert!(matches!(
            registry.create(
                Uuid::new_v4(),
                80,
                24,
                Some("/bin/sh\0--".into()),
                test_identity(),
            ),
            Err(OrchError::BadRequest(_))
        ));
    }

    #[tokio::test]
    async fn oversized_outbound_frame_is_rejected_before_write() {
        let mut sink = tokio::io::sink();
        let frame = data_frame(vec![0; MAX_FRAME_LEN + 1]);
        assert!(matches!(
            write_vmm_stream_frame(&mut sink, &frame).await,
            Err(BridgeError::Protocol(_))
        ));
    }

    #[test]
    fn token_admission_isolated_from_invalid_keys_and_bound_to_session_owner() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let mut state = crate::api::tests::test_state();
        state.config.api_requests_per_second = 1;
        let vm_id = Uuid::new_v4();
        let session = state
            .pty_registry
            .create(
                vm_id,
                80,
                24,
                None,
                state.config.api_keys.resolve("tenant-a-key").unwrap(),
            )
            .unwrap();
        let app = crate::api::router(state.clone());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let request = |path: String, key| {
                Request::builder()
                    .uri(path)
                    .header("X-API-Key", key)
                    .body(Body::empty())
                    .unwrap()
            };
            assert_eq!(
                app.clone()
                    .oneshot(request("/v1/vms".into(), "junk"))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED
            );
            for (vm, token) in [
                (vm_id, "invalid".to_owned()),
                (Uuid::new_v4(), session.connect_token.clone()),
            ] {
                let path = format!("/v1/vms/{vm}/pty/{}/connect?token={token}", session.pty_id);
                assert_eq!(
                    app.clone()
                        .oneshot(request(path, "tenant-a-key"))
                        .await
                        .unwrap()
                        .status(),
                    StatusCode::TOO_MANY_REQUESTS
                );
            }
            let path = format!(
                "/v1/vms/{vm_id}/pty/{}/connect?token={}",
                session.pty_id, session.connect_token
            );
            // No upgrade headers: reaching the WS extractor proves admission,
            // while leaving the token available for a real upgrade.
            assert_eq!(
                app.clone()
                    .oneshot(request(path, "tenant-b-key"))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::BAD_REQUEST
            );
            assert_eq!(
                app.clone()
                    .oneshot(request("/v1/vms".into(), "tenant-a-key"))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::TOO_MANY_REQUESTS
            );
            assert_eq!(
                app.oneshot(request("/v1/vms".into(), "tenant-b-key"))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
        });
        assert!(state
            .pty_registry
            .connect_identity(vm_id, session.pty_id, &session.connect_token)
            .is_some());
        let (_, permit) = state
            .pty_registry
            .admit_connect(vm_id, session.pty_id, &session.connect_token)
            .unwrap();
        assert!(state
            .pty_registry
            .connect_identity(vm_id, session.pty_id, &session.connect_token)
            .is_none());
        assert!(state
            .pty_registry
            .admit_connect(vm_id, session.pty_id, &session.connect_token)
            .is_err());
        drop(permit);
        state.pty_registry.finish_connection(vm_id, session.pty_id);
        assert!(state
            .pty_registry
            .connect_identity(vm_id, session.pty_id, &session.connect_token)
            .is_some());
        state
            .pty_registry
            .sessions
            .lock()
            .unwrap()
            .get_mut(&session.pty_id)
            .unwrap()
            .connect_token_expires_at = Timestamp::now() - SignedDuration::seconds(1);
        assert!(state
            .pty_registry
            .connect_identity(vm_id, session.pty_id, &session.connect_token)
            .is_none());
    }

    async fn ws_handshake_status(
        address: std::net::SocketAddr,
        vm_id: Uuid,
        pty_id: Uuid,
        token: Option<&str>,
    ) -> u16 {
        let mut uri = format!("ws://{address}/v1/vms/{vm_id}/pty/{pty_id}/connect");
        if let Some(token) = token {
            uri.push_str(&format!("?token={token}"));
        }
        match tokio_tungstenite::connect_async(&uri).await {
            Ok(_) => 101,
            Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
                response.status().as_u16()
            }
            Err(error) => panic!("PTY handshake failed without an HTTP answer: {error}"),
        }
    }

    #[test]
    fn unauthenticated_fleet_pty_connect_cannot_tell_vms_apart() {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        let Some(url) = url else { return };
        let _guard = crate::api::tests::API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut front = crate::api::tests::test_state();
        let mut owner = crate::api::tests::test_state();
        owner.config.host_id = format!("pty-owner-{}", Uuid::new_v4());
        owner.config.host_session_id = Uuid::new_v4();
        let identity = front.config.api_keys.resolve("tenant-a-key").unwrap();
        let remote_id = Uuid::new_v4();
        crate::api::tests::insert_vm(
            &owner,
            remote_id,
            "tenant-a",
            tarit_types::VmStatus::Running,
        );
        let remote_vm = owner.store.lock().unwrap().get_vm(remote_id).unwrap();
        let mut orphan_vm = remote_vm.clone();
        orphan_vm.id = Uuid::new_v4();
        orphan_vm.host_id = format!("pty-unregistered-{}", Uuid::new_v4());
        let session = owner
            .pty_registry
            .create(remote_id, 80, 24, None, identity)
            .unwrap();
        let wrong = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        crate::api::tests::test_runtime().block_on(async {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            front.fleet = Some(Arc::clone(&fleet));
            let owner_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let owner_address = owner_listener.local_addr().unwrap();
            let owner_app = crate::internal::internal_router(owner.clone());
            let owner_server = tokio::spawn(async move {
                axum::serve(owner_listener, owner_app).await.unwrap();
            });
            let mut host = tarit_fleet::host_record_from_capacity(
                &owner.config.host_id,
                owner.config.host_session_id,
                None,
                Some(format!("http://{owner_address}")),
                0,
                1,
                256,
            );
            fleet.upsert_host(&host).await.unwrap();
            fleet.upsert_vm(&remote_vm).await.unwrap();
            fleet.upsert_vm(&orphan_vm).await.unwrap();
            let front_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front_address = front_listener.local_addr().unwrap();
            let front_app = crate::api::router(front.clone());
            let front_server = tokio::spawn(async move {
                axum::serve(front_listener, front_app).await.unwrap();
            });

            // A VM on a healthy worker, a VM whose worker is gone and an
            // unknown id answer alike to a caller without a valid token.
            let mut answers = Vec::new();
            for (label, vm) in [
                ("healthy owner", remote_id),
                ("unregistered owner", orphan_vm.id),
                ("unknown", Uuid::new_v4()),
            ] {
                for (session_label, pty) in [("session", session.pty_id), ("other", Uuid::new_v4())]
                {
                    for token in [None, Some("invalid"), Some(wrong.as_str())] {
                        let status = ws_handshake_status(front_address, vm, pty, token).await;
                        if status != 401 {
                            answers.push(format!(
                                "{label} VM, {session_label} PTY, token {}: {status}",
                                if token.is_some() { "wrong" } else { "missing" }
                            ));
                        }
                    }
                }
            }
            assert!(answers.is_empty(), "{answers:#?}");
            // The session's token still connects through the other worker.
            assert_eq!(
                ws_handshake_status(
                    front_address,
                    remote_id,
                    session.pty_id,
                    Some(&session.connect_token)
                )
                .await,
                101
            );

            fleet.delete_vm(&remote_vm).await.unwrap();
            fleet.delete_vm(&orphan_vm).await.unwrap();
            host.healthy = false;
            fleet.upsert_host(&host).await.unwrap();
            front_server.abort();
            owner_server.abort();
        });
    }

    #[test]
    fn pty_connect_is_not_forwarded_to_an_owner_without_the_route() {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        let Some(url) = url else { return };
        let _guard = crate::api::tests::API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut front = crate::api::tests::test_state();
        let scratch = crate::api::tests::test_state();
        let vm_id = Uuid::new_v4();
        crate::api::tests::insert_vm(&scratch, vm_id, "tenant-a", tarit_types::VmStatus::Running);
        let mut vm = scratch.store.lock().unwrap().get_vm(vm_id).unwrap();
        vm.host_id = format!("v020-pty-owner-{}", Uuid::new_v4());
        let (pty, token) = (Uuid::new_v4(), generate_connect_token());
        crate::api::tests::test_runtime().block_on(async {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            front.fleet = Some(Arc::clone(&fleet));
            let owner_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let owner_address = owner_listener.local_addr().unwrap();
            let (owner_app, calls) = crate::api::tests::recording_peer(vm.clone());
            let owner_server = tokio::spawn(async move {
                axum::serve(owner_listener, owner_app).await.unwrap();
            });
            let mut host = tarit_fleet::host_record_from_capacity(
                &vm.host_id,
                Uuid::new_v4(),
                None,
                Some(format!("http://{owner_address}")),
                0,
                1,
                256,
            );
            fleet.upsert_host_as_v0_2_0(&host).await.unwrap();
            fleet.upsert_vm(&vm).await.unwrap();
            let front_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front_address = front_listener.local_addr().unwrap();
            let front_app = crate::api::router(front.clone());
            let front_server = tokio::spawn(async move {
                axum::serve(front_listener, front_app).await.unwrap();
            });

            // A v0.2.0 owner has no peer PTY route: answer here, as v0.2.0 did.
            assert_eq!(
                ws_handshake_status(front_address, vm_id, pty, Some(&token)).await,
                401
            );
            assert!(calls.lock().unwrap().is_empty(), "reached the old owner");
            // An owner of this release receives the connect.
            fleet.upsert_host(&host).await.unwrap();
            assert_eq!(
                ws_handshake_status(front_address, vm_id, pty, Some(&token)).await,
                401
            );
            assert_eq!(
                *calls.lock().unwrap(),
                vec![format!("GET /internal/v1/pty/{vm_id}/{pty}")]
            );

            fleet.delete_vm(&vm).await.unwrap();
            host.healthy = false;
            fleet.upsert_host(&host).await.unwrap();
            front_server.abort();
            owner_server.abort();
        });
    }

    #[test]
    fn fleet_store_outage_reveals_no_vm_to_pty_connect() {
        let mut state = crate::api::tests::test_state();
        state.fleet = Some(crate::cluster::unreachable_fleet());
        let app = crate::api::router(state);
        crate::api::tests::test_runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            let (vm, pty) = (Uuid::new_v4(), Uuid::new_v4());
            // Without a well-formed token nothing is looked up.
            for token in [None, Some("invalid")] {
                assert_eq!(ws_handshake_status(address, vm, pty, token).await, 401);
            }
            // A well-formed token needs the store; its outage is the same
            // answer for every id.
            let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
            assert_eq!(
                ws_handshake_status(address, vm, pty, Some(&token)).await,
                503
            );
            server.abort();
        });
    }

    #[test]
    fn connect_token_is_unguessable_and_matches_constant_time() {
        let registry = PtyRegistry::default();
        let vm_id = Uuid::new_v4();
        let session = registry
            .create(vm_id, 80, 24, None, test_identity())
            .unwrap();
        // A fresh token is long, hex, and unique per session.
        assert_eq!(session.connect_token.len(), 64);
        let other = registry
            .create(vm_id, 80, 24, None, test_identity())
            .unwrap();
        assert_ne!(session.connect_token, other.connect_token);
        // The matcher accepts the real token and rejects anything else.
        assert!(connect_token_matches(
            &session.connect_token,
            &session.connect_token
        ));
        assert!(!connect_token_matches("", &session.connect_token));
        assert!(!connect_token_matches(
            &other.connect_token,
            &session.connect_token
        ));
    }

    #[test]
    fn finished_connection_can_reconnect_with_the_same_session() {
        let registry = PtyRegistry::default();
        let vm_id = Uuid::new_v4();
        let session = registry
            .create(vm_id, 80, 24, None, test_identity())
            .unwrap();

        let (_connected, permit) = registry
            .admit_connect(vm_id, session.pty_id, &session.connect_token)
            .unwrap();
        assert!(matches!(
            registry.admit_connect(vm_id, session.pty_id, &session.connect_token),
            Err(OrchError::Conflict(_))
        ));
        drop(permit);
        registry.finish_connection(vm_id, session.pty_id);
        assert!(registry
            .admit_connect(vm_id, session.pty_id, &session.connect_token)
            .is_ok());
    }

    #[test]
    fn invalid_connect_token_does_not_consume_the_session() {
        let registry = PtyRegistry::default();
        let vm_id = Uuid::new_v4();
        let session = registry
            .create(vm_id, 80, 24, None, test_identity())
            .unwrap();

        assert!(matches!(
            registry.admit_connect(vm_id, session.pty_id, "invalid"),
            Err(OrchError::Unauthorized)
        ));
        assert!(registry
            .admit_connect(vm_id, session.pty_id, &session.connect_token)
            .is_ok());
    }

    #[test]
    fn connection_capacity_is_reserved_before_marking_the_session_active() {
        let registry = registry_with_limits(3, 2, 1);
        let first_vm = Uuid::new_v4();
        let first = registry
            .create(first_vm, 80, 24, None, test_identity_for("tenant-a"))
            .unwrap();
        let (_, first_permit) = registry
            .admit_connect(first_vm, first.pty_id, &first.connect_token)
            .unwrap();
        let second_vm = Uuid::new_v4();
        let second = registry
            .create(second_vm, 80, 24, None, test_identity_for("tenant-a"))
            .unwrap();
        let (_, second_permit) = registry
            .admit_connect(second_vm, second.pty_id, &second.connect_token)
            .unwrap();
        let third_vm = Uuid::new_v4();
        let third = registry
            .create(third_vm, 80, 24, None, test_identity_for("tenant-b"))
            .unwrap();
        let (_, third_permit) = registry
            .admit_connect(third_vm, third.pty_id, &third.connect_token)
            .unwrap();
        let waiting_vm = Uuid::new_v4();
        let waiting = registry
            .create(waiting_vm, 80, 24, None, test_identity_for("tenant-c"))
            .unwrap();

        assert!(matches!(
            registry.admit_connect(waiting_vm, waiting.pty_id, &waiting.connect_token),
            Err(OrchError::Overloaded { .. })
        ));
        assert_eq!(registry.connection_stats().rejected_global, 1);
        drop(third_permit);
        registry.finish_connection(third_vm, third.pty_id);
        assert!(registry
            .admit_connect(waiting_vm, waiting.pty_id, &waiting.connect_token)
            .is_ok());
        drop(first_permit);
        registry.finish_connection(first_vm, first.pty_id);
        drop(second_permit);
        registry.finish_connection(second_vm, second.pty_id);
    }

    #[test]
    fn active_connection_limits_isolate_tenants_and_vms_without_permit_leaks() {
        let registry = registry_with_limits(5, 2, 1);
        let vm_a1 = Uuid::new_v4();
        let a1 = registry
            .create(vm_a1, 80, 24, None, test_identity_for("tenant-a"))
            .unwrap();
        let (_, a1_permit) = registry
            .admit_connect(vm_a1, a1.pty_id, &a1.connect_token)
            .unwrap();

        let same_vm = registry
            .create(vm_a1, 80, 24, None, test_identity_for("tenant-a"))
            .unwrap();
        assert!(matches!(
            registry.admit_connect(vm_a1, same_vm.pty_id, &same_vm.connect_token),
            Err(OrchError::Overloaded { .. })
        ));

        let vm_a2 = Uuid::new_v4();
        let a2 = registry
            .create(vm_a2, 80, 24, None, test_identity_for("tenant-a"))
            .unwrap();
        let (_, a2_permit) = registry
            .admit_connect(vm_a2, a2.pty_id, &a2.connect_token)
            .unwrap();
        let vm_a3 = Uuid::new_v4();
        let a3 = registry
            .create(vm_a3, 80, 24, None, test_identity_for("tenant-a"))
            .unwrap();
        assert!(matches!(
            registry.admit_connect(vm_a3, a3.pty_id, &a3.connect_token),
            Err(OrchError::Overloaded { .. })
        ));

        let vm_b = Uuid::new_v4();
        let b = registry
            .create(vm_b, 80, 24, None, test_identity_for("tenant-b"))
            .unwrap();
        let (_, b_permit) = registry
            .admit_connect(vm_b, b.pty_id, &b.connect_token)
            .expect("another tenant retains active PTY headroom");

        let stats = registry.connection_stats();
        assert_eq!(stats.active, 3);
        assert_eq!(stats.rejected_vm, 1);
        assert_eq!(stats.rejected_tenant, 1);

        drop(a1_permit);
        registry.finish_connection(vm_a1, a1.pty_id);
        let (_, same_vm_permit) = registry
            .admit_connect(vm_a1, same_vm.pty_id, &same_vm.connect_token)
            .expect("VM capacity release must preserve the rejected token");
        drop(same_vm_permit);
        registry.finish_connection(vm_a1, same_vm.pty_id);
        let (_, a3_permit) = registry
            .admit_connect(vm_a3, a3.pty_id, &a3.connect_token)
            .expect("tenant capacity release must preserve the rejected token");

        drop(a2_permit);
        registry.finish_connection(vm_a2, a2.pty_id);
        drop(a3_permit);
        registry.finish_connection(vm_a3, a3.pty_id);
        drop(b_permit);
        registry.finish_connection(vm_b, b.pty_id);
        assert_eq!(registry.connection_stats().active, 0);

        let fresh = registry
            .create(vm_a1, 80, 24, None, test_identity_for("tenant-a"))
            .unwrap();
        let (_, fresh_permit) = registry
            .admit_connect(vm_a1, fresh.pty_id, &fresh.connect_token)
            .expect("dropping leases must release global, tenant, and VM scopes");
        drop(fresh_permit);
        registry.finish_connection(vm_a1, fresh.pty_id);
        assert_eq!(registry.connection_stats().active, 0);
    }

    #[test]
    fn closing_vm_sessions_reaps_pending_and_connected_sessions() {
        let registry = PtyRegistry::default();
        let vm_id = Uuid::new_v4();
        let other_vm_id = Uuid::new_v4();
        let connected = registry
            .create(vm_id, 80, 24, None, test_identity())
            .unwrap();
        let pending = registry
            .create(vm_id, 100, 30, None, test_identity())
            .unwrap();
        let other = registry
            .create(other_vm_id, 80, 24, None, test_identity())
            .unwrap();
        let (_session, permit) = registry
            .admit_connect(vm_id, connected.pty_id, &connected.connect_token)
            .unwrap();

        registry.close_vm_sessions(vm_id);
        drop(permit);

        assert!(registry.get(vm_id, connected.pty_id).is_err());
        assert!(registry.get(vm_id, pending.pty_id).is_err());
        assert!(registry.get(other_vm_id, other.pty_id).is_ok());
    }

    #[test]
    fn connect_token_expires_five_minutes_after_creation() {
        let registry = PtyRegistry::default();
        let vm_id = Uuid::new_v4();
        let before = Timestamp::now();
        let session = registry
            .create(vm_id, 80, 24, None, test_identity())
            .unwrap();
        let after = Timestamp::now();

        assert!(session.connect_token_expires_at >= before + time::SignedDuration::minutes(5));
        assert!(session.connect_token_expires_at <= after + time::SignedDuration::minutes(5));
    }

    #[test]
    fn expired_connect_token_is_rejected_and_removed() {
        let registry = PtyRegistry::default();
        let vm_id = Uuid::new_v4();
        let session = registry
            .create(vm_id, 80, 24, None, test_identity())
            .unwrap();
        registry
            .sessions
            .lock()
            .unwrap()
            .get_mut(&session.pty_id)
            .unwrap()
            .connect_token_expires_at = Timestamp::now() - time::SignedDuration::seconds(1);

        assert!(matches!(
            registry.admit_connect(vm_id, session.pty_id, &session.connect_token),
            Err(OrchError::Unauthorized)
        ));
        assert!(matches!(
            registry.get(vm_id, session.pty_id),
            Err(OrchError::NotFound(_))
        ));
    }
}
