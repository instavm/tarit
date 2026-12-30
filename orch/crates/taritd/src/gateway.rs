use anyhow::{Context, Result};
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{self, Msg, Server as _, Session};
use russh::{Channel, ChannelId, ChannelOpenFailure, MethodKind, MethodSet};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use tarit_types::{openssh_sha256_fingerprint, OrchError, SshKeyRecord, VmRecord};
use tarit_vmm_client::{
    PtyResize, PtyStreamFrame, MAX_FRAME_LEN, TYPE_DATA, TYPE_ERROR, TYPE_EXIT, TYPE_RESIZE,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use crate::api::{public_operation_error, store_err, AppState};
use crate::cluster::Owner;
use crate::config::{ApiIdentity, ApiRole};
use crate::ops;
use crate::pty::{validate_shell, PtyConnectionPermit, PtyRegistry};

const DEFAULT_COLS: u16 = 80;
const DEFAULT_ROWS: u16 = 24;
/// Channels one connection may hold that have not started a shell or a
/// command. A client asks for its shell or command as soon as a channel
/// opens, and OpenSSH's own server allows 10 sessions per connection by
/// default (`MaxSessions`). Channels running one are limited by the PTY
/// connection limits instead.
const MAX_WAITING_CHANNELS: usize = 64;

pub(crate) async fn run(state: AppState, listener: TcpListener) -> Result<()> {
    let host_key = load_or_generate_host_key(&state.config.ssh_gateway_host_key_path)?;
    let mut methods = MethodSet::empty();
    methods.push(MethodKind::PublicKey);
    // No delay on rejection. Only public keys are accepted, so there is no
    // secret to guess, and a key is only ever rejected after the client has
    // signed with it, which proves it holds the private key: the answer tells
    // nobody anything about keys they do not hold. A delay would only slow
    // every login by one interval per unrelated key in the user's agent.
    // russh still caps authentication attempts per connection.
    let config = Arc::new(server::Config {
        methods,
        auth_rejection_time: std::time::Duration::ZERO,
        auth_rejection_time_initial: Some(std::time::Duration::ZERO),
        keys: vec![host_key],
        inactivity_timeout: Some(std::time::Duration::from_secs(3600)),
        ..Default::default()
    });

    tracing::info!(
        addr = %state.config.ssh_gateway_addr,
        host_key = %state.config.ssh_gateway_host_key_path.display(),
        "SSH gateway listening"
    );

    let mut server = GatewayServer { state };
    serve_ssh(config, &listener, &mut server, SshAdmission::default())
        .await
        .context("SSH gateway server")
}

/// Connection limits for the SSH gateway. A connection holds a session slot
/// for its whole life and an unauthenticated slot until it authenticates,
/// which it must do within `auth_timeout` of being accepted (identification,
/// key exchange and the key lookup included). A connection over either limit
/// is closed at once. Once authenticated, it also counts against its tenant's
/// share, so one tenant cannot hold every session slot.
#[derive(Clone)]
struct SshAdmission {
    sessions: Arc<Semaphore>,
    unauthenticated: Arc<Semaphore>,
    tenants: TenantSessions,
    auth_timeout: std::time::Duration,
}

impl SshAdmission {
    fn new(
        max_sessions: usize,
        max_unauthenticated: usize,
        max_per_tenant: usize,
        auth_timeout: std::time::Duration,
    ) -> Self {
        Self {
            sessions: Arc::new(Semaphore::new(max_sessions)),
            unauthenticated: Arc::new(Semaphore::new(max_unauthenticated)),
            tenants: TenantSessions {
                counts: Arc::new(std::sync::Mutex::new(HashMap::new())),
                max: max_per_tenant,
            },
            auth_timeout,
        }
    }
}

impl Default for SshAdmission {
    fn default() -> Self {
        Self::new(256, 32, 64, std::time::Duration::from_secs(15))
    }
}

/// Authenticated SSH connections per tenant on this node.
#[derive(Clone)]
struct TenantSessions {
    counts: Arc<std::sync::Mutex<HashMap<String, usize>>>,
    max: usize,
}

impl TenantSessions {
    fn try_acquire(&self, tenant: &str) -> Option<TenantSessionSlot> {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let count = counts.entry(tenant.to_string()).or_insert(0);
        if *count >= self.max {
            return None;
        }
        *count += 1;
        Some(TenantSessionSlot {
            counts: Arc::clone(&self.counts),
            tenant: tenant.to_string(),
        })
    }
}

struct TenantSessionSlot {
    counts: Arc<std::sync::Mutex<HashMap<String, usize>>>,
    tenant: String,
}

impl Drop for TenantSessionSlot {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(&self.tenant) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.tenant);
            }
        }
    }
}

async fn serve_ssh(
    config: Arc<server::Config>,
    listener: &TcpListener,
    server: &mut GatewayServer,
    admission: SshAdmission,
) -> std::io::Result<()> {
    // Closing this sender when the listener task stops also disconnects existing
    // sessions, as russh's convenience server does on shutdown.
    let (shutdown, _) = tokio::sync::watch::channel(());
    loop {
        let (socket, peer) = accept_with_retry(|| listener.accept()).await?;
        let Ok(session_permit) = Arc::clone(&admission.sessions).try_acquire_owned() else {
            tracing::debug!(%peer, "SSH gateway at its session limit; closing connection");
            continue;
        };
        let Ok(auth_permit) = Arc::clone(&admission.unauthenticated).try_acquire_owned() else {
            tracing::debug!(%peer, "SSH gateway at its unauthenticated limit; closing connection");
            continue;
        };
        // russh runs the session in its own task, so dropping our side does
        // not end it; a connection that misses the deadline is closed through
        // a second handle to its socket.
        let socket = match socket.into_std().and_then(|socket| {
            let closer = socket.try_clone()?;
            Ok((tokio::net::TcpStream::from_std(socket)?, closer))
        }) {
            Ok(pair) => pair,
            Err(error) => {
                tracing::warn!(%error, "SSH gateway could not prepare a connection");
                continue;
            }
        };
        let (socket, closer) = socket;
        let (authenticated_tx, authenticated_rx) = oneshot::channel();
        let mut handler = server.new_client(Some(peer));
        handler._session_permit = Some(session_permit);
        handler.auth_permit = Some(auth_permit);
        handler.authenticated_tx = Some(authenticated_tx);
        let deadline = tokio::time::Instant::now() + admission.auth_timeout;
        handler.auth_deadline = Some(deadline);
        handler.tenant_sessions = Some(admission.tenants.clone());
        let config = Arc::clone(&config);
        let mut shutdown = shutdown.subscribe();
        tokio::spawn(async move {
            if config.nodelay {
                if let Err(error) = socket.set_nodelay(true) {
                    tracing::warn!(%error, "SSH TCP_NODELAY failed");
                }
            }
            let session = tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep_until(deadline) => {
                    tracing::debug!(%peer, "SSH gateway connection did not finish its handshake in time");
                    return;
                }
                result = server::run_stream(config, socket, handler) => match result {
                    Ok(session) => session,
                    Err(error) => {
                        tracing::debug!(%error, "SSH gateway connection setup failed");
                        return;
                    }
                }
            };
            let handle = session.handle();
            let mut session = std::pin::pin!(session);
            let authenticated = tokio::time::timeout_at(deadline, authenticated_rx);
            let mut authenticated = std::pin::pin!(authenticated);
            let mut waiting_for_auth = true;
            loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        let _ = handle.disconnect(russh::Disconnect::ByApplication, "gateway stopped".into(), "".into()).await;
                        // russh does not act on the disconnect during a key
                        // exchange; close the socket if it has not ended.
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), &mut session).await;
                        let _ = closer.shutdown(std::net::Shutdown::Both);
                        return;
                    }
                    result = &mut session => {
                        if let Err(error) = result {
                            tracing::debug!(%error, "SSH gateway session closed");
                        }
                        return;
                    }
                    outcome = &mut authenticated, if waiting_for_auth => {
                        if matches!(outcome, Ok(Ok(()))) {
                            waiting_for_auth = false;
                        } else {
                            tracing::debug!(%peer, "SSH gateway connection did not authenticate in time");
                            let _ = closer.shutdown(std::net::Shutdown::Both);
                            waiting_for_auth = false;
                        }
                    }
                }
            }
        });
    }
}

async fn accept_with_retry<T, F, Fut>(mut accept: F) -> std::io::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<T>>,
{
    let mut delay = std::time::Duration::from_millis(100);
    loop {
        match accept().await {
            Ok(connection) => return Ok(connection),
            Err(error) => {
                // An invalid listener requires supervisor intervention. Pending
                // connection errors and temporary resource exhaustion do not.
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EBADF | libc::ENOTSOCK | libc::EINVAL | libc::EOPNOTSUPP)
                ) || matches!(
                    error.kind(),
                    std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported
                ) {
                    return Err(error);
                }
                tracing::warn!(%error, ?delay, "SSH accept failed; retrying");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(std::time::Duration::from_secs(1));
            }
        }
    }
}

fn load_or_generate_host_key(path: &Path) -> Result<PrivateKey> {
    if path.exists() {
        let key = PrivateKey::read_openssh_file(path)
            .with_context(|| format!("read SSH gateway host key {}", path.display()))?;
        if key.algorithm() != Algorithm::Ed25519 {
            anyhow::bail!(
                "SSH gateway host key {} must use Ed25519; {} host keys are not supported",
                path.display(),
                key.algorithm()
            );
        }
        return Ok(key);
    }

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create SSH gateway host key dir {}", parent.display()))?;
    }

    let mut rng = russh::keys::key::safe_rng();
    let key = PrivateKey::random(&mut rng, Algorithm::Ed25519).context("generate SSH host key")?;
    key.write_openssh_file(path, russh::keys::ssh_key::LineEnding::LF)
        .with_context(|| format!("write SSH gateway host key {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", path.display()))?;
    }
    Ok(key)
}

struct GatewayServer {
    state: AppState,
}

impl server::Server for GatewayServer {
    type Handler = GatewayHandler;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        GatewayHandler::new(self.state.clone(), peer_addr)
    }

    fn handle_session_error(&mut self, error: <Self::Handler as server::Handler>::Error) {
        tracing::debug!("SSH gateway session closed: {error}");
    }
}

struct GatewayHandler {
    state: AppState,
    peer_addr: Option<SocketAddr>,
    auth: Option<Authenticated>,
    channels: HashMap<ChannelId, ChannelState>,
    // Held for the connection's life; see `SshAdmission`.
    _session_permit: Option<OwnedSemaphorePermit>,
    // Released once the connection authenticates.
    auth_permit: Option<OwnedSemaphorePermit>,
    authenticated_tx: Option<oneshot::Sender<()>>,
    // Authentication, including the key lookup, must finish by this instant.
    auth_deadline: Option<tokio::time::Instant>,
    tenant_sessions: Option<TenantSessions>,
    _tenant_slot: Option<TenantSessionSlot>,
}

impl GatewayHandler {
    fn new(state: AppState, peer_addr: Option<SocketAddr>) -> Self {
        Self {
            state,
            peer_addr,
            auth: None,
            channels: HashMap::new(),
            _session_permit: None,
            auth_permit: None,
            authenticated_tx: None,
            auth_deadline: None,
            tenant_sessions: None,
            _tenant_slot: None,
        }
    }

    async fn start_pty(
        &mut self,
        channel: ChannelId,
        shell: Option<String>,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        tracing::debug!(?channel, "gateway: start_pty enter");
        self.channels.entry(channel).or_default().requested = true;
        if self
            .channels
            .get(&channel)
            .map(|state| state.started)
            .unwrap_or(false)
        {
            let _ = session.channel_failure(channel);
            return Ok(());
        }

        let Some(auth) = self.auth.clone() else {
            fail_channel_request(session, channel, "SSH session is not authenticated")?;
            return Ok(());
        };
        let (cols, rows) = self
            .channels
            .get(&channel)
            .map(|state| (state.cols, state.rows))
            .unwrap_or((DEFAULT_COLS, DEFAULT_ROWS));

        let (stream, permit) =
            match attach_authorized_pty(&self.state, &auth, cols, rows, shell).await {
                Ok(attached) => attached,
                Err(error) => {
                    tracing::warn!(?channel, vm_id = %auth.vm_id, %error, "gateway: attach failed");
                    fail_channel_request(session, channel, &public_gateway_error(&error))?;
                    return Ok(());
                }
            };
        tracing::debug!(?channel, vm_id = %auth.vm_id, "gateway: attach ok");

        if let Err(e) = stream.set_nonblocking(true) {
            tracing::warn!(?channel, vm_id = %auth.vm_id, "gateway: set PTY stream nonblocking: {e}");
            fail_channel_request(session, channel, "PTY attach failed")?;
            return Ok(());
        }
        let stream = match tokio::net::UnixStream::from_std(stream) {
            Ok(stream) => stream,
            Err(e) => {
                tracing::warn!(?channel, vm_id = %auth.vm_id, "gateway: wrap PTY stream: {e}");
                fail_channel_request(session, channel, "PTY attach failed")?;
                return Ok(());
            }
        };

        session.channel_success(channel)?;
        let (reader, writer) = stream.into_split();
        let writer = Arc::new(AsyncMutex::new(writer));
        let handle = session.handle();
        let vm_id = auth.vm_id;
        let task = tokio::spawn(async move {
            if let Err(e) = vmm_to_ssh(reader, handle, channel).await {
                tracing::debug!(%vm_id, ?channel, "SSH gateway VMM->SSH bridge ended: {e}");
            }
        });

        let entry = self.channels.entry(channel).or_default();
        entry.started = true;
        entry.writer = Some(writer);
        entry.vmm_task = Some(task);
        entry.connection_permit = Some(permit);
        Ok(())
    }

    async fn write_to_vmm(
        &mut self,
        channel: ChannelId,
        frame: PtyStreamFrame,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let writer = self
            .channels
            .get(&channel)
            .and_then(|state| state.writer.clone());
        let Some(writer) = writer else {
            return Ok(());
        };

        if let Err(e) = write_vmm_stream_frame_locked(&writer, &frame).await {
            tracing::debug!(?channel, "gateway: PTY stream write failed: {e}");
            send_gateway_error(session, channel, "PTY stream write failed", 1)?;
            self.remove_channel(channel);
        }
        Ok(())
    }

    fn remove_channel(&mut self, channel: ChannelId) {
        if let Some(mut state) = self.channels.remove(&channel) {
            if let Some(task) = state.vmm_task.take() {
                task.abort();
            }
        }
    }

    /// Forget the channels this gateway has closed. russh drops a channel
    /// once its close is sent and does not report the peer's answering close,
    /// so `channel_close` never runs for them. The gateway closes a channel
    /// only after a shell or command was asked for on it, which russh passes
    /// on only for a channel it holds; one whose open is still being
    /// confirmed is not in russh yet and must be kept. `max_packet_size` is
    /// this server's configured size (never zero) for a channel russh holds,
    /// and zero once russh no longer has it.
    fn forget_closed_channels(&mut self, session: &Session) {
        let closed: Vec<ChannelId> = self
            .channels
            .iter()
            .filter(|(channel, state)| state.requested && session.max_packet_size(channel) == 0)
            .map(|(channel, _)| *channel)
            .collect();
        for channel in closed {
            self.remove_channel(channel);
        }
    }

    async fn authorize_verified_key(
        &mut self,
        user: &str,
        key: &PublicKey,
    ) -> Result<server::Auth, russh::Error> {
        let vm_id = match parse_target_vm_id(user) {
            Ok(vm_id) => vm_id,
            Err(msg) => {
                tracing::info!(user, peer = ?self.peer_addr, "SSH gateway auth rejected: {msg}");
                return Ok(server::Auth::reject());
            }
        };
        let fingerprint = match public_key_fingerprint_sha256(key) {
            Ok(fingerprint) => fingerprint,
            Err(e) => {
                tracing::warn!(user, peer = ?self.peer_addr, "SSH gateway key fingerprint failed: {e}");
                return Ok(server::Auth::reject());
            }
        };

        let lookup = lookup_active_key(&self.state, vm_id, fingerprint.clone());
        let lookup = match self.auth_deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, lookup)
                .await
                .unwrap_or_else(|_| Err(OrchError::Unavailable("SSH key lookup timed out".into()))),
            None => lookup.await,
        };
        match lookup {
            Ok(Some(record)) => {
                if let Some(tenants) = &self.tenant_sessions {
                    let Some(slot) = tenants.try_acquire(&record.owner_key) else {
                        // End the connection rather than reject the key, so a
                        // refused login does not keep holding an
                        // unauthenticated slot for further attempts.
                        tracing::info!(user, peer = ?self.peer_addr, "SSH gateway login closed: tenant at its session limit");
                        return Err(russh::Error::Disconnect);
                    };
                    self._tenant_slot = Some(slot);
                }
                let owner_key = record.owner_key.clone();
                self.auth = Some(Authenticated {
                    owner_key: record.owner_key,
                    vm_id,
                    fingerprint: fingerprint.clone(),
                });
                crate::audit::record_parts(
                    &self.state,
                    "",
                    &owner_key,
                    tarit_types::audit_action::SSH_ATTEMPT,
                    Some(vm_id),
                    tarit_types::audit_outcome::OK,
                    Some(fingerprint),
                );
                Ok(server::Auth::Accept)
            }
            Ok(None) => {
                crate::audit::record_parts(
                    &self.state,
                    "",
                    "",
                    tarit_types::audit_action::SSH_ATTEMPT,
                    Some(vm_id),
                    tarit_types::audit_outcome::DENIED,
                    Some(fingerprint),
                );
                Ok(server::Auth::reject())
            }
            Err(e) => {
                tracing::warn!(user, peer = ?self.peer_addr, "SSH gateway key lookup failed: {e}");
                Ok(server::Auth::reject())
            }
        }
    }
}

impl Drop for GatewayHandler {
    fn drop(&mut self) {
        for (_, mut state) in self.channels.drain() {
            if let Some(task) = state.vmm_task.take() {
                task.abort();
            }
        }
    }
}

impl server::Handler for GatewayHandler {
    type Error = russh::Error;

    async fn auth_succeeded(&mut self, _session: &mut Session) -> Result<(), Self::Error> {
        self.auth_permit.take();
        if let Some(authenticated) = self.authenticated_tx.take() {
            let _ = authenticated.send(());
        }
        Ok(())
    }

    /// Answer every offered key the same way. Whether a key is registered is
    /// looked up only once the client has signed with it (`auth_publickey`),
    /// so an offer, which needs no private key, cannot be used to find out
    /// which public keys some tenant has registered.
    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        _key: server::PublicKeyOffer<'_>,
    ) -> Result<server::Auth, Self::Error> {
        Ok(auth_publickey_offer(user))
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        self.authorize_verified_key(user, key.public_key).await
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.forget_closed_channels(session);
        let waiting = self
            .channels
            .values()
            .filter(|state| !state.started)
            .count();
        if waiting >= MAX_WAITING_CHANNELS {
            tracing::info!(peer = ?self.peer_addr, "SSH gateway refused a channel: too many channels without a shell or command");
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        self.channels.insert(channel.id(), ChannelState::default());
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        tracing::debug!(?channel, col_width, row_height, "gateway: pty_request");
        // OpenSSH sends 0x0 when stdin is not a real terminal (e.g. batch mode
        // with -tt, or piped stdin). Treat 0 as "no size hint" and fall back to
        // a sane default rather than rejecting, which would derail the session.
        let cols = pty_dim(col_width, DEFAULT_COLS);
        let rows = pty_dim(row_height, DEFAULT_ROWS);
        let entry = self.channels.entry(channel).or_default();
        entry.cols = cols;
        entry.rows = rows;
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        tracing::debug!(?channel, "gateway: shell_request");
        self.start_pty(channel, None, session).await
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).to_string();
        self.start_pty(channel, Some(command), session).await
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        tracing::debug!(?channel, n = data.len(), "gateway: ssh->vmm data");
        self.write_to_vmm(channel, data_frame(data.to_vec()), session)
            .await
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cols = pty_dim(col_width, DEFAULT_COLS);
        let rows = pty_dim(row_height, DEFAULT_ROWS);
        let entry = self.channels.entry(channel).or_default();
        entry.cols = cols;
        entry.rows = rows;
        self.write_to_vmm(channel, resize_frame(cols, rows), session)
            .await?;
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Keep the VMM writer open: dropping it half-closes the UDS, which the
        // VMM relay escalates to a full PTY teardown. Command mode (`ssh vm
        // "cmd"`) sends EOF right after exec, before any output has returned.
        // The stream is reclaimed on channel_close or PTY exit.
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.remove_channel(channel);
        Ok(())
    }
}

#[derive(Clone)]
struct Authenticated {
    owner_key: String,
    vm_id: Uuid,
    fingerprint: String,
}

struct ChannelState {
    cols: u16,
    rows: u16,
    /// A shell or command was asked for on this channel.
    requested: bool,
    started: bool,
    writer: Option<Arc<AsyncMutex<OwnedWriteHalf>>>,
    vmm_task: Option<tokio::task::JoinHandle<()>>,
    /// Shared PTY connection capacity held until the channel state drops.
    connection_permit: Option<PtyConnectionPermit>,
}

impl Default for ChannelState {
    fn default() -> Self {
        Self {
            cols: DEFAULT_COLS,
            rows: DEFAULT_ROWS,
            requested: false,
            started: false,
            writer: None,
            vmm_task: None,
            connection_permit: None,
        }
    }
}

// Only the username influences an unsigned offer; tenant-key lookup occurs
// only once russh verifies possession of the private key.
fn auth_publickey_offer(user: &str) -> server::Auth {
    if parse_target_vm_id(user).is_ok() {
        server::Auth::Accept
    } else {
        server::Auth::reject()
    }
}

fn parse_target_vm_id(user: &str) -> Result<Uuid, String> {
    Uuid::parse_str(user).map_err(|_| "SSH username must be the target VM UUID".to_string())
}

fn pty_dim(value: u32, default: u16) -> u16 {
    if value == 0 {
        default
    } else {
        value.min(u16::MAX as u32) as u16
    }
}

fn public_key_fingerprint_sha256(key: &PublicKey) -> Result<String, russh::keys::ssh_key::Error> {
    Ok(openssh_sha256_fingerprint(&key.to_bytes()?))
}

async fn lookup_active_key(
    state: &AppState,
    vm_id: Uuid,
    fingerprint: String,
) -> Result<Option<SshKeyRecord>, OrchError> {
    // A public key may legitimately be registered by several tenants. Resolve
    // the requested VM first; another tenant's later registration must never
    // change the identity selected for this connection.
    let Some(owner_key) = ssh_vm_owner(state, vm_id).await? else {
        return Ok(None);
    };
    let store = Arc::clone(&state.store);
    tokio::task::spawn_blocking(move || {
        let store = store
            .lock()
            .map_err(|_| OrchError::Internal("store lock".into()))?;
        store
            .get_active_ssh_key_for_owner(&owner_key, &fingerprint)
            .map_err(store_err)
    })
    .await
    .map_err(|e| OrchError::Internal(format!("join: {e}")))?
}

async fn attach_authorized_pty(
    state: &AppState,
    auth: &Authenticated,
    cols: u16,
    rows: u16,
    shell: Option<String>,
) -> Result<(std::os::unix::net::UnixStream, PtyConnectionPermit), OrchError> {
    // Authorize before cluster routing or activation: a foreign VM must look
    // exactly like a missing one and never reveal or wake its owner node.
    authorize_vm_owner(state, auth).await?;
    let permit = admit_ssh_pty(&state.pty_registry, auth, shell.as_deref())?;
    let identity = ApiIdentity {
        tenant: auth.owner_key.clone(),
        role: ApiRole::User,
        max_vms: None,
        api_key_id: format!("ssh:{}", auth.fingerprint),
    };
    match ops::resolve_owner_for_session(state, auth.vm_id, &identity).await? {
        Owner::Local => {}
        Owner::Remote(_) => {
            return Err(OrchError::Conflict(
                "SSH peer forwarding is not implemented yet; connect to the owning node".into(),
            ));
        }
    }
    // Stale-owner recovery may have just created the local record; bind the
    // PTY to that record's owner too.
    authorize_vm_owner(state, auth).await?;

    let authorised =
        crate::ops::ensure_active_local_for_owner(state, auth.vm_id, &auth.owner_key).await?;
    let stream = crate::pty::attach_bound_pty(state, authorised, cols, rows, shell).await?;
    Ok((stream, permit))
}

/// Check the key's tenant against the VM's recorded owner without routing or
/// activating it. Missing and foreign VMs return the same error.
async fn authorize_vm_owner(state: &AppState, auth: &Authenticated) -> Result<(), OrchError> {
    let not_found = || OrchError::NotFound(format!("vm {} not found", auth.vm_id));
    let owner_key = ssh_vm_owner(state, auth.vm_id).await?;
    if owner_key.as_deref() != Some(auth.owner_key.as_str()) {
        tracing::warn!(
            vm_id = %auth.vm_id,
            fingerprint = %auth.fingerprint,
            "SSH gateway ownership check failed"
        );
        return Err(not_found());
    }
    Ok(())
}

async fn ssh_vm_owner(state: &AppState, vm_id: Uuid) -> Result<Option<String>, OrchError> {
    let not_found = || OrchError::NotFound(format!("vm {vm_id} not found"));
    let record = match local_vm_record(state, vm_id) {
        Ok(record) => record,
        Err(OrchError::NotFound(_)) => {
            let fleet = state.fleet.as_ref().ok_or_else(not_found)?;
            crate::cluster::fleet_lookup("fleet get_vm", fleet.get_vm(vm_id))
                .await?
                .map_err(|error| match error {
                    tarit_fleet::FleetError::NotFound => not_found(),
                    other => crate::cluster::fleet_error("read fleet VM owner", other),
                })?
        }
        Err(error) => return Err(error),
    };
    Ok(record.owner_key.filter(|owner| {
        state
            .config
            .api_keys
            .native_shell_allowed_for_owner(owner, record.api_key_id.as_deref())
    }))
}

/// Validate an SSH channel's command and reserve the same global, tenant, and
/// VM PTY connection capacity that WebSocket PTYs use.
fn admit_ssh_pty(
    registry: &PtyRegistry,
    auth: &Authenticated,
    shell: Option<&str>,
) -> Result<PtyConnectionPermit, OrchError> {
    validate_shell(shell)?;
    registry.try_acquire_connection(&auth.owner_key, auth.vm_id)
}

/// Fixed client-facing text for gateway failures. Missing and foreign VMs read
/// the same; internal, VMM, and owner-node detail stays in server logs.
fn public_gateway_error(error: &OrchError) -> String {
    match error {
        OrchError::NotFound(_) | OrchError::Forbidden(_) | OrchError::Unauthorized => {
            "VM not found".into()
        }
        _ => public_operation_error(error),
    }
}

fn local_vm_record(state: &AppState, vm_id: Uuid) -> Result<VmRecord, OrchError> {
    if let Some(record) = state
        .vm_cache
        .read()
        .ok()
        .and_then(|cache| cache.get(&vm_id).cloned())
    {
        return Ok(record);
    }

    let store = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock".into()))?;
    store.get_vm(vm_id).map_err(store_err)
}

async fn vmm_to_ssh(
    mut reader: OwnedReadHalf,
    handle: server::Handle,
    channel: ChannelId,
) -> Result<(), BridgeError> {
    loop {
        let frame = read_vmm_stream_frame(&mut reader).await?;
        match frame.frame_type {
            TYPE_DATA => {
                tracing::debug!(?channel, n = frame.payload.len(), "gateway: vmm->ssh data");
                handle
                    .data(channel, frame.payload)
                    .await
                    .map_err(|_| BridgeError::SshClosed)?;
            }
            TYPE_EXIT => {
                let exit_code = decode_exit_code(&frame.payload)?;
                let status = if exit_code < 0 { 255 } else { exit_code as u32 };
                let _ = handle.exit_status_request(channel, status).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
                break;
            }
            TYPE_ERROR => {
                let msg = decode_error_message(frame.payload)?;
                // VMM/guest error text can carry implementation detail; keep it
                // in server logs and send a stable message.
                tracing::warn!(?channel, error = %msg, "guest PTY stream reported an error");
                let _ = handle
                    .data(channel, "taritd ssh gateway: PTY stream failed\r\n")
                    .await;
                let _ = handle.exit_status_request(channel, 1).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
                break;
            }
            TYPE_RESIZE => {}
            _ => {}
        }
    }
    Ok(())
}

async fn write_vmm_stream_frame_locked(
    writer: &Arc<AsyncMutex<OwnedWriteHalf>>,
    frame: &PtyStreamFrame,
) -> Result<(), BridgeError> {
    let mut writer = writer.lock().await;
    write_vmm_stream_frame(&mut *writer, frame).await
}

async fn read_vmm_stream_frame<R>(reader: &mut R) -> Result<PtyStreamFrame, BridgeError>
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

async fn write_vmm_stream_frame<W>(
    writer: &mut W,
    frame: &PtyStreamFrame,
) -> Result<(), BridgeError>
where
    W: AsyncWrite + Unpin,
{
    if frame.payload.len() > u32::MAX as usize {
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

fn decode_exit_code(payload: &[u8]) -> Result<i32, BridgeError> {
    serde_json::from_slice::<ExitPayload>(payload)
        .map(|exit| exit.exit_code)
        .map_err(|e| BridgeError::Protocol(format!("invalid exit frame: {e}")))
}

fn decode_error_message(payload: Vec<u8>) -> Result<String, BridgeError> {
    String::from_utf8(payload)
        .map_err(|e| BridgeError::Protocol(format!("invalid error frame: {e}")))
}

fn fail_channel_request(
    session: &mut Session,
    channel: ChannelId,
    message: &str,
) -> Result<(), russh::Error> {
    let _ = session.channel_failure(channel);
    send_gateway_error(session, channel, message, 1)
}

fn send_gateway_error(
    session: &mut Session,
    channel: ChannelId,
    message: &str,
    exit_status: u32,
) -> Result<(), russh::Error> {
    session.data(channel, format!("taritd ssh gateway: {message}\r\n"))?;
    session.exit_status_request(channel, exit_status)?;
    session.eof(channel)?;
    session.close(channel)?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
enum BridgeError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("protocol: {0}")]
    Protocol(String),

    #[error("SSH channel closed")]
    SshClosed,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        ApiKeyRegistry, ApiRole, AutoscaleConfig, Config, PtyConnectionLimits, WarmPoolConfig,
    };
    use crate::metrics::Metrics;
    use crate::peer::PeerClient;
    use crate::pty::PtyRegistry;
    use crate::scheduler::Scheduler;
    use crate::supervisor::VmmSupervisor;
    use russh::keys::{EcdsaCurve, HashAlg};
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Mutex, RwLock};
    use tarit_store::Store;
    use tarit_types::Timestamp;

    #[tokio::test]
    async fn transient_accept_failures_back_off_then_accept_a_real_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let started = tokio::time::Instant::now();
        let task = tokio::spawn(async move {
            accept_with_retry(|| {
                let call = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let listener = &listener;
                async move {
                    match call {
                        0 => Err(std::io::Error::from_raw_os_error(libc::EMFILE)),
                        1 => Err(std::io::Error::from_raw_os_error(libc::ECONNABORTED)),
                        _ => listener.accept().await,
                    }
                }
            })
            .await
            .unwrap()
        });
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        let (mut socket, _) = tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(300),
            "two transient errors must back off instead of busy-looping"
        );
        socket.write_all(b"SSH-2.0-retry-test\r\n").await.unwrap();
        let mut banner = [0; 20];
        client.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-retry-test\r\n");
        assert_eq!(observed.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[test]
    fn ssh_accept_loop_authenticates_opens_channel_and_disconnects_on_shutdown() {
        let state = test_state();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            struct TrustTestKey;
            impl russh::client::Handler for TrustTestKey {
                type Error = russh::Error;
                async fn check_server_key(
                    &mut self,
                    _: &russh::keys::PublicKeyOrCertificate,
                ) -> Result<bool, Self::Error> {
                    Ok(true)
                }
            }
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let key =
                PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
            let config = Arc::new(server::Config {
                keys: vec![key],
                ..Default::default()
            });
            let auth_key =
                PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
            let vm_id = Uuid::new_v4();
            insert_vm_record(&state, vm_id, "tenant-a");
            state
                .store
                .lock()
                .unwrap()
                .insert_ssh_key(&SshKeyRecord {
                    id: Uuid::new_v4(),
                    owner_key: "tenant-a".into(),
                    fingerprint: public_key_fingerprint_sha256(auth_key.public_key()).unwrap(),
                    public_key: auth_key.public_key().to_openssh().unwrap(),
                    key_type: "ssh-ed25519".into(),
                    created_at: Timestamp::now(),
                    is_active: true,
                })
                .unwrap();
            let server = tokio::spawn(async move {
                serve_ssh(
                    config,
                    &listener,
                    &mut GatewayServer { state },
                    SshAdmission::default(),
                )
                .await
            });
            let mut client = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                russh::client::connect(
                    Arc::new(russh::client::Config::default()),
                    address,
                    TrustTestKey,
                ),
            )
            .await
            .unwrap()
            .unwrap();
            let user = vm_id.to_string();
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                assert!(!client.authenticate_none(&user).await.unwrap().success());
                let authentication = client
                    .authenticate_publickey(
                        &user,
                        russh::keys::PrivateKeyWithHashAlg::new(Arc::new(auth_key), None),
                    )
                    .await
                    .unwrap();
                assert!(authentication.success());
                client
                    .channel_open_session()
                    .await
                    .unwrap()
                    .close()
                    .await
                    .unwrap();
            })
            .await
            .unwrap();
            server.abort();
            let _ = server.await;
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                while !client.is_closed() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
        });
    }

    struct AcceptAnyHostKey;
    impl russh::client::Handler for AcceptAnyHostKey {
        type Error = russh::Error;
        async fn check_server_key(
            &mut self,
            _: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    fn test_host_config() -> Arc<server::Config> {
        let key =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        Arc::new(server::Config {
            keys: vec![key],
            ..Default::default()
        })
    }

    /// Reads the server's identification line, or 0 if it closed the
    /// connection without one.
    async fn read_banner(stream: &mut tokio::net::TcpStream) -> usize {
        let mut banner = [0; 256];
        tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut banner))
            .await
            .expect("server neither answered nor closed")
            .unwrap_or(0)
    }

    #[test]
    fn authenticated_connection_frees_its_unauthenticated_slot_but_keeps_its_session() {
        let state = test_state();
        let vm_id = Uuid::new_v4();
        insert_vm_record(&state, vm_id, "tenant-a");
        let key =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        state
            .store
            .lock()
            .unwrap()
            .insert_ssh_key(&SshKeyRecord {
                id: Uuid::new_v4(),
                owner_key: "tenant-a".into(),
                fingerprint: public_key_fingerprint_sha256(key.public_key()).unwrap(),
                public_key: key.public_key().to_openssh().unwrap(),
                key_type: "ssh-ed25519".into(),
                created_at: Timestamp::now(),
                is_active: true,
            })
            .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let admission = SshAdmission::new(2, 1, 2, std::time::Duration::from_secs(10));
            let server = tokio::spawn(async move {
                serve_ssh(
                    test_host_config(),
                    &listener,
                    &mut GatewayServer { state },
                    admission,
                )
                .await
            });
            let mut client = russh::client::connect(
                Arc::new(russh::client::Config::default()),
                address,
                AcceptAnyHostKey,
            )
            .await
            .unwrap();
            let authentication = client
                .authenticate_publickey(
                    vm_id.to_string(),
                    russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), None),
                )
                .await
                .unwrap();
            assert!(authentication.success());
            // The only unauthenticated slot is free again.
            let mut second = tokio::net::TcpStream::connect(address).await.unwrap();
            assert!(read_banner(&mut second).await > 0);
            // Both session slots are taken: the authenticated client and `second`.
            let mut third = tokio::net::TcpStream::connect(address).await.unwrap();
            assert_eq!(read_banner(&mut third).await, 0);
            server.abort();
            let _ = server.await;
        });
    }

    #[test]
    fn connection_that_does_not_authenticate_in_time_is_closed_and_frees_its_slots() {
        let state = test_state();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let admission = SshAdmission::new(4, 1, 4, std::time::Duration::from_millis(300));
            let server = tokio::spawn(async move {
                serve_ssh(
                    test_host_config(),
                    &listener,
                    &mut GatewayServer { state },
                    admission,
                )
                .await
            });
            // Sends nothing after connecting, holding the unauthenticated slot.
            let mut idle = tokio::net::TcpStream::connect(address).await.unwrap();
            assert!(read_banner(&mut idle).await > 0);
            let mut blocked = tokio::net::TcpStream::connect(address).await.unwrap();
            assert_eq!(read_banner(&mut blocked).await, 0);
            // The idle connection is closed at its deadline...
            assert_eq!(read_banner(&mut idle).await, 0);
            // ...and its slot is free again once its session has ended.
            let freed = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                loop {
                    let mut next = tokio::net::TcpStream::connect(address).await.unwrap();
                    if read_banner(&mut next).await > 0 {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await;
            assert!(freed.is_ok(), "the timed-out connection kept its slot");
            server.abort();
            let _ = server.await;
        });
    }

    /// Registers a new key for `tenant` on a new VM and returns both.
    fn register_test_key(state: &AppState, tenant: &str) -> (Uuid, PrivateKey) {
        let vm_id = Uuid::new_v4();
        insert_vm_record(state, vm_id, tenant);
        let key =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        state
            .store
            .lock()
            .unwrap()
            .insert_ssh_key(&SshKeyRecord {
                id: Uuid::new_v4(),
                owner_key: tenant.into(),
                fingerprint: public_key_fingerprint_sha256(key.public_key()).unwrap(),
                public_key: key.public_key().to_openssh().unwrap(),
                key_type: "ssh-ed25519".into(),
                created_at: Timestamp::now(),
                is_active: true,
            })
            .unwrap();
        (vm_id, key)
    }

    async fn try_login(
        address: SocketAddr,
        vm_id: Uuid,
        key: &PrivateKey,
    ) -> Option<russh::client::Handle<AcceptAnyHostKey>> {
        let mut client = russh::client::connect(
            Arc::new(russh::client::Config::default()),
            address,
            AcceptAnyHostKey,
        )
        .await
        .ok()?;
        let authentication = client
            .authenticate_publickey(
                vm_id.to_string(),
                russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key.clone()), None),
            )
            .await
            .ok()?;
        authentication.success().then_some(client)
    }

    #[test]
    fn one_tenant_cannot_take_every_session_slot() {
        let state = test_state();
        let (vm_a, key_a) = register_test_key(&state, "tenant-a");
        let (vm_b, key_b) = register_test_key(&state, "tenant-b");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            // Two node slots and one unauthenticated slot: a refused login must
            // give both back at once.
            let admission = SshAdmission::new(2, 1, 1, std::time::Duration::from_secs(10));
            let server = tokio::spawn(async move {
                serve_ssh(
                    test_host_config(),
                    &listener,
                    &mut GatewayServer { state },
                    admission,
                )
                .await
            });
            let first = try_login(address, vm_a, &key_a).await.expect("first login");
            // Over its tenant's limit: the server ends the connection.
            let mut refused = russh::client::connect(
                Arc::new(russh::client::Config::default()),
                address,
                AcceptAnyHostKey,
            )
            .await
            .unwrap();
            // The refusal must close the connection well before the 10 s
            // authentication deadline would.
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                let outcome = refused
                    .authenticate_publickey(
                        vm_a.to_string(),
                        russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key_a.clone()), None),
                    )
                    .await;
                assert!(!outcome.is_ok_and(|auth| auth.success()));
                while !refused.is_closed() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("refused login was left open");
            // The refused client's handle is still alive, yet its node and
            // unauthenticated slots are free for another tenant.
            let other_logged_in = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                while try_login(address, vm_b, &key_b).await.is_none() {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await;
            assert!(other_logged_in.is_ok(), "another tenant could not log in");
            drop(refused);
            first
                .disconnect(russh::Disconnect::ByApplication, "done", "")
                .await
                .unwrap();
            drop(first);
            let freed = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                while try_login(address, vm_a, &key_a).await.is_none() {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await;
            assert!(freed.is_ok(), "the tenant's slot was not released");
            server.abort();
            let _ = server.await;
        });
    }

    #[test]
    fn a_connection_holds_a_bounded_number_of_waiting_channels() {
        let state = test_state();
        let (vm_id, key) = register_test_key(&state, "tenant-a");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                serve_ssh(
                    test_host_config(),
                    &listener,
                    &mut GatewayServer { state },
                    SshAdmission::default(),
                )
                .await
            });
            tokio::time::timeout(std::time::Duration::from_secs(30), async {
                let client = try_login(address, vm_id, &key).await.expect("login");
                let mut open = Vec::new();
                for _ in 0..MAX_WAITING_CHANNELS {
                    open.push(client.channel_open_session().await.expect("channel"));
                }
                // One more is refused the standard way, and the connection
                // and its channels carry on.
                assert!(matches!(
                    client.channel_open_session().await,
                    Err(russh::Error::ChannelOpenFailure(
                        ChannelOpenFailure::ResourceShortage
                    ))
                ));
                assert!(!client.is_closed());
                open.pop().unwrap().close().await.unwrap();
                let reopened = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                    loop {
                        match client.channel_open_session().await {
                            Ok(channel) => break channel,
                            // The close may not have reached the server yet.
                            Err(_) => {
                                tokio::time::sleep(std::time::Duration::from_millis(10)).await
                            }
                        }
                    }
                })
                .await
                .expect("a closed channel's place was not freed");
                open.push(reopened);
                for channel in open {
                    channel.close().await.unwrap();
                }

                // Channels the gateway closes itself (here because the VM has
                // no VMM to attach to) do not count either: one connection
                // runs command after command.
                let client = try_login(address, vm_id, &key).await.expect("login");
                for _ in 0..MAX_WAITING_CHANNELS + 8 {
                    let mut channel = client.channel_open_session().await.expect("channel");
                    channel.exec(true, "true").await.unwrap();
                    let mut closed = false;
                    while let Some(message) = channel.wait().await {
                        closed |= matches!(message, russh::ChannelMsg::Close);
                    }
                    assert!(closed, "the gateway did not close the channel");
                }
            })
            .await
            .expect("channel test timed out");
            server.abort();
            let _ = server.await;
        });
    }

    #[test]
    fn channels_opened_all_at_once_are_held_to_the_limit() {
        let state = test_state();
        let (vm_id, key) = register_test_key(&state, "tenant-a");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                serve_ssh(
                    test_host_config(),
                    &listener,
                    &mut GatewayServer { state },
                    SshAdmission::default(),
                )
                .await
            });
            tokio::time::timeout(std::time::Duration::from_secs(60), async {
                // Several connections, since how the opens interleave with
                // their confirmations varies from run to run.
                for _ in 0..5 {
                    // A client that lets the server send nothing, so the
                    // gateway's answer to a failed command stays queued with
                    // its close. With data queued, russh may read the next
                    // open before it confirms the previous one.
                    let config = russh::client::Config {
                        window_size: 0,
                        ..Default::default()
                    };
                    let mut client =
                        russh::client::connect(Arc::new(config), address, AcceptAnyHostKey)
                            .await
                            .unwrap();
                    let authentication = client
                        .authenticate_publickey(
                            vm_id.to_string(),
                            russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key.clone()), None),
                        )
                        .await
                        .unwrap();
                    assert!(authentication.success());
                    let stuck = client.channel_open_session().await.expect("channel");
                    stuck.exec(true, "true").await.unwrap();
                    let client = Arc::new(client);
                    let mut opens = tokio::task::JoinSet::new();
                    for _ in 0..MAX_WAITING_CHANNELS + 50 {
                        let client = Arc::clone(&client);
                        opens.spawn(async move { client.channel_open_session().await });
                    }
                    let mut accepted = Vec::new();
                    let mut refused = 0;
                    while let Some(opened) = opens.join_next().await {
                        match opened.unwrap() {
                            Ok(channel) => accepted.push(channel),
                            Err(russh::Error::ChannelOpenFailure(
                                ChannelOpenFailure::ResourceShortage,
                            )) => refused += 1,
                            Err(error) => panic!("unexpected open failure: {error}"),
                        }
                    }
                    // The channel whose close is still queued holds a place.
                    assert_eq!((accepted.len(), refused), (MAX_WAITING_CHANNELS - 1, 51));
                    for channel in accepted {
                        channel.close().await.unwrap();
                    }
                }
            })
            .await
            .expect("channel test timed out");
            server.abort();
            let _ = server.await;
        });
    }

    // Holding the store lock across the login is how the stall is made.
    #[allow(clippy::await_holding_lock)]
    #[test]
    fn a_stalled_key_lookup_does_not_hold_slots_past_the_deadline() {
        let state = test_state();
        let (vm_id, key) = register_test_key(&state, "tenant-a");
        let store = Arc::clone(&state.store);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let admission = SshAdmission::new(4, 1, 4, std::time::Duration::from_millis(500));
            let server = tokio::spawn(async move {
                serve_ssh(
                    test_host_config(),
                    &listener,
                    &mut GatewayServer { state },
                    admission,
                )
                .await
            });
            // The key lookup waits on the store for as long as this is held.
            let held = store.lock().unwrap();
            assert!(try_login(address, vm_id, &key).await.is_none());
            let freed = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                loop {
                    let mut next = tokio::net::TcpStream::connect(address).await.unwrap();
                    if read_banner(&mut next).await > 0 {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await;
            assert!(freed.is_ok(), "the stalled login kept its slot");
            drop(held);
            server.abort();
            let _ = server.await;
        });
    }

    #[tokio::test]
    async fn invalid_ssh_listener_error_is_terminal() {
        let mut calls = 0;
        let error = accept_with_retry(|| {
            calls += 1;
            std::future::ready(Err::<(), _>(std::io::Error::from_raw_os_error(libc::EBADF)))
        })
        .await
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADF));
        assert_eq!(calls, 1);
    }

    const ED25519_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g test@example";
    const ED25519_FINGERPRINT: &str = "SHA256:mKqU+0K8OhKmA8bBQi9Rz0Q5l7/g160hIP+rJYSTNj4";
    const OTHER_ED25519_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJaoaaRVap6UfINs/dHmZf9oRJXKxV9wMwuOHBBDC9M other@example";
    #[test]
    fn parses_vm_id_username() {
        let vm_id = Uuid::new_v4();

        assert_eq!(parse_target_vm_id(&vm_id.to_string()).unwrap(), vm_id);
        assert!(parse_target_vm_id("root").is_err());
        assert!(parse_target_vm_id("").is_err());
    }

    #[test]
    fn russh_public_key_fingerprint_matches_shared_helper() {
        let key = PublicKey::from_openssh(ED25519_KEY).unwrap();
        let blob = key.to_bytes().unwrap();

        assert_eq!(openssh_sha256_fingerprint(&blob), ED25519_FINGERPRINT);
        assert_eq!(
            public_key_fingerprint_sha256(&key).unwrap(),
            key.fingerprint(HashAlg::Sha256).to_string()
        );
    }

    #[test]
    fn generates_ed25519_host_key() {
        let dir = std::path::PathBuf::from("target")
            .join(format!("taritd-gateway-test-{}", Uuid::new_v4()));
        let path = dir.join("ssh_host");

        let key = load_or_generate_host_key(&path).unwrap();

        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(key.algorithm(), Algorithm::Ed25519);
    }

    #[test]
    fn accepts_registered_ed25519_public_key() {
        let state = test_state();
        let key = PublicKey::from_openssh(ED25519_KEY).unwrap();
        let fingerprint = public_key_fingerprint_sha256(&key).unwrap();
        state
            .store
            .lock()
            .unwrap()
            .insert_ssh_key(&SshKeyRecord {
                id: Uuid::new_v4(),
                owner_key: "test-owner".into(),
                fingerprint,
                public_key: ED25519_KEY.into(),
                key_type: "ssh-ed25519".into(),
                created_at: Timestamp::now(),
                is_active: true,
            })
            .unwrap();
        let vm_id = Uuid::new_v4();
        insert_vm_record(&state, vm_id, "test-owner");
        let mut handler = GatewayHandler::new(state, None);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let auth = runtime
            .block_on(handler.authorize_verified_key(&vm_id.to_string(), &key))
            .unwrap();

        assert!(matches!(auth, server::Auth::Accept));
        assert_eq!(handler.auth.as_ref().unwrap().owner_key, "test-owner");
    }

    #[test]
    fn queued_ssh_attach_is_bound_to_the_authorised_vm() {
        let state = test_state();
        let id = Uuid::new_v4();
        insert_vm_record(&state, id, "tenant-a");
        let auth = authenticated("tenant-a", id);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let authorised = runtime.block_on(async {
            authorize_vm_owner(&state, &auth).await.unwrap();
            crate::ops::ensure_active_local_for_owner(&state, id, &auth.owner_key)
                .await
                .unwrap()
        });
        crate::pty::check_attach_refuses_reassigned_id(&state, authorised, &runtime);
    }

    #[test]
    fn service_tenant_vms_refuse_ssh_unless_service_shells_are_enabled() {
        let key = PublicKey::from_openssh(ED25519_KEY).unwrap();
        let fingerprint = public_key_fingerprint_sha256(&key).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let alice_key_id = ApiKeyRegistry::from_plaintext_entries(vec![(
            "alice-key".into(),
            "svc.alice".into(),
            ApiRole::User,
            0,
        )])
        .unwrap()
        .resolve("alice-key")
        .unwrap()
        .api_key_id;
        let service_key_id = "service:abc/svc.alice";
        // svc.bob acts only through the service key; svc.alice also has her
        // own user key.
        for (shells_enabled, owner, vm_key_id, accepted) in [
            (false, "svc.bob", None, false),
            (false, "svc.bob", Some("other-key-id"), false),
            (true, "svc.bob", None, true),
            (false, "test-owner", None, true),
            (false, "test-owner", Some(service_key_id), false),
            // A direct tenant's own VM stays reachable over SSH.
            (false, "svc.alice", Some(alice_key_id.as_str()), true),
            (false, "svc.alice", None, true),
            // A VM a service request created for her does not.
            (false, "svc.alice", Some(service_key_id), false),
            (true, "svc.alice", Some(service_key_id), true),
        ] {
            let mut state = test_state();
            state.config.api_keys = ApiKeyRegistry::from_plaintext_entries(vec![
                ("tenant-a-key".into(), "tenant-a".into(), ApiRole::User, 1),
                ("alice-key".into(), "svc.alice".into(), ApiRole::User, 0),
                ("service-key".into(), "svc".into(), ApiRole::Service, 0),
            ])
            .unwrap()
            .with_service_shell_access(shells_enabled);
            // A key registered for the tenant earlier must not open a shell.
            state
                .store
                .lock()
                .unwrap()
                .insert_ssh_key(&SshKeyRecord {
                    id: Uuid::new_v4(),
                    owner_key: owner.into(),
                    fingerprint: fingerprint.clone(),
                    public_key: ED25519_KEY.into(),
                    key_type: "ssh-ed25519".into(),
                    created_at: Timestamp::now(),
                    is_active: true,
                })
                .unwrap();
            let vm_id = Uuid::new_v4();
            insert_vm_record(&state, vm_id, owner);
            if let Some(vm_key_id) = vm_key_id {
                state
                    .vm_cache
                    .write()
                    .unwrap()
                    .get_mut(&vm_id)
                    .unwrap()
                    .api_key_id = Some(vm_key_id.into());
            }
            let mut handler = GatewayHandler::new(state, None);

            let auth = runtime
                .block_on(handler.authorize_verified_key(&vm_id.to_string(), &key))
                .unwrap();

            assert_eq!(
                matches!(auth, server::Auth::Accept),
                accepted,
                "{owner} {vm_key_id:?} enabled={shells_enabled}"
            );
            assert_eq!(handler.auth.is_some(), accepted);
        }
    }

    fn authenticated(tenant: &str, vm_id: Uuid) -> Authenticated {
        Authenticated {
            owner_key: tenant.into(),
            vm_id,
            fingerprint: ED25519_FINGERPRINT.into(),
        }
    }

    fn insert_vm_record(state: &AppState, id: Uuid, tenant: &str) {
        let now = Timestamp::now();
        let record = VmRecord {
            id,
            host_id: state.config.host_id.clone(),
            owner_key: Some(tenant.into()),
            api_key_id: None,
            status: tarit_types::VmStatus::Running,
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

    #[test]
    fn ssh_pty_admission_shares_the_pty_connection_limits() {
        let registry = PtyRegistry::new(PtyConnectionLimits {
            global: 3,
            per_tenant: 2,
            per_vm: 1,
        });
        let vm_a = Uuid::new_v4();
        let first = admit_ssh_pty(&registry, &authenticated("tenant-a", vm_a), None).unwrap();
        assert!(matches!(
            admit_ssh_pty(&registry, &authenticated("tenant-a", vm_a), Some("ls")),
            Err(OrchError::Overloaded { .. })
        ));
        let second = admit_ssh_pty(
            &registry,
            &authenticated("tenant-a", Uuid::new_v4()),
            Some("ls"),
        )
        .unwrap();
        assert!(matches!(
            admit_ssh_pty(&registry, &authenticated("tenant-a", Uuid::new_v4()), None),
            Err(OrchError::Overloaded { .. })
        ));
        let third =
            admit_ssh_pty(&registry, &authenticated("tenant-b", Uuid::new_v4()), None).unwrap();
        assert!(matches!(
            admit_ssh_pty(&registry, &authenticated("tenant-c", Uuid::new_v4()), None),
            Err(OrchError::Overloaded { .. })
        ));
        let stats = registry.connection_stats();
        assert_eq!(stats.active, 3);
        assert_eq!(
            (
                stats.rejected_vm,
                stats.rejected_tenant,
                stats.rejected_global
            ),
            (1, 1, 1)
        );

        drop(third);
        for command in ["x".repeat(4097), "ls\0-la".to_string()] {
            assert!(matches!(
                admit_ssh_pty(
                    &registry,
                    &authenticated("tenant-c", Uuid::new_v4()),
                    Some(&command),
                ),
                Err(OrchError::BadRequest(_))
            ));
        }
        assert_eq!(registry.connection_stats().active, 2);
        drop(first);
        drop(second);
        assert_eq!(registry.connection_stats().active, 0);
        admit_ssh_pty(&registry, &authenticated("tenant-a", vm_a), None)
            .expect("dropped permits must release every scope");
    }

    #[test]
    fn gateway_errors_use_fixed_public_messages() {
        for error in [
            OrchError::NotFound("vm 4a1f not found in cluster".into()),
            OrchError::Forbidden("VM belongs to another tenant".into()),
            OrchError::Unauthorized,
        ] {
            assert_eq!(public_gateway_error(&error), "VM not found");
        }
        assert_eq!(
            public_gateway_error(&OrchError::Internal(
                "peer https://node.internal /srv/tarit/vm.sock".into()
            )),
            "internal error"
        );
        assert_eq!(
            public_gateway_error(&OrchError::Vmm(
                "connect /run/tarit/vm.sock: connection refused".into()
            )),
            "VM operation failed"
        );
        assert_eq!(
            public_gateway_error(&OrchError::Unavailable(
                "owner host node-private is stale".into()
            )),
            "service unavailable"
        );
        assert!(public_gateway_error(&OrchError::Overloaded {
            message: "too many active PTY connections for VM".into(),
            retry_after_secs: 1,
        })
        .contains("too many active PTY connections for VM"));
    }

    #[test]
    fn foreign_vms_look_missing_and_no_vm_reveals_its_owner_node() {
        let state = test_state();
        let missing = Uuid::new_v4();
        let foreign = Uuid::new_v4();
        let remote = Uuid::new_v4();
        insert_vm_record(&state, foreign, "tenant-b");
        insert_vm_record(&state, remote, "tenant-a");
        for vm_id in [foreign, remote] {
            crate::cluster::set_test_authoritative_owner(
                &state.config.host_id,
                vm_id,
                "peer-node-7",
                "https://10.9.8.7:7443".into(),
            );
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let attach_error = |vm_id| {
            let auth = authenticated("tenant-a", vm_id);
            match runtime.block_on(attach_authorized_pty(&state, &auth, 80, 24, None)) {
                Ok(_) => panic!("attach to {vm_id} must fail"),
                Err(error) => public_gateway_error(&error),
            }
        };

        let missing_message = attach_error(missing);
        let foreign_message = attach_error(foreign);
        let remote_message = attach_error(remote);

        assert_eq!(missing_message, "VM not found");
        assert_eq!(foreign_message, missing_message);
        assert!(
            remote_message.contains("connect to the owning node"),
            "{remote_message}"
        );
        for message in [&foreign_message, &remote_message] {
            assert!(
                !message.contains("peer-node-7") && !message.contains("10.9.8.7"),
                "{message}"
            );
        }
        assert_eq!(state.pty_registry.connection_stats().active, 0);
    }

    #[test]
    fn offers_do_not_reveal_which_keys_are_registered() {
        let state = test_state();
        let registered = PublicKey::from_openssh(ED25519_KEY).unwrap();
        state
            .store
            .lock()
            .unwrap()
            .insert_ssh_key(&tarit_types::SshKeyRecord {
                id: Uuid::new_v4(),
                owner_key: "tenant-a".into(),
                fingerprint: ED25519_FINGERPRINT.into(),
                public_key: ED25519_KEY.into(),
                key_type: "ssh-ed25519".into(),
                created_at: Timestamp::now(),
                is_active: true,
            })
            .unwrap();
        let other = PublicKey::from_openssh(OTHER_ED25519_KEY).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let vm_id = Uuid::new_v4();
        insert_vm_record(&state, vm_id, "tenant-a");
        // Public keys are not secret: a later registration by another tenant
        // must neither shadow this VM's key nor confer access to that tenant.
        state
            .store
            .lock()
            .unwrap()
            .insert_ssh_key(&SshKeyRecord {
                id: Uuid::new_v4(),
                owner_key: "tenant-b".into(),
                fingerprint: ED25519_FINGERPRINT.into(),
                public_key: ED25519_KEY.into(),
                key_type: "ssh-ed25519".into(),
                created_at: Timestamp::now() + time::SignedDuration::seconds(1),
                is_active: true,
            })
            .unwrap();
        let mut handler = GatewayHandler::new(state, None);
        let vm = vm_id.to_string();

        assert_eq!(auth_publickey_offer(&vm), server::Auth::Accept);
        assert_ne!(
            auth_publickey_offer("root"),
            server::Auth::Accept,
            "the user must name a VM"
        );
        assert!(handler.auth.is_none(), "an offer authenticates nothing");

        // Only a signed attempt is checked against the registry.
        let signed = |handler: &mut GatewayHandler, key: &PublicKey| {
            runtime
                .block_on(handler.authorize_verified_key(&vm, key))
                .unwrap()
        };
        assert_ne!(signed(&mut handler, &other), server::Auth::Accept);
        assert!(handler.auth.is_none());
        assert_eq!(signed(&mut handler, &registered), server::Auth::Accept);
        assert_eq!(handler.auth.as_ref().unwrap().owner_key, "tenant-a");
    }

    #[test]
    fn reports_host_key_parse_errors_without_algorithm_claims() {
        let dir = std::path::PathBuf::from("target")
            .join(format!("taritd-gateway-test-{}", Uuid::new_v4()));
        let path = dir.join("ssh_host");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, "not an OpenSSH private key").unwrap();

        let err = load_or_generate_host_key(&path).unwrap_err();

        let _ = std::fs::remove_dir_all(dir);
        let message = err.to_string();
        assert!(message.contains("read SSH gateway host key"), "{err:#}");
        assert!(!message.contains("not supported"), "{err:#}");
        assert!(!message.contains("RSA"), "{err:#}");
    }

    #[test]
    fn reports_the_actual_unsupported_host_key_algorithm() {
        let dir = std::path::PathBuf::from("target")
            .join(format!("taritd-gateway-test-{}", Uuid::new_v4()));
        let path = dir.join("ssh_host");
        std::fs::create_dir_all(&dir).unwrap();
        let algorithm = Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        };
        let key = PrivateKey::random(&mut russh::keys::key::safe_rng(), algorithm.clone()).unwrap();
        key.write_openssh_file(&path, russh::keys::ssh_key::LineEnding::LF)
            .unwrap();

        let err = load_or_generate_host_key(&path).unwrap_err();

        let _ = std::fs::remove_dir_all(dir);
        let message = err.to_string();
        assert!(message.contains("must use Ed25519"), "{err:#}");
        assert!(message.contains(&algorithm.to_string()), "{err:#}");
        assert!(!message.contains("RSA"), "{err:#}");
    }

    fn test_state() -> AppState {
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            api_keys: ApiKeyRegistry::from_plaintext_entries(vec![
                ("tenant-a-key".into(), "tenant-a".into(), ApiRole::User, 1),
                ("admin-key".into(), "admin".into(), ApiRole::Admin, 0),
            ])
            .unwrap(),
            host_id: "test-host".into(),
            host_session_id: Uuid::nil(),
            vmm_bin: PathBuf::from("target/taritd-gateway-test/vmm"),
            kernel: PathBuf::from("target/taritd-gateway-test/kernel"),
            rootfs: PathBuf::from("target/taritd-gateway-test/rootfs"),
            socket_dir: PathBuf::from("target/taritd-gateway-test/sockets"),
            db_path: PathBuf::from("target/taritd-gateway-test/fleet.db"),
            net_state_path: PathBuf::from("target/taritd-gateway-test/net-state.json"),
            images_dir: PathBuf::from("target/taritd-gateway-test/images"),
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
            readopt_max_wait: None,
            verified_files: Default::default(),
            region: "local".into(),
            zone: "local".into(),
            cloud: "onprem".into(),
            autoscale: AutoscaleConfig::default(),
            ssh_gateway_enabled: false,
            ssh_gateway_addr: "127.0.0.1:0".parse().unwrap(),
            ssh_gateway_host_key_path: PathBuf::from("target/taritd-gateway-test/ssh_host"),
            share_listen: None,
            share_domain: None,
            share_token_key: None,
            share_token_ttl_secs: 300,
            share_connect_timeout_ms: 10_000,
            share_idle_timeout_secs: 300,
            share_private_forward_headers: None,
        };
        let store = Arc::new(Mutex::new(Store::open(":memory:").unwrap()));
        let shares = crate::shares::ShareRepository::new(Arc::clone(&store), None);
        let (store_tx, _store_rx) = tokio::sync::mpsc::channel(128);
        AppState {
            config: config.clone(),
            audit_outbox: Arc::new(crate::audit::LocalAuditOutbox::new(Arc::clone(&store))),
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
        }
    }
}
