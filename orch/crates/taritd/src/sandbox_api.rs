//! Commands and files in a VM, over guest agent sessions.
//!
//! `POST /v1/vms/{id}/exec` runs a command with an environment, a working
//! directory and standard input, and can stream its output as server-sent
//! events. `/v1/vms/{id}/files` reads, writes, lists and removes files. Each
//! request is its own session (see [`crate::agent_session`]), so they run
//! side by side and do not block lifecycle operations on the VM.

use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use base64::Engine;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tarit_proto::agent::{
    DirEntry, DirEntryDecoder, SessionOp, SessionOpen, FIELD_FLAGS, FIELD_GID, FIELD_LENGTH,
    FIELD_MODE, FIELD_OFFSET, FIELD_PATH, FIELD_PATH2, FIELD_UID, FLAG_PARENTS, FLAG_RECURSIVE,
    FRAME_END, FRAME_ERROR, FRAME_OK, FRAME_OUT,
};
use tarit_types::{
    audit_action, audit_outcome, OrchError, Timestamp, VmRecord, VmStatus, MAX_EXEC_TIMEOUT_MS,
};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::agent_session::{
    guest_error, no_reply, spawn_exec, AgentSession, ExecEvent, ExecSpec, Utf8Chunks,
    SESSION_IDLE_TIMEOUT,
};
use crate::api::{ensure_vm_access, ApiError, AppState};
use crate::cluster::Owner;
use crate::config::ApiIdentity;
use crate::{audit, ops, usage};

/// Most bytes of each output stream a buffered exec returns. A command that
/// writes more still runs to completion; the rest is dropped and flagged.
const EXEC_OUTPUT_LIMIT: usize = 4 * 1024 * 1024;
/// Largest encoded listing a single response carries.
const LISTING_LIMIT: usize = 16 * 1024 * 1024;
const MAX_ENV_ENTRIES: usize = 1024;
const MAX_ARGV_ENTRIES: usize = 1024;
const MAX_PATH_LEN: usize = 4096;

fn default_exec_timeout_ms() -> u64 {
    30_000
}

/// Body of `POST /v1/vms/{id}/exec`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExecRequest {
    /// A shell command line. Give this or `argv`, not both.
    #[serde(default)]
    command: Option<String>,
    /// An exact argument vector, run without a shell.
    #[serde(default)]
    argv: Option<Vec<String>>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    cwd: Option<String>,
    /// Standard input as text.
    #[serde(default)]
    stdin: Option<String>,
    /// Standard input as base64, for bytes that are not text.
    #[serde(default)]
    stdin_base64: Option<String>,
    #[serde(default = "default_exec_timeout_ms")]
    timeout_ms: u64,
    #[serde(default)]
    uid: Option<u32>,
    #[serde(default)]
    gid: Option<u32>,
    /// Start the command and return without waiting for it.
    #[serde(default)]
    background: bool,
    /// Where a background command's output is appended.
    #[serde(default)]
    log_path: Option<String>,
    /// Stream output as server-sent events. Also selected by
    /// `Accept: text/event-stream`.
    #[serde(default)]
    stream: bool,
}

/// Result of a buffered exec.
#[derive(Debug, Serialize)]
pub(crate) struct ExecResponse {
    /// `null` when the command timed out or runs in the background.
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    stdout_truncated: bool,
    stderr_truncated: bool,
    duration_ms: u64,
    /// Process id of the command inside the guest.
    pid: Option<u32>,
    timed_out: bool,
    /// Id of a background command, for `/v1/vms/{id}/exec/{exec_id}`.
    /// `null` for a command that ran to completion, or when the VM's guest
    /// agent cannot track commands.
    exec_id: Option<String>,
}

fn bad_request(message: impl Into<String>) -> OrchError {
    OrchError::BadRequest(message.into())
}

/// A path inside the guest. Relative paths would resolve against the agent's
/// working directory, which is not something a caller can know.
fn validate_guest_path(path: &str, what: &str) -> Result<(), OrchError> {
    if !path.starts_with('/') {
        return Err(bad_request(format!("{what} must be an absolute path")));
    }
    if path.len() > MAX_PATH_LEN || path.contains('\0') {
        return Err(bad_request(format!(
            "{what} must be at most {MAX_PATH_LEN} bytes with no NUL"
        )));
    }
    Ok(())
}

/// Parse permission bits written the way `chmod` takes them: `644`, `0755`.
fn parse_mode(mode: &str) -> Result<u32, OrchError> {
    let digits = mode.strip_prefix("0o").unwrap_or(mode);
    match u32::from_str_radix(digits, 8) {
        Ok(bits) if bits <= 0o7777 && !digits.is_empty() => Ok(bits),
        _ => Err(bad_request(
            "mode must be octal permission bits such as \"644\" or \"0755\"",
        )),
    }
}

impl ExecRequest {
    fn into_spec(self) -> Result<(ExecSpec, Duration, bool), OrchError> {
        let argv = self.argv.unwrap_or_default();
        let command = self.command.filter(|command| !command.is_empty());
        // Exactly one of the two.
        if command.is_some() != argv.is_empty() {
            return Err(bad_request(
                "give exactly one of command (a shell command line) and argv (an argument vector)",
            ));
        }
        if argv.len() > MAX_ARGV_ENTRIES {
            return Err(bad_request(format!(
                "argv must have at most {MAX_ARGV_ENTRIES} entries"
            )));
        }
        if command.iter().chain(argv.iter()).any(|s| s.contains('\0'))
            || argv.first().is_some_and(String::is_empty)
        {
            return Err(bad_request(
                "command and argv must not contain NUL, and argv[0] must not be empty",
            ));
        }
        if self.env.len() > MAX_ENV_ENTRIES {
            return Err(bad_request(format!(
                "env must have at most {MAX_ENV_ENTRIES} entries"
            )));
        }
        for (name, value) in &self.env {
            if name.is_empty() || name.contains(['=', '\0']) || value.contains('\0') {
                return Err(bad_request(format!(
                    "env name {name:?} or its value is not a valid environment entry"
                )));
            }
        }
        if let Some(cwd) = &self.cwd {
            validate_guest_path(cwd, "cwd")?;
        }
        if self.timeout_ms == 0 || self.timeout_ms > MAX_EXEC_TIMEOUT_MS {
            return Err(bad_request(format!(
                "timeout_ms must be between 1 and {MAX_EXEC_TIMEOUT_MS}"
            )));
        }
        let stdin = match (self.stdin, self.stdin_base64) {
            (Some(_), Some(_)) => {
                return Err(bad_request("give stdin or stdin_base64, not both"));
            }
            (Some(text), None) => Some(text.into_bytes()),
            (None, Some(encoded)) => Some(
                base64::engine::general_purpose::STANDARD
                    .decode(encoded.as_bytes())
                    .map_err(|_| bad_request("stdin_base64 is not valid base64"))?,
            ),
            (None, None) => None,
        };
        if self.background {
            if stdin.is_some() || self.stream {
                return Err(bad_request(
                    "a background command takes no stdin and cannot be streamed; \
                     read its log_path instead",
                ));
            }
            if let Some(path) = &self.log_path {
                validate_guest_path(path, "log_path")?;
            }
        } else if self.log_path.is_some() {
            return Err(bad_request("log_path applies only to a background command"));
        }
        Ok((
            ExecSpec {
                command,
                argv,
                env: self.env.into_iter().collect(),
                cwd: self.cwd,
                stdin,
                uid: self.uid,
                gid: self.gid,
                background: self.background,
                log_path: self.log_path,
                exec_id: self.background.then(|| Uuid::new_v4().simple().to_string()),
            },
            Duration::from_millis(self.timeout_ms),
            self.stream,
        ))
    }
}

/// Authorize the caller for a VM this node runs and make sure it is running,
/// waking it first if it is hibernated.
pub(crate) async fn running_local_vm(
    state: &AppState,
    vm_id: Uuid,
    identity: &ApiIdentity,
) -> Result<VmRecord, OrchError> {
    state.config.api_keys.ensure_native_shell(identity)?;
    match ops::resolve_owner_for_session(state, vm_id, identity).await? {
        Owner::Local => {
            let vm = ops::get_local_view(state, vm_id)?;
            ensure_vm_access(identity, &vm)?;
            // A wake restores the VM's hibernation snapshot, so it runs as the
            // caller and only the VM's own tenant may wake it, admins
            // included. A running VM is used as it is.
            let vm = ops::ensure_active_local_as(state, &vm, &identity.tenant).await?;
            if vm.status != VmStatus::Running {
                return Err(OrchError::Conflict(format!(
                    "VM {vm_id} is {}; resume it first",
                    vm.status.as_str()
                )));
            }
            Ok(vm)
        }
        Owner::Remote(peer) if !peer.serves_sandbox_routes => Err(OrchError::Conflict(
            "this VM runs on another node, and exec and file requests are not forwarded \
             between nodes yet; send the request to the node that owns it"
                .into(),
        )),
        Owner::Remote(_) => Err(OrchError::Conflict(
            "VM ownership changed during the guest request, retry the request".into(),
        )),
    }
}

/// Meters a command's wall-clock time however the request ends, including a
/// client that stops listening to a stream.
struct ExecMeter {
    state: AppState,
    identity: ApiIdentity,
    vm_id: Uuid,
    started: Instant,
}

impl Drop for ExecMeter {
    fn drop(&mut self) {
        usage::meter_exec(
            &self.state,
            &self.identity.api_key_id,
            &self.identity.tenant,
            self.vm_id,
            self.started.elapsed().as_millis() as u64,
        );
    }
}

fn wants_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("text/event-stream"))
}

pub(crate) async fn exec_vm(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(vm_id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<ExecRequest>,
) -> Result<Response, ApiError> {
    let (mut spec, timeout, stream) = request.into_spec()?;
    let stream = stream || wants_event_stream(&headers);
    if stream && spec.background {
        return Err(bad_request("a background command cannot be streamed").into());
    }
    // A buffered response must arrive inside the API request deadline. A
    // stream is bounded by its own timeout instead, and a background request
    // waits only for the command to start.
    if !stream
        && !spec.background
        && timeout.as_millis() as u64 > state.config.api_request_timeout_ms
    {
        return Err(bad_request(format!(
            "timeout_ms must not exceed the {} ms API request deadline unless the output \
             is streamed (Accept: text/event-stream)",
            state.config.api_request_timeout_ms
        ))
        .into());
    }
    let vm = running_local_vm(&state, vm_id, &identity).await?;
    spec.env = crate::vm_env::merge(crate::vm_env::of_vm(&state, &vm).await?, &spec.env);

    let started = Instant::now();
    let (events, first) = loop {
        let session = match AgentSession::open(&state, &vm, spec.to_open()).await {
            Ok(session) => session,
            Err(error) => {
                audit_exec(&state, &identity, vm_id, Err(&error));
                return Err(error.into());
            }
        };
        let mut events = spawn_exec(session, &spec, timeout);
        match events.recv().await {
            // An agent from before tracked commands refused the request
            // without starting anything: start it the way that agent can,
            // untracked.
            Some(ExecEvent::TrackingUnsupported) if spec.exec_id.is_some() => {
                spec.exec_id = None;
            }
            first => break (events, first),
        }
    };
    let meter = ExecMeter {
        state: state.clone(),
        identity: identity.clone(),
        vm_id,
        started,
    };
    let (mut events, first) = crate::recordings::tee_exec(&state, &vm, &spec, first, events);
    // Report a command that could not start as an HTTP error, in both modes,
    // instead of a 200 that carries the failure.
    match &first {
        Some(ExecEvent::Failed(error)) => audit_exec(&state, &identity, vm_id, Err(error)),
        _ => audit_exec(&state, &identity, vm_id, Ok(())),
    }
    state.metrics.inc_exec_total();
    let first = match first {
        Some(ExecEvent::Failed(error)) => return Err(error.into()),
        Some(ExecEvent::TrackingUnsupported) => return Err(no_reply().into()),
        Some(event) => event,
        None => return Err(no_reply().into()),
    };

    if stream {
        return Ok(exec_event_stream(first, events, meter).into_response());
    }
    let mut response = ExecResponse {
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: 0,
        pid: None,
        timed_out: false,
        exec_id: None,
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut next = Some(first);
    while let Some(event) = next {
        match event {
            ExecEvent::Started { pid } => {
                response.pid = Some(pid);
                response.exec_id.clone_from(&spec.exec_id);
            }
            ExecEvent::Stdout(bytes) => {
                response.stdout_truncated |= append_bounded(&mut stdout, &bytes);
            }
            ExecEvent::Stderr(bytes) => {
                response.stderr_truncated |= append_bounded(&mut stderr, &bytes);
            }
            ExecEvent::Exited { exit_code, .. } => response.exit_code = Some(exit_code),
            ExecEvent::TimedOut { .. } => response.timed_out = true,
            ExecEvent::Failed(error) => return Err(error.into()),
            ExecEvent::TrackingUnsupported => return Err(no_reply().into()),
        }
        next = events.recv().await;
    }
    response.duration_ms = started.elapsed().as_millis() as u64;
    response.stdout = String::from_utf8_lossy(&stdout).into_owned();
    response.stderr = String::from_utf8_lossy(&stderr).into_owned();
    Ok(Json(response).into_response())
}

/// Append up to the output limit. Returns whether anything was dropped.
fn append_bounded(buffer: &mut Vec<u8>, bytes: &[u8]) -> bool {
    let room = EXEC_OUTPUT_LIMIT.saturating_sub(buffer.len());
    buffer.extend_from_slice(&bytes[..bytes.len().min(room)]);
    bytes.len() > room
}

fn audit_exec(
    state: &AppState,
    identity: &ApiIdentity,
    vm_id: Uuid,
    result: Result<(), &OrchError>,
) {
    let (outcome, detail) = match result {
        Ok(()) => (audit_outcome::OK, None),
        Err(error) => (
            audit_outcome::ERROR,
            Some(crate::api::public_operation_error(error)),
        ),
    };
    audit::record(
        state,
        identity,
        audit_action::EXEC,
        Some(vm_id),
        outcome,
        detail,
    );
}

struct ExecStreamState {
    first: Option<ExecEvent>,
    events: mpsc::Receiver<ExecEvent>,
    stdout: Utf8Chunks,
    stderr: Utf8Chunks,
    /// Events ready to send. The last one of a command is queued behind any
    /// text its decoders were still holding.
    ready: VecDeque<Event>,
    done: bool,
    _meter: ExecMeter,
}

fn sse(name: &'static str, data: serde_json::Value) -> Event {
    Event::default().event(name).data(data.to_string())
}

fn sse_text(name: &'static str, text: String) -> Option<Event> {
    (!text.is_empty()).then(|| sse(name, serde_json::json!({ "data": text })))
}

impl ExecStreamState {
    fn finish(&mut self, last: Event) {
        let stdout = self.stdout.finish();
        let stderr = self.stderr.finish();
        self.ready.extend(sse_text("stdout", stdout));
        self.ready.extend(sse_text("stderr", stderr));
        self.ready.push_back(last);
        self.done = true;
    }

    fn accept(&mut self, event: ExecEvent) {
        match event {
            ExecEvent::Started { pid } => {
                self.ready
                    .push_back(sse("start", serde_json::json!({ "pid": pid })));
            }
            ExecEvent::Stdout(bytes) => {
                let text = self.stdout.push(&bytes);
                self.ready.extend(sse_text("stdout", text));
            }
            ExecEvent::Stderr(bytes) => {
                let text = self.stderr.push(&bytes);
                self.ready.extend(sse_text("stderr", text));
            }
            ExecEvent::Exited {
                exit_code,
                duration_ms,
            } => self.finish(sse(
                "exit",
                serde_json::json!({
                    "exit_code": exit_code,
                    "timed_out": false,
                    "duration_ms": duration_ms,
                }),
            )),
            ExecEvent::TimedOut { duration_ms } => self.finish(sse(
                "exit",
                serde_json::json!({
                    "exit_code": null,
                    "timed_out": true,
                    "duration_ms": duration_ms,
                }),
            )),
            ExecEvent::TrackingUnsupported => self.accept(ExecEvent::Failed(no_reply())),
            ExecEvent::Failed(error) => {
                tracing::warn!(%error, "streamed exec failed");
                self.finish(sse(
                    "error",
                    serde_json::json!({ "error": crate::api::public_operation_error(&error) }),
                ));
            }
        }
    }
}

/// Server-sent events for one command: `start`, any number of `stdout` and
/// `stderr`, then exactly one of `exit` and `error`.
fn exec_event_stream(
    first: ExecEvent,
    events: mpsc::Receiver<ExecEvent>,
    meter: ExecMeter,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let state = ExecStreamState {
        first: Some(first),
        events,
        stdout: Utf8Chunks::default(),
        stderr: Utf8Chunks::default(),
        ready: VecDeque::new(),
        done: false,
        _meter: meter,
    };
    let stream = futures_util::stream::unfold(state, |mut state| async move {
        loop {
            if let Some(event) = state.ready.pop_front() {
                return Some((Ok(event), state));
            }
            if state.done {
                return None;
            }
            let event = match state.first.take() {
                Some(event) => event,
                None => state.events.recv().await?,
            };
            state.accept(event);
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

/// One entry of a listing, or the answer to a stat.
#[derive(Debug, Serialize)]
pub(crate) struct FileEntry {
    /// The entry's name within its directory. Empty for a stat.
    name: String,
    #[serde(rename = "type")]
    kind: &'static str,
    size: u64,
    /// Permission bits in octal, such as `"0644"`.
    mode: String,
    uid: u32,
    gid: u32,
    modified_at: Option<Timestamp>,
}

impl From<DirEntry> for FileEntry {
    fn from(entry: DirEntry) -> Self {
        Self {
            name: String::from_utf8_lossy(&entry.name).into_owned(),
            kind: entry.kind.as_str(),
            size: entry.size,
            mode: format!("{:04o}", entry.mode & 0o7777),
            uid: entry.uid,
            gid: entry.gid,
            modified_at: Timestamp::from_timestamp(entry.mtime_secs, 0),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadQuery {
    path: String,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    length: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WriteQuery {
    path: String,
    #[serde(default)]
    mode: Option<String>,
    /// Create missing parent directories.
    #[serde(default)]
    parents: bool,
    #[serde(default)]
    uid: Option<u32>,
    #[serde(default)]
    gid: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemoveQuery {
    path: String,
    #[serde(default)]
    recursive: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PathQuery {
    path: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MkdirRequest {
    path: String,
    #[serde(default)]
    parents: bool,
    #[serde(default)]
    mode: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MoveRequest {
    from: String,
    to: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct WriteResponse {
    path: String,
    bytes_written: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct ListResponse {
    path: String,
    entries: Vec<FileEntry>,
}

fn audit_file(
    state: &AppState,
    identity: &ApiIdentity,
    vm_id: Uuid,
    action: &str,
    path: &str,
    result: Result<(), &OrchError>,
) {
    let outcome = if result.is_ok() {
        audit_outcome::OK
    } else {
        audit_outcome::ERROR
    };
    audit::record(
        state,
        identity,
        action,
        Some(vm_id),
        outcome,
        Some(path.chars().take(512).collect()),
    );
}

/// `GET /v1/vms/{id}/files?path=`: the file's bytes, optionally a range.
pub(crate) async fn read_file(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(vm_id): Path<Uuid>,
    Query(query): Query<ReadQuery>,
) -> Result<Response, ApiError> {
    validate_guest_path(&query.path, "path")?;
    let vm = running_local_vm(&state, vm_id, &identity).await?;
    let mut open = SessionOpen::new(SessionOp::ReadFile).text(FIELD_PATH, &query.path);
    if let Some(offset) = query.offset {
        open = open.u64(FIELD_OFFSET, offset);
    }
    if let Some(length) = query.length {
        if length == 0 {
            return Err(bad_request("length must be greater than zero").into());
        }
        open = open.u64(FIELD_LENGTH, length);
    }
    let mut session = AgentSession::open(&state, &vm, open).await?;
    // The first frame decides the status: nothing has been sent yet, so a
    // missing file is still a 404 and not a truncated 200.
    let first = match session.recv_within(SESSION_IDLE_TIMEOUT).await {
        Ok(Some((FRAME_ERROR, payload))) => Err(guest_error(&payload)),
        Ok(Some(frame)) => Ok(frame),
        Ok(None) => Err(no_reply()),
        Err(error) => Err(error),
    };
    let first = match first {
        Ok(frame) => Ok(frame),
        Err(error) => Err(session.reader.explain(error).await),
    };
    audit_file(
        &state,
        &identity,
        vm_id,
        audit_action::READ_FILE,
        &query.path,
        first.as_ref().map(|_| ()),
    );
    let first = first?;
    let body = futures_util::stream::unfold(
        (session, Some(first), false),
        |(mut session, pending, done)| async move {
            if done {
                return None;
            }
            let frame = match pending {
                Some(frame) => Ok(Some(frame)),
                None => session.recv_within(SESSION_IDLE_TIMEOUT).await,
            };
            // A failure after the first byte can only be reported by cutting
            // the response short, which the client sees as a failed transfer.
            let broken = |what: &str| std::io::Error::other(what.to_string());
            match frame {
                Ok(Some((FRAME_OUT, payload))) => {
                    Some((Ok(Bytes::from(payload)), (session, None, false)))
                }
                Ok(Some((FRAME_OK, _))) => None,
                Ok(Some((FRAME_ERROR, _))) => {
                    Some((Err(broken("guest read failed")), (session, None, true)))
                }
                Ok(Some(_)) => Some((Ok(Bytes::new()), (session, None, false))),
                Ok(None) | Err(_) => Some((
                    Err(broken("guest stream ended early")),
                    (session, None, true),
                )),
            }
        },
    );
    let mut response = Response::new(Body::from_stream(body));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    Ok(response)
}

/// `PUT /v1/vms/{id}/files?path=`: replace the file with the request body.
pub(crate) async fn write_file(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(vm_id): Path<Uuid>,
    Query(query): Query<WriteQuery>,
    body: Body,
) -> Result<Json<WriteResponse>, ApiError> {
    validate_guest_path(&query.path, "path")?;
    let mode = query.mode.as_deref().map(parse_mode).transpose()?;
    let vm = running_local_vm(&state, vm_id, &identity).await?;
    let result = write_file_body(&state, &vm, &query, mode, body).await;
    if let Ok(bytes) = &result {
        crate::recordings::file_operation(
            &state,
            &vm,
            "write",
            serde_json::json!({ "path": query.path, "bytes": bytes, "mode": query.mode }),
        );
    }
    audit_file(
        &state,
        &identity,
        vm_id,
        audit_action::WRITE_FILE,
        &query.path,
        result.as_ref().map(|_| ()),
    );
    Ok(Json(WriteResponse {
        path: query.path,
        bytes_written: result?,
    }))
}

async fn write_file_body(
    state: &AppState,
    vm: &VmRecord,
    query: &WriteQuery,
    mode: Option<u32>,
    body: Body,
) -> Result<u64, OrchError> {
    let mut open = SessionOpen::new(SessionOp::WriteFile).text(FIELD_PATH, &query.path);
    if query.parents {
        open = open.u32(FIELD_FLAGS, FLAG_PARENTS);
    }
    if let Some(mode) = mode {
        open = open.u32(FIELD_MODE, mode);
    }
    if let Some(uid) = query.uid {
        open = open.u32(FIELD_UID, uid);
    }
    if let Some(gid) = query.gid {
        open = open.u32(FIELD_GID, gid);
    }
    let limit = state.agent_limits.file_max_bytes;
    let mut session = AgentSession::open(state, vm, open).await?;
    let mut chunks = body.into_data_stream();
    let mut sent = 0u64;
    // If the agent refuses the file it answers and stops reading; the answer
    // is what the caller needs, so a failed send falls through to read it.
    let mut agent_listening = true;
    loop {
        // The request deadline abandons only the response, so a client that
        // stops sending must be given up on here.
        let chunk = match tokio::time::timeout(SESSION_IDLE_TIMEOUT, chunks.next()).await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(_) => return Err(bad_request("the request body stalled")),
        };
        let chunk =
            chunk.map_err(|_| bad_request("the request body ended before it was complete"))?;
        sent += chunk.len() as u64;
        if sent > limit {
            // Dropping the session makes the agent discard what it holds.
            return Err(OrchError::Unprocessable(format!(
                "the file is larger than the {limit} byte upload limit"
            )));
        }
        if !agent_listening {
            continue;
        }
        match tokio::time::timeout(SESSION_IDLE_TIMEOUT, session.send_data(&chunk)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => agent_listening = false,
            Err(_) => {
                return Err(OrchError::Overloaded {
                    message: "the guest stopped accepting the upload".into(),
                    retry_after_secs: 5,
                })
            }
        }
    }
    if agent_listening {
        let _ = session.writer.send(FRAME_END, &[]).await;
    }
    let (written, _) = session.finish(0).await?;
    Ok(written)
}

/// `DELETE /v1/vms/{id}/files?path=`.
pub(crate) async fn remove_file(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(vm_id): Path<Uuid>,
    Query(query): Query<RemoveQuery>,
) -> Result<StatusCode, ApiError> {
    validate_guest_path(&query.path, "path")?;
    let vm = running_local_vm(&state, vm_id, &identity).await?;
    let mut open = SessionOpen::new(SessionOp::Remove).text(FIELD_PATH, &query.path);
    if query.recursive {
        open = open.u32(FIELD_FLAGS, FLAG_RECURSIVE);
    }
    let result = simple_op(&state, &vm, open).await;
    if result.is_ok() {
        crate::recordings::file_operation(
            &state,
            &vm,
            "remove",
            serde_json::json!({ "path": query.path, "recursive": query.recursive }),
        );
    }
    audit_file(
        &state,
        &identity,
        vm_id,
        audit_action::DELETE_FILE,
        &query.path,
        result.as_ref().map(|_| ()),
    );
    result?;
    Ok(StatusCode::NO_CONTENT)
}

async fn simple_op(state: &AppState, vm: &VmRecord, open: SessionOpen) -> Result<(), OrchError> {
    let mut session = AgentSession::open(state, vm, open).await?;
    session.finish(0).await.map(|_| ())
}

fn decode_entries(bytes: &[u8]) -> Result<Vec<FileEntry>, OrchError> {
    let mut decoder = DirEntryDecoder::default();
    let entries = decoder.push(bytes);
    if !decoder.is_complete() {
        return Err(OrchError::Vmm(
            "guest agent sent a truncated directory entry".into(),
        ));
    }
    Ok(entries.into_iter().map(FileEntry::from).collect())
}

/// `GET /v1/vms/{id}/files/list?path=`: the entries of a directory.
pub(crate) async fn list_files(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(vm_id): Path<Uuid>,
    Query(query): Query<PathQuery>,
) -> Result<Json<ListResponse>, ApiError> {
    validate_guest_path(&query.path, "path")?;
    let vm = running_local_vm(&state, vm_id, &identity).await?;
    let open = SessionOpen::new(SessionOp::ListDir).text(FIELD_PATH, &query.path);
    let mut session = AgentSession::open(&state, &vm, open).await?;
    let (_, bytes) = session.finish(LISTING_LIMIT).await?;
    let mut entries = decode_entries(&bytes)?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Json(ListResponse {
        path: query.path,
        entries,
    }))
}

/// `GET /v1/vms/{id}/files/stat?path=`: one path's type, size and mode.
pub(crate) async fn stat_file(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(vm_id): Path<Uuid>,
    Query(query): Query<PathQuery>,
) -> Result<Json<FileEntry>, ApiError> {
    validate_guest_path(&query.path, "path")?;
    let vm = running_local_vm(&state, vm_id, &identity).await?;
    let open = SessionOpen::new(SessionOp::Stat).text(FIELD_PATH, &query.path);
    let mut session = AgentSession::open(&state, &vm, open).await?;
    let (_, bytes) = session.finish(4096).await?;
    let entry = decode_entries(&bytes)?
        .into_iter()
        .next()
        .ok_or_else(|| OrchError::Vmm("guest agent sent an empty stat reply".into()))?;
    Ok(Json(entry))
}

/// `POST /v1/vms/{id}/files/mkdir`.
pub(crate) async fn make_dir(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(vm_id): Path<Uuid>,
    Json(request): Json<MkdirRequest>,
) -> Result<StatusCode, ApiError> {
    validate_guest_path(&request.path, "path")?;
    let mode = request.mode.as_deref().map(parse_mode).transpose()?;
    let vm = running_local_vm(&state, vm_id, &identity).await?;
    let mut open = SessionOpen::new(SessionOp::MakeDir).text(FIELD_PATH, &request.path);
    if request.parents {
        open = open.u32(FIELD_FLAGS, FLAG_PARENTS);
    }
    if let Some(mode) = mode {
        open = open.u32(FIELD_MODE, mode);
    }
    let result = simple_op(&state, &vm, open).await;
    if result.is_ok() {
        crate::recordings::file_operation(
            &state,
            &vm,
            "mkdir",
            serde_json::json!({ "path": request.path, "mode": request.mode }),
        );
    }
    audit_file(
        &state,
        &identity,
        vm_id,
        audit_action::WRITE_FILE,
        &request.path,
        result.as_ref().map(|_| ()),
    );
    result?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/vms/{id}/files/move`: rename within the guest.
pub(crate) async fn move_file(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(vm_id): Path<Uuid>,
    Json(request): Json<MoveRequest>,
) -> Result<StatusCode, ApiError> {
    validate_guest_path(&request.from, "from")?;
    validate_guest_path(&request.to, "to")?;
    let vm = running_local_vm(&state, vm_id, &identity).await?;
    let open = SessionOpen::new(SessionOp::Rename)
        .text(FIELD_PATH, &request.from)
        .text(FIELD_PATH2, &request.to);
    let result = simple_op(&state, &vm, open).await;
    if result.is_ok() {
        crate::recordings::file_operation(
            &state,
            &vm,
            "move",
            serde_json::json!({ "path": request.to, "from": request.from }),
        );
    }
    audit_file(
        &state,
        &identity,
        vm_id,
        audit_action::WRITE_FILE,
        &request.to,
        result.as_ref().map(|_| ()),
    );
    result?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{request_json, response_json, test_runtime, test_state_with_audit};
    use crate::api::StoreWrite;
    use axum::body::to_bytes;
    use axum::http::Request;
    use std::collections::HashMap;
    use std::io::Read;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use tarit_proto::agent::{
        read_session_frame, write_session_frame, SessionError, FIELD_COMMAND, FIELD_ERR_OFFSET,
        FIELD_EXEC_ID, FIELD_SIGNAL, FRAME_DATA, FRAME_ERR, FRAME_EXIT, FRAME_OPEN, FRAME_RECORD,
        FRAME_STARTED, RECORD_COMMAND, RECORD_ENDED_MS, RECORD_EXIT_CODE, RECORD_ID, RECORD_PID,
        RECORD_STARTED_MS, RECORD_STATE, RECORD_STDERR_END, RECORD_STDOUT_END,
    };
    use tower::ServiceExt;

    const ENOENT: u32 = 2;
    const ESRCH: u32 = 3;
    const ENOSYS: u32 = 38;

    fn u64_field(fields: &HashMap<u8, Vec<Vec<u8>>>, tag: u8) -> Option<u64> {
        fields
            .get(&tag)
            .map(|values| u64::from_be_bytes(values[0].as_slice().try_into().unwrap()))
    }

    /// A `RECORD` payload the way the agent encodes one.
    fn exec_record(id: &str, started_ms: u64, exit_code: Option<i32>, out: &[u8]) -> Vec<u8> {
        let mut record = Vec::new();
        let mut field = |tag: u8, value: &[u8]| {
            record.push(tag);
            record.extend_from_slice(&(value.len() as u32).to_be_bytes());
            record.extend_from_slice(value);
        };
        field(RECORD_ID, id.as_bytes());
        field(RECORD_PID, &7u32.to_be_bytes());
        field(RECORD_STATE, &u32::from(exit_code.is_some()).to_be_bytes());
        if let Some(code) = exit_code {
            field(RECORD_EXIT_CODE, &code.to_be_bytes());
            field(RECORD_ENDED_MS, &(started_ms + 1).to_be_bytes());
        }
        field(RECORD_STARTED_MS, &started_ms.to_be_bytes());
        field(RECORD_STDOUT_END, &(out.len() as u64).to_be_bytes());
        field(RECORD_STDERR_END, &4u64.to_be_bytes());
        field(RECORD_COMMAND, b"make");
        record
    }

    /// The fields of an `OPEN` payload, by tag.
    fn open_fields(payload: &[u8]) -> (u8, HashMap<u8, Vec<Vec<u8>>>) {
        let mut fields: HashMap<u8, Vec<Vec<u8>>> = HashMap::new();
        let mut rest = &payload[1..];
        while !rest.is_empty() {
            let len = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
            fields
                .entry(rest[0])
                .or_default()
                .push(rest[5..5 + len].to_vec());
            rest = &rest[5 + len..];
        }
        (payload[0], fields)
    }

    fn text_field(fields: &HashMap<u8, Vec<Vec<u8>>>, tag: u8) -> String {
        fields
            .get(&tag)
            .map(|values| String::from_utf8_lossy(&values[0]).into_owned())
            .unwrap_or_default()
    }

    fn dir_record(kind: u8, mode: u32, size: u64, name: &str) -> Vec<u8> {
        let mut record = vec![kind];
        record.extend_from_slice(&mode.to_be_bytes());
        record.extend_from_slice(&0u32.to_be_bytes());
        record.extend_from_slice(&0u32.to_be_bytes());
        record.extend_from_slice(&size.to_be_bytes());
        record.extend_from_slice(&1_700_000_000i64.to_be_bytes());
        record.extend_from_slice(&(name.len() as u16).to_be_bytes());
        record.extend_from_slice(name.as_bytes());
        record
    }

    /// A file whose presence makes the fake agent answer a command listing
    /// with more than a real agent keeps.
    const OVERSIZED_LISTING: &str = "/fake-agent/oversized-listing";

    /// Plays the guest agent on one session, the way `vmm-agent.c` answers.
    fn serve_session(mut stream: UnixStream, files: Arc<Mutex<HashMap<String, Vec<u8>>>>) {
        let (kind, payload) = read_session_frame(&mut stream).unwrap();
        assert_eq!(kind, FRAME_OPEN);
        let (op, fields) = open_fields(&payload);
        let path = text_field(&fields, FIELD_PATH);
        let mut send = |kind: u8, payload: &[u8]| {
            // The host may hang up first, as it does after a timeout.
            let _ = write_session_frame(&mut stream, kind, payload);
        };
        if op == SessionOp::Exec as u8 {
            let command = text_field(&fields, FIELD_COMMAND);
            if command == "cd /nope" {
                send(
                    FRAME_ERROR,
                    &SessionError::encode(ENOENT, "chdir /nope: No such file or directory"),
                );
                return;
            }
            send(FRAME_STARTED, &7u32.to_be_bytes());
            if command == "daemon" || command == "old-agent" {
                // A background command: the agent reports the pid and ends
                // the session.
                return;
            }
            if command == "sleep" {
                std::thread::sleep(Duration::from_secs(5));
                return;
            }
            let said = "hello wörld".as_bytes();
            // Split inside the two-byte character.
            let cut = said.iter().position(|&b| b == 0xc3).unwrap() + 1;
            send(FRAME_OUT, &said[..cut]);
            send(FRAME_OUT, &said[cut..]);
            send(FRAME_ERR, command.as_bytes());
            send(FRAME_EXIT, &3i32.to_be_bytes());
        } else if op == SessionOp::WriteFile as u8 {
            let mut content = Vec::new();
            loop {
                let (kind, payload) = read_session_frame(&mut stream).unwrap();
                match kind {
                    FRAME_DATA => content.extend_from_slice(&payload),
                    _ => break,
                }
            }
            let written = content.len() as u64;
            files.lock().unwrap().insert(path, content);
            let _ = write_session_frame(&mut stream, FRAME_OK, &written.to_be_bytes());
        } else if op == SessionOp::ReadFile as u8 {
            let content = files.lock().unwrap().get(&path).cloned();
            match content {
                Some(content) => {
                    for chunk in content.chunks(64 * 1024) {
                        send(FRAME_OUT, chunk);
                    }
                    send(FRAME_OK, &(content.len() as u64).to_be_bytes());
                }
                None => send(
                    FRAME_ERROR,
                    &SessionError::encode(ENOENT, "open: No such file or directory"),
                ),
            }
        } else if op == SessionOp::ExecStart as u8 {
            if text_field(&fields, FIELD_COMMAND) == "old-agent" {
                // An agent from before tracked commands.
                send(
                    FRAME_ERROR,
                    &SessionError::encode(ENOSYS, "unknown session operation"),
                );
                return;
            }
            assert_eq!(text_field(&fields, FIELD_EXEC_ID).len(), 32);
            send(FRAME_STARTED, &7u32.to_be_bytes());
            send(FRAME_OK, &0u64.to_be_bytes());
        } else if op == SessionOp::ExecInfo as u8 {
            let listing = files.lock().unwrap().get(OVERSIZED_LISTING).cloned();
            match text_field(&fields, FIELD_EXEC_ID).as_str() {
                "" if listing.is_some() => {
                    // A guest that answers a listing with far more than the
                    // agent keeps: each record fits in one frame.
                    let mut record = exec_record("big", 1_000, None, b"");
                    record.extend_from_slice(&[RECORD_COMMAND, 0, 0xf, 0xff, 0]);
                    record.resize(record.len() + 0xfff00, b'x');
                    for _ in 0..64 {
                        send(FRAME_RECORD, &record);
                    }
                    send(FRAME_OK, &64u64.to_be_bytes());
                }
                "" => {
                    send(FRAME_RECORD, &exec_record("b", 2_000, None, b""));
                    send(FRAME_RECORD, &exec_record("a", 1_000, Some(0), b""));
                    send(FRAME_OK, &2u64.to_be_bytes());
                }
                "missing" => send(
                    FRAME_ERROR,
                    &SessionError::encode(ENOENT, "no such command"),
                ),
                id => {
                    send(
                        FRAME_RECORD,
                        &exec_record(id, 1_000, Some(3), b"hello world"),
                    );
                    send(FRAME_OK, &1u64.to_be_bytes());
                }
            }
        } else if op == SessionOp::ExecRead as u8 {
            let out = b"hello world";
            let id = text_field(&fields, FIELD_EXEC_ID);
            send(FRAME_RECORD, &exec_record(&id, 1_000, Some(3), out));
            let from = u64_field(&fields, FIELD_OFFSET).unwrap() as usize;
            let err_from = u64_field(&fields, FIELD_ERR_OFFSET).unwrap() as usize;
            if from < out.len() {
                send(FRAME_OUT, &out[from..]);
            }
            if err_from < 4 {
                send(FRAME_ERR, &b"warn"[err_from..]);
            }
            send(FRAME_OK, &0u64.to_be_bytes());
        } else if op == SessionOp::ExecSignal as u8 {
            let signal = fields.get(&FIELD_SIGNAL).unwrap()[0].clone();
            match text_field(&fields, FIELD_EXEC_ID).as_str() {
                "done" => send(
                    FRAME_ERROR,
                    &SessionError::encode(ESRCH, "the command has already ended"),
                ),
                "term" => {
                    assert_eq!(signal, 15u32.to_be_bytes());
                    send(FRAME_OK, &0u64.to_be_bytes());
                }
                _ => {
                    assert_eq!(signal, 9u32.to_be_bytes());
                    send(FRAME_OK, &0u64.to_be_bytes());
                }
            }
        } else if op == SessionOp::ListDir as u8 {
            let mut records = dir_record(b'f', 0o100644, 3, "b.txt");
            records.extend(dir_record(b'd', 0o40755, 4096, "a"));
            send(FRAME_OUT, &records);
            send(FRAME_OK, &2u64.to_be_bytes());
        } else if op == SessionOp::Stat as u8 {
            send(FRAME_OUT, &dir_record(b'l', 0o120777, 9, ""));
            send(FRAME_OK, &1u64.to_be_bytes());
        } else if op == SessionOp::Remove as u8 {
            files.lock().unwrap().remove(&path);
            send(FRAME_OK, &0u64.to_be_bytes());
        } else {
            send(FRAME_OK, &0u64.to_be_bytes());
        }
    }

    /// A VM owned by tenant A whose VMM control socket relays every
    /// `AttachAgent` to [`serve_session`]. Returns the VM id and how many
    /// sessions the socket has served.
    fn vm_with_fake_agent(
        state: &AppState,
    ) -> (Uuid, PathBuf, Arc<std::sync::atomic::AtomicUsize>) {
        let id = Uuid::new_v4();
        let request: tarit_types::CreateVmRequest =
            serde_json::from_value(serde_json::json!({})).unwrap();
        state
            .supervisor
            .seed_warm_process_for_test(
                id,
                crate::supervisor::VmSpawnConfig::from_defaults(&state.config, &request),
                std::process::Command::new("sleep").arg("30"),
            )
            .unwrap();
        let socket = PathBuf::from(format!("warm-test-{id}.sock"));
        let listener = UnixListener::bind(&socket).unwrap();
        let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&served);
        let files = Arc::new(Mutex::new(HashMap::new()));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut length = [0; 4];
                stream.read_exact(&mut length).unwrap();
                let mut body = vec![0; u32::from_be_bytes(length) as usize];
                stream.read_exact(&mut body).unwrap();
                let request: tarit_vmm_client::ApiRequest = serde_json::from_slice(&body).unwrap();
                assert!(matches!(request, tarit_vmm_client::ApiRequest::AttachAgent));
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let files = Arc::clone(&files);
                std::thread::spawn(move || serve_session(stream, files));
            }
        });
        (id, socket, served)
    }

    /// Run `test` against a router with one running VM owned by tenant A.
    fn with_vm<F, Fut>(test: F)
    where
        F: FnOnce(axum::Router, Uuid, Arc<std::sync::atomic::AtomicUsize>) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        with_vm_state(|_, app, id, served| test(app, id, served));
    }

    fn with_vm_state<F, Fut>(test: F)
    where
        F: FnOnce(AppState, axum::Router, Uuid, Arc<std::sync::atomic::AtomicUsize>) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let (mut state, mut writes) = test_state_with_audit();
        state.config.warm_pool.enabled = true;
        let (id, socket, served) = vm_with_fake_agent(&state);
        test_runtime().block_on(async {
            tokio::spawn(async move {
                while let Some(write) = writes.recv().await {
                    if let StoreWrite::VmDurable(_, completion) = write {
                        let _ = completion.send(Ok(()));
                    }
                }
            });
            let app = crate::api::router(state.clone());
            let created = request_json(
                app.clone(),
                "POST",
                "/v1/vms",
                "tenant-a-key",
                serde_json::json!({}),
            )
            .await;
            assert_eq!(created.status(), StatusCode::CREATED);
            assert_eq!(response_json(created).await["id"], id.to_string());
            test(state, app, id, served).await;
        });
        std::fs::remove_file(socket).unwrap();
    }

    /// A hibernation holds the VM's activation gate until it has ended.
    /// Requests that make the VM run queue behind it, whatever its lifecycle
    /// says meanwhile, and are not told to come back later.
    #[test]
    fn a_request_that_wakes_a_vm_waits_out_its_hibernation() {
        with_vm_state(|state, app, id, served| async move {
            let running = ops::get_local(&state, id).unwrap();
            let gate = ops::activation_gate(&state, id).unwrap().lock_owned().await;
            let mut hibernated = running.clone();
            hibernated.status = VmStatus::Hibernated;
            state.lifecycle.lock().unwrap().insert(
                id,
                crate::api::LifecycleState::Hibernating {
                    record: hibernated,
                    stopped_at: None,
                },
            );
            let send = |path: String, body: serde_json::Value| {
                let app = app.clone();
                tokio::spawn(
                    async move { request_json(app, "POST", &path, "tenant-a-key", body).await },
                )
            };
            let exec = send(
                format!("/v1/vms/{id}/exec"),
                serde_json::json!({ "command": "daemon", "background": true }),
            );
            let resume = send(format!("/v1/vms/{id}/resume"), serde_json::json!({}));
            // Another tenant is refused at once and does not join the queue.
            let foreign = request_json(
                app.clone(),
                "POST",
                &format!("/v1/vms/{id}/exec"),
                "tenant-b-key",
                serde_json::json!({ "command": "daemon", "background": true }),
            )
            .await;
            assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!exec.is_finished() && !resume.is_finished());
            assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 0);

            // This one ends without stopping the VM.
            state
                .lifecycle
                .lock()
                .unwrap()
                .insert(id, crate::api::LifecycleState::Running { record: running });
            drop(gate);
            assert_eq!(exec.await.unwrap().status(), StatusCode::OK);
            assert_eq!(resume.await.unwrap().status(), StatusCode::OK);
            assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 1);
        });
    }

    async fn send_raw(
        app: axum::Router,
        method: &str,
        uri: &str,
        key: &str,
        accept: Option<&str>,
        body: Body,
    ) -> Response {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("X-API-Key", key)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(accept) = accept {
            request = request.header(header::ACCEPT, accept);
        }
        app.oneshot(request.body(body).unwrap()).await.unwrap()
    }

    async fn body_bytes(response: Response) -> Vec<u8> {
        to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec()
    }

    #[test]
    fn exec_returns_output_and_exit_code_and_maps_start_failures() {
        with_vm(|app, id, served| async move {
            let uri = format!("/v1/vms/{id}/exec");
            let done = request_json(
                app.clone(),
                "POST",
                &uri,
                "tenant-a-key",
                serde_json::json!({
                    "command": "make test", "env": {"CI": "1"}, "cwd": "/work", "timeout_ms": 2000,
                }),
            )
            .await;
            assert_eq!(done.status(), StatusCode::OK);
            let body = response_json(done).await;
            assert_eq!(body["stdout"], "hello wörld");
            assert_eq!(body["stderr"], "make test");
            assert_eq!(body["exit_code"], 3);
            assert_eq!(body["pid"], 7);
            assert_eq!(body["timed_out"], false);
            assert_eq!(body["stdout_truncated"], false);

            // A command that cannot start is an HTTP error, not a 200.
            let failed = request_json(
                app.clone(),
                "POST",
                &uri,
                "tenant-a-key",
                serde_json::json!({ "command": "cd /nope", "timeout_ms": 2000 }),
            )
            .await;
            assert_eq!(failed.status(), StatusCode::NOT_FOUND);
            assert!(response_json(failed).await["error"]
                .as_str()
                .unwrap()
                .contains("chdir /nope"));

            // Running out of time is a result: the caller keeps the output.
            let slow = request_json(
                app.clone(),
                "POST",
                &uri,
                "tenant-a-key",
                serde_json::json!({ "command": "sleep", "timeout_ms": 50 }),
            )
            .await;
            assert_eq!(slow.status(), StatusCode::OK);
            let body = response_json(slow).await;
            assert_eq!(body["timed_out"], true);
            assert_eq!(body["exit_code"], serde_json::Value::Null);
            assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 3);

            // Rejected before any session is opened.
            for bad in [
                serde_json::json!({}),
                serde_json::json!({ "command": "a", "cwd": "relative" }),
                serde_json::json!({ "command": "a", "timeout_ms": 3_600_000 }),
            ] {
                let response = request_json(app.clone(), "POST", &uri, "tenant-a-key", bad).await;
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            }
            // A buffered result must fit the API request deadline (5 s in
            // this configuration); the default 30 s timeout does not.
            let too_long = request_json(
                app.clone(),
                "POST",
                &uri,
                "tenant-a-key",
                serde_json::json!({ "command": "a" }),
            )
            .await;
            assert_eq!(too_long.status(), StatusCode::BAD_REQUEST);
            assert!(response_json(too_long).await["error"]
                .as_str()
                .unwrap()
                .contains("text/event-stream"));
            let foreign = request_json(
                app.clone(),
                "POST",
                &uri,
                "tenant-b-key",
                serde_json::json!({ "command": "id", "timeout_ms": 2000 }),
            )
            .await;
            assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
            assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 3);
        });
    }

    /// A hibernated VM wakes from its hibernation snapshot, so an exec or file
    /// request wakes it only for its own tenant. An admin of another tenant is
    /// refused and the VM is left hibernated.
    #[test]
    fn exec_and_files_wake_a_hibernated_vm_only_for_its_own_tenant() {
        let (state, _writes) = test_state_with_audit();
        let id = Uuid::new_v4();
        crate::api::tests::insert_vm(&state, id, "tenant-a", VmStatus::Hibernated);
        let app = crate::api::router(state.clone());
        test_runtime().block_on(async {
            for key in ["tenant-b-key", "admin-key"] {
                let exec = request_json(
                    app.clone(),
                    "POST",
                    &format!("/v1/vms/{id}/exec"),
                    key,
                    serde_json::json!({ "command": "id", "timeout_ms": 2000 }),
                )
                .await;
                assert_eq!(exec.status(), StatusCode::FORBIDDEN, "{key}");
                let stat = request_json(
                    app.clone(),
                    "GET",
                    &format!("/v1/vms/{id}/files/stat?path=/etc"),
                    key,
                    serde_json::json!({}),
                )
                .await;
                assert_eq!(stat.status(), StatusCode::FORBIDDEN, "{key}");
            }
        });
        assert_eq!(
            ops::get_local(&state, id).unwrap().status,
            VmStatus::Hibernated
        );
        assert!(!state.supervisor.is_running(id));
    }

    #[test]
    fn background_exec_is_not_held_to_the_request_deadline() {
        with_vm(|app, id, served| async move {
            // The default 30 s timeout is above this configuration's 5 s API
            // request deadline. That bounds a buffered command, not one the
            // request only starts.
            let response = request_json(
                app.clone(),
                "POST",
                &format!("/v1/vms/{id}/exec"),
                "tenant-a-key",
                serde_json::json!({ "command": "daemon", "background": true }),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let body = response_json(response).await;
            assert_eq!(body["pid"], 7);
            assert_eq!(body["exit_code"], serde_json::Value::Null);
            assert_eq!(body["timed_out"], false);
            assert_eq!(body["exec_id"].as_str().unwrap().len(), 32);
            assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn a_background_command_runs_untracked_on_an_agent_without_tracking() {
        with_vm(|app, id, served| async move {
            let response = request_json(
                app.clone(),
                "POST",
                &format!("/v1/vms/{id}/exec"),
                "tenant-a-key",
                serde_json::json!({ "command": "old-agent", "background": true }),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let body = response_json(response).await;
            assert_eq!(body["pid"], 7);
            assert_eq!(body["exec_id"], serde_json::Value::Null);
            // The refused tracked start, then the plain one.
            assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 2);
        });
    }

    #[test]
    fn an_oversized_command_listing_fails_that_call_only() {
        with_vm(|app, id, _served| async move {
            let list = || {
                let app = app.clone();
                async move {
                    request_json(
                        app,
                        "GET",
                        &format!("/v1/vms/{id}/exec"),
                        "tenant-a-key",
                        serde_json::json!({}),
                    )
                    .await
                }
            };
            let files = |method: &'static str| {
                let app = app.clone();
                async move {
                    send_raw(
                        app,
                        method,
                        &format!("/v1/vms/{id}/files?path={OVERSIZED_LISTING}"),
                        "tenant-a-key",
                        None,
                        Body::from("on"),
                    )
                    .await
                }
            };
            assert_eq!(files("PUT").await.status(), StatusCode::OK);
            let refused = list().await;
            assert_eq!(refused.status(), StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(response_json(refused).await["error"], "VM operation failed");

            // The VM's next listing, on a new session, is answered as usual.
            assert_eq!(files("DELETE").await.status(), StatusCode::NO_CONTENT);
            let listed = list().await;
            assert_eq!(listed.status(), StatusCode::OK);
            let listed = response_json(listed).await;
            assert_eq!(listed["commands"].as_array().unwrap().len(), 2);
        });
    }

    #[test]
    fn tracked_commands_report_status_and_output_and_take_signals() {
        with_vm(|app, id, _served| async move {
            let base = format!("/v1/vms/{id}/exec");
            let call = |method: &'static str, uri: String, body: serde_json::Value| {
                let app = app.clone();
                async move { request_json(app, method, &uri, "tenant-a-key", body).await }
            };
            let none = serde_json::json!({});

            let list = call("GET", base.clone(), none.clone()).await;
            assert_eq!(list.status(), StatusCode::OK);
            let list = response_json(list).await;
            // Oldest first, whatever order the guest listed them in.
            assert_eq!(list["commands"][0]["exec_id"], "a");
            assert_eq!(list["commands"][1]["exec_id"], "b");
            assert_eq!(list["commands"][1]["status"], "running");
            assert_eq!(list["commands"][1]["exit_code"], serde_json::Value::Null);

            let one = call("GET", format!("{base}/abc?wait_ms=10"), none.clone()).await;
            assert_eq!(one.status(), StatusCode::OK);
            let one = response_json(one).await;
            assert_eq!(one["status"], "exited");
            assert_eq!(one["exit_code"], 3);
            assert_eq!(one["command"], "make");
            assert_eq!(one["argv"], serde_json::Value::Null);
            assert_eq!(one["stdout_bytes"], 11);

            for (uri, status) in [
                (format!("{base}/missing"), StatusCode::NOT_FOUND),
                (format!("{base}/bad%20id"), StatusCode::NOT_FOUND),
                (format!("{base}/abc?wait_ms=60001"), StatusCode::BAD_REQUEST),
                (
                    format!("{base}/abc/output?max_bytes=0"),
                    StatusCode::BAD_REQUEST,
                ),
            ] {
                assert_eq!(
                    call("GET", uri.clone(), none.clone()).await.status(),
                    status,
                    "{uri}"
                );
            }

            let output = call(
                "GET",
                format!("{base}/abc/output?stdout_offset=6&stderr_offset=0"),
                none.clone(),
            )
            .await;
            assert_eq!(output.status(), StatusCode::OK);
            let output = response_json(output).await;
            assert_eq!(output["stdout"], "world");
            assert_eq!(output["stdout_offset"], 6);
            assert_eq!(output["stdout_next_offset"], 11);
            assert_eq!(output["stderr"], "warn");
            assert_eq!(output["stderr_next_offset"], 4);
            assert_eq!(output["complete"], true);
            assert_eq!(output["exec"]["exit_code"], 3);

            let term = call(
                "POST",
                format!("{base}/term/kill"),
                serde_json::json!({ "signal": "TERM" }),
            )
            .await;
            assert_eq!(term.status(), StatusCode::NO_CONTENT);
            // No body sends KILL.
            let kill = send_raw(
                app.clone(),
                "POST",
                &format!("{base}/plain/kill"),
                "tenant-a-key",
                None,
                Body::empty(),
            )
            .await;
            assert_eq!(kill.status(), StatusCode::NO_CONTENT);
            let ended = call("POST", format!("{base}/done/kill"), none.clone()).await;
            assert_eq!(ended.status(), StatusCode::CONFLICT);
            let unknown = call(
                "POST",
                format!("{base}/abc/kill"),
                serde_json::json!({ "signal": "SEGV" }),
            )
            .await;
            assert_eq!(unknown.status(), StatusCode::BAD_REQUEST);

            let removed = call("DELETE", format!("{base}/abc"), none.clone()).await;
            assert_eq!(removed.status(), StatusCode::NO_CONTENT);

            // Another tenant sees none of it.
            let other = request_json(app.clone(), "GET", &base, "tenant-b-key", none).await;
            assert!(matches!(
                other.status(),
                StatusCode::NOT_FOUND | StatusCode::FORBIDDEN
            ));
        });
    }

    #[test]
    fn exec_streams_server_sent_events_in_order() {
        with_vm(|app, id, _served| async move {
            let uri = format!("/v1/vms/{id}/exec");
            let response = send_raw(
                app.clone(),
                "POST",
                &uri,
                "tenant-a-key",
                Some("text/event-stream"),
                Body::from(serde_json::json!({ "argv": ["make", "test"] }).to_string()),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "text/event-stream"
            );
            let text = String::from_utf8(body_bytes(response).await).unwrap();
            let events: Vec<(String, serde_json::Value)> = text
                .split("\n\n")
                .filter(|block| block.contains("event:"))
                .map(|block| {
                    let field = |name: &str| {
                        block
                            .lines()
                            .find_map(|line| line.strip_prefix(name))
                            .unwrap()
                            .trim()
                            .to_string()
                    };
                    (
                        field("event:"),
                        serde_json::from_str(&field("data:")).unwrap(),
                    )
                })
                .collect();
            let names: Vec<&str> = events.iter().map(|(name, _)| name.as_str()).collect();
            assert_eq!(names.first(), Some(&"start"));
            assert_eq!(names.last(), Some(&"exit"));
            assert_eq!(events[0].1["pid"], 7);
            // A character split across two frames arrives whole.
            let stdout: String = events
                .iter()
                .filter(|(name, _)| name == "stdout")
                .map(|(_, data)| data["data"].as_str().unwrap())
                .collect();
            assert_eq!(stdout, "hello wörld");
            let exit = &events.last().unwrap().1;
            assert_eq!(exit["exit_code"], 3);
            assert_eq!(exit["timed_out"], false);

            // `stream: true` selects the same thing, and a start failure is
            // still an HTTP error because nothing has been sent yet.
            let failed = request_json(
                app.clone(),
                "POST",
                &uri,
                "tenant-a-key",
                serde_json::json!({ "command": "cd /nope", "stream": true }),
            )
            .await;
            assert_eq!(failed.status(), StatusCode::NOT_FOUND);
        });
    }

    #[test]
    fn files_round_trip_past_the_json_body_limit() {
        with_vm(|app, id, _served| async move {
            let base = format!("/v1/vms/{id}/files");
            // Three times the 1 MiB limit that applies to JSON bodies.
            let content: Vec<u8> = (0..3 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
            let written = send_raw(
                app.clone(),
                "PUT",
                &format!("{base}?path=/work/data.bin&mode=0600&parents=true"),
                "tenant-a-key",
                None,
                Body::from(content.clone()),
            )
            .await;
            assert_eq!(written.status(), StatusCode::OK);
            let body = response_json(written).await;
            assert_eq!(body["bytes_written"], content.len());
            assert_eq!(body["path"], "/work/data.bin");

            let read = send_raw(
                app.clone(),
                "GET",
                &format!("{base}?path=/work/data.bin"),
                "tenant-a-key",
                None,
                Body::empty(),
            )
            .await;
            assert_eq!(read.status(), StatusCode::OK);
            assert_eq!(
                read.headers()[header::CONTENT_TYPE],
                "application/octet-stream"
            );
            assert!(body_bytes(read).await == content);

            let missing = send_raw(
                app.clone(),
                "GET",
                &format!("{base}?path=/work/absent"),
                "tenant-a-key",
                None,
                Body::empty(),
            )
            .await;
            assert_eq!(missing.status(), StatusCode::NOT_FOUND);

            let listing = send_raw(
                app.clone(),
                "GET",
                &format!("{base}/list?path=/work"),
                "tenant-a-key",
                None,
                Body::empty(),
            )
            .await;
            assert_eq!(listing.status(), StatusCode::OK);
            let body = response_json(listing).await;
            // Sorted by name, whatever order the guest reported.
            assert_eq!(body["entries"][0]["name"], "a");
            assert_eq!(body["entries"][0]["type"], "dir");
            assert_eq!(body["entries"][1]["name"], "b.txt");
            assert_eq!(body["entries"][1]["mode"], "0644");

            let stat = send_raw(
                app.clone(),
                "GET",
                &format!("{base}/stat?path=/work/link"),
                "tenant-a-key",
                None,
                Body::empty(),
            )
            .await;
            assert_eq!(response_json(stat).await["type"], "symlink");

            for (method, uri, body) in [
                ("DELETE", format!("{base}?path=/work&recursive=true"), None),
                (
                    "POST",
                    format!("{base}/mkdir"),
                    Some(serde_json::json!({ "path": "/work/a/b", "parents": true })),
                ),
                (
                    "POST",
                    format!("{base}/move"),
                    Some(serde_json::json!({ "from": "/work/a", "to": "/work/c" })),
                ),
            ] {
                let body = body.map_or_else(Body::empty, |json| Body::from(json.to_string()));
                let response =
                    send_raw(app.clone(), method, &uri, "tenant-a-key", None, body).await;
                assert_eq!(response.status(), StatusCode::NO_CONTENT, "{method} {uri}");
            }

            for (method, uri) in [
                ("GET", format!("{base}?path=relative")),
                ("PUT", format!("{base}?path=/a&mode=rwx")),
                ("GET", format!("{base}?path=/a&length=0")),
                ("GET", base.clone()),
            ] {
                let response = send_raw(
                    app.clone(),
                    method,
                    &uri,
                    "tenant-a-key",
                    None,
                    Body::empty(),
                )
                .await;
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{method} {uri}");
            }
            let foreign = send_raw(
                app.clone(),
                "GET",
                &format!("{base}?path=/work/data.bin"),
                "tenant-b-key",
                None,
                Body::empty(),
            )
            .await;
            assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
        });
    }

    fn request(json: serde_json::Value) -> Result<(ExecSpec, Duration, bool), OrchError> {
        serde_json::from_value::<ExecRequest>(json)
            .expect("request shape")
            .into_spec()
    }

    #[test]
    fn exec_takes_a_command_line_or_an_argument_vector() {
        let (spec, timeout, stream) = request(serde_json::json!({
            "command": "npm test",
            "env": {"CI": "1"},
            "cwd": "/work",
            "stdin": "y\n",
        }))
        .unwrap();
        assert_eq!(spec.command.as_deref(), Some("npm test"));
        assert_eq!(spec.env, vec![("CI".to_string(), "1".to_string())]);
        assert_eq!(spec.stdin.as_deref(), Some(&b"y\n"[..]));
        assert_eq!(timeout, Duration::from_secs(30));
        assert!(!stream);

        let (spec, _, _) =
            request(serde_json::json!({ "argv": ["python3", "-c", "print(1)"] })).unwrap();
        assert_eq!(spec.argv.len(), 3);
        assert!(spec.command.is_none());

        for bad in [
            serde_json::json!({}),
            serde_json::json!({ "command": "" }),
            serde_json::json!({ "command": "a", "argv": ["a"] }),
            serde_json::json!({ "argv": [""] }),
            serde_json::json!({ "command": "a\u{0}b" }),
        ] {
            assert!(matches!(request(bad), Err(OrchError::BadRequest(_))));
        }
    }

    #[test]
    fn exec_rejects_options_that_cannot_work() {
        for bad in [
            serde_json::json!({ "command": "a", "cwd": "relative" }),
            serde_json::json!({ "command": "a", "env": {"A=B": "1"} }),
            serde_json::json!({ "command": "a", "env": {"": "1"} }),
            serde_json::json!({ "command": "a", "timeout_ms": 0 }),
            serde_json::json!({ "command": "a", "timeout_ms": MAX_EXEC_TIMEOUT_MS + 1 }),
            serde_json::json!({ "command": "a", "stdin": "x", "stdin_base64": "eA==" }),
            serde_json::json!({ "command": "a", "stdin_base64": "not base64!" }),
            serde_json::json!({ "command": "a", "log_path": "/tmp/log" }),
            serde_json::json!({ "command": "a", "background": true, "stdin": "x" }),
            serde_json::json!({ "command": "a", "background": true, "stream": true }),
            serde_json::json!({ "command": "a", "background": true, "log_path": "log" }),
        ] {
            let shown = bad.to_string();
            assert!(
                matches!(request(bad), Err(OrchError::BadRequest(_))),
                "{shown} was accepted"
            );
        }
        let (spec, _, _) = request(serde_json::json!({
            "command": "server", "background": true, "log_path": "/tmp/server.log",
        }))
        .unwrap();
        assert!(spec.background);
        let (spec, _, _) =
            request(serde_json::json!({ "command": "cat", "stdin_base64": "AP8=" })).unwrap();
        assert_eq!(spec.stdin.as_deref(), Some(&[0u8, 0xff][..]));
        // An unknown field is a mistake worth reporting, not ignoring.
        assert!(serde_json::from_value::<ExecRequest>(
            serde_json::json!({ "command": "a", "workdir": "/" })
        )
        .is_err());
    }

    #[test]
    fn modes_are_octal_and_paths_are_absolute() {
        assert_eq!(parse_mode("644").unwrap(), 0o644);
        assert_eq!(parse_mode("0755").unwrap(), 0o755);
        assert_eq!(parse_mode("0o600").unwrap(), 0o600);
        for bad in ["", "rw-r--r--", "888", "17777"] {
            assert!(parse_mode(bad).is_err(), "{bad}");
        }
        assert!(validate_guest_path("/tmp/a b", "path").is_ok());
        for bad in ["", "tmp/a", "./a", "/a\0b"] {
            assert!(validate_guest_path(bad, "path").is_err(), "{bad:?}");
        }
        assert!(validate_guest_path(&format!("/{}", "a".repeat(MAX_PATH_LEN)), "path").is_err());
    }

    #[test]
    fn buffered_output_is_bounded_and_says_when_it_dropped_bytes() {
        let mut buffer = vec![0u8; EXEC_OUTPUT_LIMIT - 2];
        assert!(!append_bounded(&mut buffer, b"ab"));
        assert!(append_bounded(&mut buffer, b"c"));
        assert_eq!(buffer.len(), EXEC_OUTPUT_LIMIT);
    }

    #[test]
    fn directory_entries_become_json_with_octal_modes() {
        let mut record = vec![b'd'];
        record.extend_from_slice(&0o40755u32.to_be_bytes());
        record.extend_from_slice(&0u32.to_be_bytes());
        record.extend_from_slice(&0u32.to_be_bytes());
        record.extend_from_slice(&4096u64.to_be_bytes());
        record.extend_from_slice(&1_700_000_000i64.to_be_bytes());
        record.extend_from_slice(&3u16.to_be_bytes());
        record.extend_from_slice(b"src");
        let entries = decode_entries(&record).unwrap();
        let json = serde_json::to_value(&entries[0]).unwrap();
        assert_eq!(json["name"], "src");
        assert_eq!(json["type"], "dir");
        assert_eq!(json["mode"], "0755");
        assert_eq!(json["size"], 4096);
        assert_eq!(json["modified_at"], "2023-11-14T22:13:20Z");
        // A record cut short is an agent fault, not an empty directory.
        assert!(decode_entries(&record[..record.len() - 1]).is_err());
    }
}
