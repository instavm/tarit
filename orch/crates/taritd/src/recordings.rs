//! Recordings of what is done in a VM through taritd: commands with their
//! output, PTY and SSH shells, and file operations.
//!
//! Off by default; `PUT /v1/vms/{id}/recording` (or `record` at create) turns
//! it on for one VM, and forks inherit it. Each command, shell or file
//! operation becomes one recording:
//!
//! - `exec`: newline-delimited JSON. A header, then `{"t": secs, "stdout":
//!   text}` / `"stderr"` lines as output arrives, then the exit code.
//! - `pty`: an asciicast v2 file of the session's output and input, so it
//!   replays with standard players. The exit code is a marker event.
//! - `file`: one JSON document naming the operation, path and size. File
//!   contents are not recorded.
//!
//! What a guest does on its own, outside taritd's API, is not seen. A
//! recording is cut at [`MAX_RECORDING_BYTES`]; recordings are kept for
//! [`RETENTION`] and at most [`MAX_PER_VM`] per VM. Recording is best effort:
//! a recording that cannot be written is logged and the operation goes on.

use crate::agent_session::{ExecEvent, ExecSpec};
use crate::api::{ensure_vm_access, ApiError, AppState};
use crate::config::ApiIdentity;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Deserialize;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tarit_store::RecordingRecord;
use tarit_types::{
    audit_action, audit_outcome, OrchError, RecordingInfo, RecordingList, RecordingPolicy,
    Timestamp, VmRecord,
};
use tokio::sync::mpsc;
use uuid::Uuid;

pub(crate) const MAX_RECORDING_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const RETENTION: Duration = Duration::from_secs(7 * 24 * 3600);
pub(crate) const MAX_PER_VM: usize = 1000;
const SWEEP_INTERVAL: Duration = Duration::from_secs(600);
const DEFAULT_LIST_LIMIT: usize = 100;
const MAX_LIST_LIMIT: usize = 1000;
const MAX_SUMMARY: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Exec,
    Pty,
    File,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Pty => "pty",
            Self::File => "file",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "exec" => Some(Self::Exec),
            "pty" => Some(Self::Pty),
            "file" => Some(Self::File),
            _ => None,
        }
    }

    fn extension(self) -> &'static str {
        match self {
            Self::Exec => "ndjson",
            Self::Pty => "cast",
            Self::File => "json",
        }
    }

    fn content_type(self) -> &'static str {
        match self {
            Self::Exec => "application/x-ndjson",
            Self::Pty => "application/x-asciicast",
            Self::File => "application/json",
        }
    }
}

fn root(state: &AppState) -> PathBuf {
    state.config.db_path.with_file_name("recordings")
}

fn path_of(state: &AppState, vm_id: Uuid, id: Uuid, kind: Kind) -> PathBuf {
    root(state)
        .join(vm_id.to_string())
        .join(format!("{id}.{}", kind.extension()))
}

fn summary(text: &str) -> String {
    let mut out = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_SUMMARY)
        .collect::<String>();
    if text.chars().count() > MAX_SUMMARY {
        out.push('…');
    }
    out
}

/// One recording being written.
pub(crate) struct Recorder {
    state: AppState,
    id: Uuid,
    started: Instant,
    file: Mutex<Option<std::io::BufWriter<std::fs::File>>>,
    written: AtomicU64,
    truncated: AtomicBool,
    /// A write or the final flush failed: the file holds less than was
    /// recorded, and is published as truncated with its size on disk.
    failed: AtomicBool,
    finished: AtomicBool,
}

impl Recorder {
    /// Start a recording for `vm` if its recording is on. `None` when it is
    /// off or the recording could not be started.
    pub(crate) fn start(
        state: &AppState,
        vm: &VmRecord,
        kind: Kind,
        what: &str,
    ) -> Option<Arc<Self>> {
        let owner = vm.owner_key.as_deref()?;
        policy(state, vm)?;
        match Self::open(state, vm.id, owner, kind, what) {
            Ok(recorder) => Some(Arc::new(recorder)),
            Err(error) => {
                tracing::warn!(vm = %vm.id, %error, "recording could not be started");
                None
            }
        }
    }

    fn open(
        state: &AppState,
        vm_id: Uuid,
        owner: &str,
        kind: Kind,
        what: &str,
    ) -> Result<Self, String> {
        let id = Uuid::new_v4();
        let path = path_of(state, vm_id, id, kind);
        let directory = path.parent().ok_or("recording path has no directory")?;
        std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(root(state), std::fs::Permissions::from_mode(0o700));
        }
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| error.to_string())?;
        state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_owned())?
            .insert_recording(&RecordingRecord {
                id,
                vm_id,
                owner_key: owner.to_owned(),
                kind: kind.as_str().into(),
                summary: summary(what),
                started_at: Timestamp::now(),
                ended_at: None,
                bytes: 0,
                truncated: false,
            })
            .map_err(|error| error.to_string())?;
        Ok(Self {
            state: state.clone(),
            id,
            started: Instant::now(),
            file: Mutex::new(Some(std::io::BufWriter::new(file))),
            written: AtomicU64::new(0),
            truncated: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            finished: AtomicBool::new(false),
        })
    }

    /// Seconds since the recording started.
    pub(crate) fn elapsed(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    /// Append one line, unless the recording is full.
    pub(crate) fn line(&self, text: &str) {
        let size = text.len() as u64 + 1;
        if self.written.load(Ordering::Relaxed) + size > MAX_RECORDING_BYTES {
            self.truncated.store(true, Ordering::Relaxed);
            return;
        }
        let Ok(mut file) = self.file.lock() else {
            return;
        };
        if let Some(writer) = file.as_mut() {
            match writer
                .write_all(text.as_bytes())
                .and_then(|()| writer.write_all(b"\n"))
            {
                Ok(()) => {
                    self.written.fetch_add(size, Ordering::Relaxed);
                }
                Err(error) => {
                    // Stop here: later lines would follow a gap.
                    tracing::warn!(recording = %self.id, %error, "recording could not be written; it ends here");
                    self.failed.store(true, Ordering::Relaxed);
                    *file = None;
                }
            }
        }
    }

    pub(crate) fn json(&self, value: &serde_json::Value) {
        self.line(&value.to_string());
    }

    /// Close the file and record its size. Runs once.
    pub(crate) fn finish(&self) {
        if self.finished.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut on_disk = None;
        if let Ok(mut file) = self.file.lock() {
            if let Some(mut writer) = file.take() {
                if let Err(error) = writer.flush() {
                    tracing::warn!(recording = %self.id, %error, "recording could not be written in full");
                    self.failed.store(true, Ordering::Relaxed);
                }
                on_disk = writer.get_ref().metadata().ok().map(|meta| meta.len());
            }
        }
        // A failed recording reports what reached the disk, not what was
        // buffered, and is marked truncated.
        let failed = self.failed.load(Ordering::Relaxed);
        let bytes = if failed {
            on_disk.unwrap_or(0)
        } else {
            self.written.load(Ordering::Relaxed)
        };
        let truncated = failed || self.truncated.load(Ordering::Relaxed);
        let result = self.state.store.lock().map_err(|_| ()).and_then(|store| {
            store
                .finish_recording(self.id, Timestamp::now(), bytes, truncated)
                .map_err(|_| ())
        });
        if result.is_err() {
            tracing::warn!(recording = %self.id, "recording size could not be stored");
        }
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Record a command's events while passing them on unchanged. `first` is
/// an event the caller has already taken from `events`; it is recorded and
/// handed back.
pub(crate) fn tee_exec(
    state: &AppState,
    vm: &VmRecord,
    spec: &ExecSpec,
    first: Option<ExecEvent>,
    events: mpsc::Receiver<ExecEvent>,
) -> (mpsc::Receiver<ExecEvent>, Option<ExecEvent>) {
    let what = spec.command.clone().unwrap_or_else(|| spec.argv.join(" "));
    let Some(recorder) = Recorder::start(state, vm, Kind::Exec, &what) else {
        return (events, first);
    };
    recorder.json(&serde_json::json!({
        "version": 1,
        "kind": "exec",
        "command": spec.command,
        "argv": spec.argv,
        "cwd": spec.cwd,
        // Names only: values can be credentials.
        "env": spec.env.iter().map(|(name, _)| name).collect::<Vec<_>>(),
        "background": spec.background,
        "started_at": Timestamp::now(),
    }));
    if let Some(event) = &first {
        record_exec_event(&recorder, event);
    }
    let (tx, rx) = mpsc::channel(64);
    let mut events = events;
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            record_exec_event(&recorder, &event);
            // A caller that stopped listening still gets the rest recorded.
            let _ = tx.send(event).await;
        }
        recorder.finish();
    });
    (rx, first)
}

fn record_exec_event(recorder: &Recorder, event: &ExecEvent) {
    let t = recorder.elapsed();
    match event {
        ExecEvent::Started { pid } => recorder.json(&serde_json::json!({ "t": t, "pid": pid })),
        ExecEvent::Stdout(bytes) => {
            recorder.json(&serde_json::json!({ "t": t, "stdout": String::from_utf8_lossy(bytes) }))
        }
        ExecEvent::Stderr(bytes) => {
            recorder.json(&serde_json::json!({ "t": t, "stderr": String::from_utf8_lossy(bytes) }))
        }
        ExecEvent::Exited { exit_code, .. } => {
            recorder.json(&serde_json::json!({ "t": t, "exit_code": exit_code }))
        }
        ExecEvent::TimedOut { .. } => {
            recorder.json(&serde_json::json!({ "t": t, "timed_out": true }))
        }
        ExecEvent::Failed(error) => recorder.json(&serde_json::json!({
            "t": t,
            "error": crate::api::public_operation_error(error),
        })),
        // Never reaches a caller: the request is retried untracked.
        ExecEvent::TrackingUnsupported => {}
    }
}

/// A VM's recording setting: `None` when it is not recorded, else whether
/// PTY input is recorded too.
fn policy(state: &AppState, vm: &VmRecord) -> Option<bool> {
    let owner = vm.owner_key.as_deref()?;
    state
        .store
        .lock()
        .ok()?
        .vm_recording(owner, vm.id)
        .ok()
        .flatten()
}

/// Put a recorder between a PTY stream and its user when the VM records.
/// Returns the stream to use: the VMM's own, or one end of a pair whose other
/// end is relayed to it frame by frame.
pub(crate) fn tap_pty(
    state: &AppState,
    vm: &VmRecord,
    stream: std::os::unix::net::UnixStream,
    cols: u16,
    rows: u16,
    shell: Option<&str>,
) -> Result<std::os::unix::net::UnixStream, OrchError> {
    let pty_input = policy(state, vm).unwrap_or(false);
    let Some(recorder) = Recorder::start(state, vm, Kind::Pty, shell.unwrap_or("shell")) else {
        return Ok(stream);
    };
    let io = |error: std::io::Error| OrchError::Internal(format!("PTY recording: {error}"));
    let (user, relay) = std::os::unix::net::UnixStream::pair().map_err(io)?;
    relay.set_nonblocking(true).map_err(io)?;
    stream.set_nonblocking(true).map_err(io)?;
    let relay = tokio::net::UnixStream::from_std(relay).map_err(io)?;
    let vmm = tokio::net::UnixStream::from_std(stream).map_err(io)?;
    recorder.json(&serde_json::json!({
        "version": 2,
        "width": cols,
        "height": rows,
        "timestamp": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs()),
        "env": { "SHELL": shell.unwrap_or("") },
    }));
    tokio::spawn(relay_pty(vmm, relay, recorder, pty_input));
    Ok(user)
}

async fn relay_pty(
    vmm: tokio::net::UnixStream,
    user: tokio::net::UnixStream,
    recorder: Arc<Recorder>,
    pty_input: bool,
) {
    use crate::pty::{decode_exit_code, read_vmm_stream_frame, write_vmm_stream_frame};
    use tarit_vmm_client::{TYPE_DATA, TYPE_EXIT, TYPE_RESIZE};
    #[derive(Deserialize)]
    struct Resize {
        cols: u16,
        rows: u16,
    }
    let (mut vmm_reader, mut vmm_writer) = vmm.into_split();
    let (mut user_reader, mut user_writer) = user.into_split();
    let output = {
        let recorder = Arc::clone(&recorder);
        async move {
            loop {
                let frame = read_vmm_stream_frame(&mut vmm_reader).await?;
                match frame.frame_type {
                    TYPE_DATA => recorder.json(&serde_json::json!([
                        recorder.elapsed(),
                        "o",
                        String::from_utf8_lossy(&frame.payload)
                    ])),
                    TYPE_EXIT => {
                        if let Ok(code) = decode_exit_code(&frame.payload) {
                            recorder.json(&serde_json::json!([
                                recorder.elapsed(),
                                "m",
                                format!("exit {code}")
                            ]));
                        }
                    }
                    _ => {}
                }
                write_vmm_stream_frame(&mut user_writer, &frame).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), crate::pty::BridgeError>(())
        }
    };
    let input = {
        let recorder = Arc::clone(&recorder);
        async move {
            loop {
                let frame = read_vmm_stream_frame(&mut user_reader).await?;
                match frame.frame_type {
                    // Input only when asked for: it holds what is typed
                    // without echo, such as passwords.
                    TYPE_DATA if pty_input => recorder.json(&serde_json::json!([
                        recorder.elapsed(),
                        "i",
                        String::from_utf8_lossy(&frame.payload)
                    ])),
                    TYPE_RESIZE => {
                        if let Ok(size) = serde_json::from_slice::<Resize>(&frame.payload) {
                            recorder.json(&serde_json::json!([
                                recorder.elapsed(),
                                "r",
                                format!("{}x{}", size.cols, size.rows)
                            ]));
                        }
                    }
                    _ => {}
                }
                write_vmm_stream_frame(&mut vmm_writer, &frame).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), crate::pty::BridgeError>(())
        }
    };
    // Either side ending ends the session; dropping the other half closes
    // its socket.
    tokio::select! {
        _ = output => {}
        _ = input => {}
    }
    recorder.finish();
}

/// Record one file operation done through the files API.
pub(crate) fn file_operation(
    state: &AppState,
    vm: &VmRecord,
    operation: &str,
    detail: serde_json::Value,
) {
    let what = match detail.get("path").and_then(serde_json::Value::as_str) {
        Some(path) => format!("{operation} {path}"),
        None => operation.to_owned(),
    };
    if let Some(recorder) = Recorder::start(state, vm, Kind::File, &what) {
        let mut document = serde_json::json!({
            "version": 1,
            "kind": "file",
            "operation": operation,
            "at": Timestamp::now(),
        });
        if let (Some(document), serde_json::Value::Object(detail)) =
            (document.as_object_mut(), detail)
        {
            document.extend(detail);
        }
        recorder.json(&document);
        recorder.finish();
    }
}

/// Remove recordings past retention or beyond the per-VM count.
pub(crate) fn spawn_sweeper(
    state: AppState,
    mut shutdown_rx: tokio::sync::watch::Receiver<Option<&'static str>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.wait_for(Option::is_some) => break,
                _ = tokio::time::sleep(SWEEP_INTERVAL) => {}
            }
            sweep(&state);
        }
    })
}

pub(crate) fn sweep(state: &AppState) {
    let cutoff = Timestamp::now()
        .checked_sub(time::SignedDuration::seconds(RETENTION.as_secs() as i64))
        .unwrap_or(Timestamp::MIN);
    let expired = match state.store.lock() {
        Ok(store) => store.expired_recordings(cutoff, MAX_PER_VM),
        Err(_) => return,
    };
    let expired = match expired {
        Ok(expired) => expired,
        Err(error) => {
            tracing::warn!(%error, "recording sweep could not list recordings");
            return;
        }
    };
    for recording in expired {
        if let Err(error) = remove(state, &recording) {
            tracing::warn!(recording = %recording.id, %error, "expired recording not removed; the next sweep tries again");
        }
    }
}

/// Remove a recording's file, then its row. The row stays when the file
/// cannot be removed, so the recording is still listed and can be retried.
fn remove(state: &AppState, recording: &RecordingRecord) -> Result<(), OrchError> {
    if let Some(kind) = Kind::parse(&recording.kind) {
        let path = path_of(state, recording.vm_id, recording.id, kind);
        if let Err(error) = std::fs::remove_file(&path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(OrchError::Internal(format!(
                    "recording {} could not be removed: {error}",
                    recording.id
                )));
            }
        }
    }
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .delete_recording(recording.id)
        .map_err(store_error)
}

fn store_error(error: tarit_store::StoreError) -> OrchError {
    OrchError::Internal(format!("store: {error}"))
}

/// Turn a VM's recording off (`None`), or on with or without PTY input.
pub(crate) fn set_policy(
    state: &AppState,
    vm_id: Uuid,
    owner: &str,
    pty_input: Option<bool>,
) -> Result<(), OrchError> {
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .set_vm_recording(owner, vm_id, pty_input, Timestamp::now())
        .map_err(store_error)
}

/// A fork records as its source does, within the same tenant.
pub(crate) fn inherit(
    state: &AppState,
    source_id: Uuid,
    source_owner: &str,
    child_id: Uuid,
    child_owner: &str,
) -> Result<(), OrchError> {
    if source_owner != child_owner {
        return Ok(());
    }
    let store = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
    if let Some(pty_input) = store
        .vm_recording(source_owner, source_id)
        .map_err(store_error)?
    {
        store
            .set_vm_recording(child_owner, child_id, Some(pty_input), Timestamp::now())
            .map_err(store_error)?;
    }
    Ok(())
}

async fn local_vm(
    state: &AppState,
    identity: &ApiIdentity,
    id: Uuid,
) -> Result<(VmRecord, String), OrchError> {
    if let crate::cluster::Owner::Remote(_) = crate::cluster::resolve_owner(state, id).await? {
        return Err(OrchError::Conflict(
            "this VM runs on another node, and recording requests are not forwarded between \
             nodes yet; send the request to the node that owns it"
                .into(),
        ));
    }
    // A deleted VM's recordings stay readable until they expire.
    let vm = crate::ops::get_local_for_delete(state, id)?;
    ensure_vm_access(identity, &vm)?;
    let owner = vm
        .owner_key
        .clone()
        .ok_or_else(|| OrchError::BadRequest("an admin-owned VM has no recordings".into()))?;
    Ok((vm, owner))
}

fn info(record: RecordingRecord) -> RecordingInfo {
    RecordingInfo {
        id: record.id,
        kind: record.kind,
        summary: record.summary,
        started_at: record.started_at,
        ended_at: record.ended_at,
        bytes: record.bytes,
        truncated: record.truncated,
    }
}

/// `GET /v1/vms/{id}/recording`.
pub(crate) async fn get_policy(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<RecordingPolicy>, ApiError> {
    let (_, owner) = local_vm(&state, &identity, id).await?;
    let policy = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .vm_recording(&owner, id)
        .map_err(store_error)?;
    Ok(Json(RecordingPolicy {
        enabled: policy.is_some(),
        pty_input: policy.unwrap_or(false),
    }))
}

/// `PUT /v1/vms/{id}/recording`.
pub(crate) async fn put_policy(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Json(request): Json<RecordingPolicy>,
) -> Result<Json<RecordingPolicy>, ApiError> {
    let (_, owner) = local_vm(&state, &identity, id).await?;
    if request.pty_input && !request.enabled {
        return Err(OrchError::BadRequest("pty_input needs enabled".into()).into());
    }
    set_policy(
        &state,
        id,
        &owner,
        request.enabled.then_some(request.pty_input),
    )?;
    crate::audit::record(
        &state,
        &identity,
        audit_action::SET_VM_RECORDING,
        Some(id),
        audit_outcome::OK,
        Some(format!(
            "enabled={} pty_input={}",
            request.enabled, request.pty_input
        )),
    );
    Ok(Json(request))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListQuery {
    kind: Option<String>,
    limit: Option<usize>,
}

/// `GET /v1/vms/{id}/recordings`.
pub(crate) async fn list(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Query(query): Query<ListQuery>,
) -> Result<Json<RecordingList>, ApiError> {
    let (_, owner) = local_vm(&state, &identity, id).await?;
    if let Some(kind) = &query.kind {
        if Kind::parse(kind).is_none() {
            return Err(OrchError::BadRequest("kind must be exec, pty or file".into()).into());
        }
    }
    let limit = query.limit.unwrap_or(DEFAULT_LIST_LIMIT);
    if limit == 0 || limit > MAX_LIST_LIMIT {
        return Err(OrchError::BadRequest(format!("limit must be 1-{MAX_LIST_LIMIT}")).into());
    }
    let recordings = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .list_recordings(&owner, id, query.kind.as_deref(), limit)
        .map_err(store_error)?;
    Ok(Json(RecordingList {
        recordings: recordings.into_iter().map(info).collect(),
    }))
}

fn find(
    state: &AppState,
    owner: &str,
    vm_id: Uuid,
    id: Uuid,
) -> Result<(RecordingRecord, Kind), OrchError> {
    let recording = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_recording(owner, id)
        .map_err(store_error)?
        .filter(|recording| recording.vm_id == vm_id)
        .ok_or_else(|| OrchError::NotFound(format!("recording {id} not found")))?;
    let kind = Kind::parse(&recording.kind)
        .ok_or_else(|| OrchError::Internal(format!("recording {id} has an unknown kind")))?;
    Ok((recording, kind))
}

/// `GET /v1/vms/{id}/recordings/{recording_id}`: the recording's content.
pub(crate) async fn download(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path((id, recording_id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let (_, owner) = local_vm(&state, &identity, id).await?;
    let (recording, kind) = find(&state, &owner, id, recording_id)?;
    let path = path_of(&state, id, recording.id, kind);
    let body = tokio::fs::read(&path)
        .await
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => {
                OrchError::NotFound(format!("recording {recording_id} not found"))
            }
            _ => OrchError::Internal(format!("read recording: {error}")),
        })?;
    Ok(([(header::CONTENT_TYPE, kind.content_type())], body).into_response())
}

/// `DELETE /v1/vms/{id}/recordings/{recording_id}`.
pub(crate) async fn delete(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path((id, recording_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let (_, owner) = local_vm(&state, &identity, id).await?;
    let (recording, _) = find(&state, &owner, id, recording_id)?;
    let removed = remove(&state, &recording);
    crate::audit::record(
        &state,
        &identity,
        audit_action::DELETE_RECORDING,
        Some(id),
        if removed.is_ok() {
            audit_outcome::OK
        } else {
            audit_outcome::ERROR
        },
        Some(format!("recording={recording_id}")),
    );
    removed?;
    crate::ops::sync_commits(&state).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vm(state: &AppState, owner: &str) -> VmRecord {
        let id = Uuid::new_v4();
        crate::api::tests::insert_vm(state, id, owner, tarit_types::VmStatus::Running);
        crate::ops::get_local(state, id).unwrap()
    }

    #[test]
    fn nothing_is_recorded_unless_the_vm_records() {
        let state = crate::api::tests::test_state();
        let vm = vm(&state, "tenant-a");
        assert!(Recorder::start(&state, &vm, Kind::Exec, "true").is_none());
        set_policy(&state, vm.id, "tenant-a", Some(false)).unwrap();
        let recorder = Recorder::start(&state, &vm, Kind::Exec, "true").unwrap();
        recorder.line("{}");
        drop(recorder);
        let listed = state
            .store
            .lock()
            .unwrap()
            .list_recordings("tenant-a", vm.id, None, 10)
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!((listed[0].bytes, listed[0].kind.as_str()), (3, "exec"));
        assert!(listed[0].ended_at.is_some());
    }

    #[test]
    fn a_recording_stops_at_its_size_limit_and_says_so() {
        let state = crate::api::tests::test_state();
        let vm = vm(&state, "tenant-a");
        set_policy(&state, vm.id, "tenant-a", Some(false)).unwrap();
        let recorder = Recorder::start(&state, &vm, Kind::Pty, "bash").unwrap();
        let chunk = "x".repeat(1024 * 1024 - 1);
        for _ in 0..20 {
            recorder.line(&chunk);
        }
        recorder.finish();
        let listed = state
            .store
            .lock()
            .unwrap()
            .list_recordings("tenant-a", vm.id, None, 10)
            .unwrap();
        assert!(listed[0].truncated);
        assert_eq!(listed[0].bytes, MAX_RECORDING_BYTES);
        let path = path_of(&state, vm.id, listed[0].id, Kind::Pty);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), MAX_RECORDING_BYTES);
        sweep(&state);
        assert!(path.exists(), "a fresh recording is kept");
    }

    #[cfg(unix)]
    #[test]
    fn a_recording_whose_file_cannot_be_removed_stays_listed() {
        use std::os::unix::fs::PermissionsExt;
        let state = crate::api::tests::test_state();
        let vm = vm(&state, "tenant-a");
        set_policy(&state, vm.id, "tenant-a", Some(false)).unwrap();
        Recorder::start(&state, &vm, Kind::File, "write /x")
            .unwrap()
            .finish();
        let listed = state
            .store
            .lock()
            .unwrap()
            .list_recordings("tenant-a", vm.id, None, 10)
            .unwrap();
        let directory = path_of(&state, vm.id, listed[0].id, Kind::File)
            .parent()
            .unwrap()
            .to_owned();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();
        let result = remove(&state, &listed[0]);
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        if unsafe { libc::geteuid() } != 0 {
            // Root removes it anyway; anyone else is refused.
            assert!(result.is_err());
            assert_eq!(
                state
                    .store
                    .lock()
                    .unwrap()
                    .list_recordings("tenant-a", vm.id, None, 10)
                    .unwrap()
                    .len(),
                1
            );
        }
        remove(&state, &listed[0]).unwrap();
    }

    #[test]
    fn a_recording_that_cannot_be_written_is_published_as_truncated_with_its_real_size() {
        let state = crate::api::tests::test_state();
        let vm = vm(&state, "tenant-a");
        set_policy(&state, vm.id, "tenant-a", Some(false)).unwrap();
        let recorder = Recorder::start(&state, &vm, Kind::Exec, "true").unwrap();
        // A descriptor that refuses writes stands in for a full disk: the
        // line stays buffered and the final flush fails.
        let read_only =
            std::fs::File::open(path_of(&state, vm.id, recorder.id, Kind::Exec)).unwrap();
        *recorder.file.lock().unwrap() = Some(std::io::BufWriter::new(read_only));
        recorder.line("{\"t\":0,\"stdout\":\"hello\"}");
        recorder.finish();
        let listed = state
            .store
            .lock()
            .unwrap()
            .list_recordings("tenant-a", vm.id, None, 10)
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].truncated, "{:?}", listed[0]);
        assert_eq!(listed[0].bytes, 0);
        assert!(listed[0].ended_at.is_some());
    }

    #[test]
    fn a_command_is_recorded_while_its_events_pass_through() {
        let state = crate::api::tests::test_state();
        let vm = vm(&state, "tenant-a");
        set_policy(&state, vm.id, "tenant-a", Some(false)).unwrap();
        let spec = ExecSpec {
            command: Some("echo hi".into()),
            env: vec![("TOKEN".into(), "secret-value".into())],
            ..ExecSpec::default()
        };
        crate::api::tests::test_runtime().block_on(async {
            let (tx, rx) = mpsc::channel(8);
            let (mut out, _) = tee_exec(&state, &vm, &spec, None, rx);
            tx.send(ExecEvent::Started { pid: 7 }).await.unwrap();
            tx.send(ExecEvent::Stdout(b"hi\n".to_vec())).await.unwrap();
            tx.send(ExecEvent::Exited {
                exit_code: 0,
                duration_ms: 1,
            })
            .await
            .unwrap();
            drop(tx);
            let mut passed = 0;
            while out.recv().await.is_some() {
                passed += 1;
            }
            assert_eq!(passed, 3);
            // The tee finishes the recording after the last event.
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let listed = state
            .store
            .lock()
            .unwrap()
            .list_recordings("tenant-a", vm.id, Some("exec"), 10)
            .unwrap();
        let content =
            std::fs::read_to_string(path_of(&state, vm.id, listed[0].id, Kind::Exec)).unwrap();
        let lines = content.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 4, "{content}");
        assert!(lines[0].contains("\"command\":\"echo hi\"") && lines[0].contains("\"TOKEN\""));
        assert!(
            !content.contains("secret-value"),
            "env values are not recorded"
        );
        assert!(lines[2].contains("\"stdout\":\"hi\\n\""));
        assert!(lines[3].contains("\"exit_code\":0"));
        assert_eq!(listed[0].summary, "echo hi");
    }
}
