//! Background commands a caller can come back to.
//!
//! `POST /v1/vms/{id}/exec` with `background: true` starts a tracked command
//! and returns its `exec_id`. The guest agent keeps the command's record (its
//! state, exit code and the newest 1 MiB of each output stream) in the guest's
//! `/run`, so the record survives this daemon restarting and a hibernation and
//! wake, and a fork of the VM gets a copy. These endpoints read and act on it:
//!
//! - `GET /v1/vms/{id}/exec`: every tracked command;
//! - `GET /v1/vms/{id}/exec/{exec_id}`: one, optionally waiting for it to end;
//! - `GET /v1/vms/{id}/exec/{exec_id}/output`: output from byte offsets,
//!   optionally waiting for more;
//! - `POST /v1/vms/{id}/exec/{exec_id}/kill`: signal its process group;
//! - `DELETE /v1/vms/{id}/exec/{exec_id}`: kill it if it runs, and forget it.
//!
//! Each request is one agent session, like the rest of the sandbox API.

use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use tarit_proto::agent::{
    ExecRecord, ExecState, SessionError, SessionOp, SessionOpen, FIELD_ERR_OFFSET, FIELD_EXEC_ID,
    FIELD_LENGTH, FIELD_OFFSET, FIELD_SIGNAL, FIELD_WAIT_MS, FRAME_ERR, FRAME_ERROR, FRAME_OK,
    FRAME_OUT, FRAME_RECORD,
};
use tarit_types::{audit_action, audit_outcome, OrchError, Timestamp, VmRecord};
use uuid::Uuid;

use crate::agent_session::{guest_error, no_reply, AgentSession, SESSION_IDLE_TIMEOUT};
use crate::api::{ApiError, AppState};
use crate::audit;
use crate::config::ApiIdentity;
use crate::sandbox_api::running_local_vm;

/// Longest a request may wait for a command to end or to write more.
const MAX_WAIT_MS: u64 = 60_000;
/// A wait ends this long before the API request deadline, so the answer
/// still arrives inside it.
const DEADLINE_MARGIN_MS: u64 = 5_000;
const DEFAULT_OUTPUT_BYTES: u64 = 1024 * 1024;
const MAX_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;
/// More records than the agent ever keeps; a guest that sends more is wrong.
const MAX_RECORDS: usize = 1024;
/// Most one reply's records may take, by [`record_cost`]. The agent keeps
/// at most 256 records, each sent in at most 8704 bytes, which hold at most
/// about 1700 arguments or 8.5 KB of text. That comes to at most about
/// 49 KB per record and 12 MiB per reply by this count; typical records cost
/// a few hundred bytes.
const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;
const ENOSYS: u32 = 38;

/// One tracked command.
#[derive(Debug, Serialize)]
pub(crate) struct ExecInfo {
    exec_id: String,
    /// Process id in the guest. It also names the command's process group.
    pid: u32,
    /// `running`, `exited`, or `lost` when the guest process that watched the
    /// command died without recording how it ended.
    status: &'static str,
    /// Exit status, or 128 plus the signal number. `null` until it exits.
    exit_code: Option<i32>,
    started_at: Timestamp,
    ended_at: Option<Timestamp>,
    /// The command line, cut to 4096 bytes. `null` for an argument vector.
    command: Option<String>,
    /// The argument vector, up to 4096 bytes of it. `null` for a command line.
    argv: Option<Vec<String>>,
    /// Bytes of standard output written so far.
    stdout_bytes: u64,
    stderr_bytes: u64,
}

fn unix_ms(ms: u64) -> Timestamp {
    let seconds = i64::try_from(ms / 1000).unwrap_or(i64::MAX);
    let nanos = (ms % 1000) as u32 * 1_000_000;
    Timestamp::from_timestamp(seconds, nanos)
        .or_else(|| Timestamp::from_timestamp(0, 0))
        .unwrap_or_else(Timestamp::now)
}

impl From<ExecRecord> for ExecInfo {
    fn from(record: ExecRecord) -> Self {
        let argv = (record.command.is_none()).then_some(record.argv);
        Self {
            exec_id: record.id,
            pid: record.pid,
            status: record.state.as_str(),
            exit_code: record.exit_code,
            started_at: unix_ms(record.started_ms),
            ended_at: record.ended_ms.map(unix_ms),
            command: record.command,
            argv,
            stdout_bytes: record.stdout_end,
            stderr_bytes: record.stderr_end,
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct ExecList {
    /// Oldest first.
    commands: Vec<ExecInfo>,
}

/// Output of a tracked command from given byte offsets.
#[derive(Debug, Serialize)]
pub(crate) struct ExecOutput {
    exec: ExecInfo,
    /// Standard output from `stdout_offset`, with bytes that are not UTF-8
    /// replaced by U+FFFD. A character cut at the end is left for the next
    /// read while the command runs.
    stdout: String,
    stderr: String,
    /// Where `stdout` starts. Past the requested offset when the bytes there
    /// were already dropped: each stream keeps only its newest 1 MiB.
    stdout_offset: u64,
    /// The `stdout_offset` to ask for next.
    stdout_next_offset: u64,
    stderr_offset: u64,
    stderr_next_offset: u64,
    /// The command has ended and this response reaches the end of both
    /// streams: there is nothing more to read.
    complete: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WaitQuery {
    #[serde(default)]
    wait_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OutputQuery {
    #[serde(default)]
    stdout_offset: u64,
    #[serde(default)]
    stderr_offset: u64,
    #[serde(default)]
    max_bytes: Option<u64>,
    #[serde(default)]
    wait_ms: u64,
}

/// Body of `POST /v1/vms/{id}/exec/{exec_id}/kill`. The body may be left out.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KillRequest {
    #[serde(default)]
    signal: Option<SignalName>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SignalName {
    Number(u32),
    Name(String),
}

impl SignalName {
    fn number(&self) -> Result<u32, OrchError> {
        let number = match self {
            Self::Number(number) => *number,
            Self::Name(name) => {
                let name = name.to_ascii_uppercase();
                match name.strip_prefix("SIG").unwrap_or(&name) {
                    "HUP" => 1,
                    "INT" => 2,
                    "QUIT" => 3,
                    "KILL" => 9,
                    "USR1" => 10,
                    "USR2" => 12,
                    "TERM" => 15,
                    "CONT" => 18,
                    "STOP" => 19,
                    _ => 0,
                }
            }
        };
        if (1..=64).contains(&number) {
            Ok(number)
        } else {
            Err(OrchError::BadRequest(
                "signal must be a number from 1 to 64 or one of HUP, INT, QUIT, KILL, USR1, \
                 USR2, TERM, CONT, STOP"
                    .into(),
            ))
        }
    }
}

/// Ids are made by this daemon; anything else names no command.
fn validate_exec_id(exec_id: &str) -> Result<(), OrchError> {
    let valid = !exec_id.is_empty()
        && exec_id.len() <= 64
        && exec_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if valid {
        Ok(())
    } else {
        Err(OrchError::NotFound(format!("no command {exec_id:?}")))
    }
}

fn wait_for(state: &AppState, wait_ms: u64) -> Result<Duration, OrchError> {
    if wait_ms > MAX_WAIT_MS {
        return Err(OrchError::BadRequest(format!(
            "wait_ms must be at most {MAX_WAIT_MS}"
        )));
    }
    let room = state
        .config
        .api_request_timeout_ms
        .saturating_sub(DEADLINE_MARGIN_MS);
    Ok(Duration::from_millis(wait_ms.min(room)))
}

fn wait_ms_field(wait: Duration) -> u32 {
    u32::try_from(wait.as_millis()).unwrap_or(u32::MAX)
}

fn tracked_error(payload: &[u8]) -> OrchError {
    if SessionError::decode(payload).errno == ENOSYS {
        OrchError::Unprocessable(
            "the guest agent in this VM cannot track commands; background command status \
             and output need an image built with the current agent"
                .into(),
        )
    } else {
        guest_error(payload)
    }
}

#[derive(Debug, Default)]
struct Reply {
    records: Vec<ExecRecord>,
    /// What `records` cost, by [`record_cost`].
    record_bytes: usize,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// What a record costs the reader: the bytes received, the text decoded from
/// them (bytes that are not UTF-8 decode to three each) and each argument's
/// `String`.
fn record_cost(payload_len: usize, record: &ExecRecord) -> usize {
    let arguments: usize = record
        .argv
        .iter()
        .map(|arg| arg.len() + std::mem::size_of::<String>())
        .sum();
    payload_len + record.id.len() + record.command.as_ref().map_or(0, String::len) + arguments
}

fn too_many_record_bytes() -> OrchError {
    OrchError::Vmm("guest agent sent more command records than it keeps".into())
}

fn append_output(buffer: &mut Vec<u8>, bytes: &[u8]) -> Result<(), OrchError> {
    if (buffer.len() + bytes.len()) as u64 > MAX_OUTPUT_BYTES {
        return Err(OrchError::Vmm(
            "guest agent sent more command output than was asked for".into(),
        ));
    }
    buffer.extend_from_slice(bytes);
    Ok(())
}

/// Collect a tracked-command reply up to its `OK`.
async fn read_reply(session: &mut AgentSession, wait: Duration) -> Result<Reply, OrchError> {
    let limit = SESSION_IDLE_TIMEOUT + wait;
    let mut reply = Reply::default();
    loop {
        match session.recv_within(limit).await? {
            Some((FRAME_RECORD, payload)) => {
                if reply.records.len() >= MAX_RECORDS {
                    return Err(OrchError::Vmm(
                        "guest agent listed more commands than it keeps".into(),
                    ));
                }
                // Refuse before decoding, then again with what the decoded
                // record holds counted.
                if reply.record_bytes + payload.len() > MAX_RECORD_BYTES {
                    return Err(too_many_record_bytes());
                }
                let record = ExecRecord::decode(&payload).map_err(|error| {
                    OrchError::Vmm(format!(
                        "guest agent sent a malformed command record: {error}"
                    ))
                })?;
                let record_bytes = reply.record_bytes + record_cost(payload.len(), &record);
                if record_bytes > MAX_RECORD_BYTES {
                    return Err(too_many_record_bytes());
                }
                reply.record_bytes = record_bytes;
                reply.records.push(record);
            }
            Some((FRAME_OUT, payload)) => append_output(&mut reply.stdout, &payload)?,
            Some((FRAME_ERR, payload)) => append_output(&mut reply.stderr, &payload)?,
            Some((FRAME_OK, _)) => return Ok(reply),
            Some((FRAME_ERROR, payload)) => return Err(tracked_error(&payload)),
            Some(_) => {}
            None => return Err(no_reply()),
        }
    }
}

async fn request(
    state: &AppState,
    vm: &VmRecord,
    open: SessionOpen,
    wait: Duration,
) -> Result<Reply, OrchError> {
    let mut session = AgentSession::open(state, vm, open).await?;
    match read_reply(&mut session, wait).await {
        Ok(reply) => Ok(reply),
        Err(error) => Err(session.reader.explain(error).await),
    }
}

/// The one record a request about `exec_id` answers with.
fn single_record(reply: &mut Reply, exec_id: &str) -> Result<ExecRecord, OrchError> {
    match reply.records.pop() {
        Some(record) if reply.records.is_empty() && record.id == exec_id => Ok(record),
        _ => Err(OrchError::Vmm(
            "guest agent answered with the wrong command record".into(),
        )),
    }
}

fn open_for(op: SessionOp, exec_id: &str) -> SessionOpen {
    SessionOpen::new(op).text(FIELD_EXEC_ID, exec_id)
}

fn audit_command(
    state: &AppState,
    identity: &ApiIdentity,
    vm_id: Uuid,
    action: &str,
    exec_id: &str,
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
        Some(exec_id.to_owned()),
    );
}

/// `GET /v1/vms/{id}/exec`
pub(crate) async fn list_commands(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(vm_id): Path<Uuid>,
) -> Result<Json<ExecList>, ApiError> {
    let vm = running_local_vm(&state, vm_id, &identity).await?;
    let reply = request(
        &state,
        &vm,
        SessionOpen::new(SessionOp::ExecInfo),
        Duration::ZERO,
    )
    .await?;
    let mut records = reply.records;
    records.sort_by(|a, b| a.started_ms.cmp(&b.started_ms).then(a.id.cmp(&b.id)));
    Ok(Json(ExecList {
        commands: records.into_iter().map(ExecInfo::from).collect(),
    }))
}

/// `GET /v1/vms/{id}/exec/{exec_id}?wait_ms=`
pub(crate) async fn get_command(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path((vm_id, exec_id)): Path<(Uuid, String)>,
    Query(query): Query<WaitQuery>,
) -> Result<Json<ExecInfo>, ApiError> {
    validate_exec_id(&exec_id)?;
    let wait = wait_for(&state, query.wait_ms)?;
    let vm = running_local_vm(&state, vm_id, &identity).await?;
    let open = open_for(SessionOp::ExecInfo, &exec_id).u32(FIELD_WAIT_MS, wait_ms_field(wait));
    let mut reply = request(&state, &vm, open, wait).await?;
    Ok(Json(single_record(&mut reply, &exec_id)?.into()))
}

/// How many leading bytes of `bytes` to turn into text now. A character cut
/// at the end is held back for the next read, unless the stream has ended or
/// the cut character is all there is (a reader must always make progress).
fn complete_text_len(bytes: &[u8], stream_ended: bool) -> usize {
    if stream_ended {
        return bytes.len();
    }
    let len = bytes.len();
    let held = (1..=len.min(3))
        .rev()
        .find(|&tail| {
            matches!(
                std::str::from_utf8(&bytes[len - tail..]),
                Err(error) if error.valid_up_to() == 0 && error.error_len().is_none()
            )
        })
        .unwrap_or(0);
    if held == len {
        len
    } else {
        len - held
    }
}

struct StreamSlice {
    text: String,
    offset: u64,
    next_offset: u64,
}

/// Place the bytes the agent sent for one stream. The agent starts at the
/// requested offset, or at the first byte it still keeps, and never past the
/// end it reported in the record.
fn stream_slice(requested: u64, start: u64, end: u64, bytes: &[u8], ended: bool) -> StreamSlice {
    let offset = requested.max(start).min(end.max(requested));
    let stream_ended = ended && offset + bytes.len() as u64 >= end;
    let used = complete_text_len(bytes, stream_ended);
    StreamSlice {
        text: String::from_utf8_lossy(&bytes[..used]).into_owned(),
        offset,
        next_offset: offset + used as u64,
    }
}

/// `GET /v1/vms/{id}/exec/{exec_id}/output?stdout_offset=&stderr_offset=&max_bytes=&wait_ms=`
pub(crate) async fn command_output(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path((vm_id, exec_id)): Path<(Uuid, String)>,
    Query(query): Query<OutputQuery>,
) -> Result<Json<ExecOutput>, ApiError> {
    validate_exec_id(&exec_id)?;
    let wait = wait_for(&state, query.wait_ms)?;
    let max_bytes = query.max_bytes.unwrap_or(DEFAULT_OUTPUT_BYTES);
    if max_bytes == 0 || max_bytes > MAX_OUTPUT_BYTES {
        return Err(OrchError::BadRequest(format!(
            "max_bytes must be between 1 and {MAX_OUTPUT_BYTES}"
        ))
        .into());
    }
    let vm = running_local_vm(&state, vm_id, &identity).await?;
    let open = open_for(SessionOp::ExecRead, &exec_id)
        .u64(FIELD_OFFSET, query.stdout_offset)
        .u64(FIELD_ERR_OFFSET, query.stderr_offset)
        .u64(FIELD_LENGTH, max_bytes)
        .u32(FIELD_WAIT_MS, wait_ms_field(wait));
    let mut reply = request(&state, &vm, open, wait).await?;
    let record = single_record(&mut reply, &exec_id)?;
    if reply.stdout.len() as u64 > max_bytes || reply.stderr.len() as u64 > max_bytes {
        return Err(OrchError::Vmm(
            "guest agent sent more command output than was asked for".into(),
        )
        .into());
    }
    let ended = record.state != ExecState::Running;
    let stdout = stream_slice(
        query.stdout_offset,
        record.stdout_start,
        record.stdout_end,
        &reply.stdout,
        ended,
    );
    let stderr = stream_slice(
        query.stderr_offset,
        record.stderr_start,
        record.stderr_end,
        &reply.stderr,
        ended,
    );
    let complete =
        ended && stdout.next_offset >= record.stdout_end && stderr.next_offset >= record.stderr_end;
    Ok(Json(ExecOutput {
        exec: record.into(),
        stdout: stdout.text,
        stderr: stderr.text,
        stdout_offset: stdout.offset,
        stdout_next_offset: stdout.next_offset,
        stderr_offset: stderr.offset,
        stderr_next_offset: stderr.next_offset,
        complete,
    }))
}

/// `POST /v1/vms/{id}/exec/{exec_id}/kill`: signal the command's process
/// group, `SIGKILL` unless the body names another signal.
pub(crate) async fn kill_command(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path((vm_id, exec_id)): Path<(Uuid, String)>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    validate_exec_id(&exec_id)?;
    let kill: KillRequest = if body.iter().all(u8::is_ascii_whitespace) {
        KillRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|error| OrchError::BadRequest(format!("invalid kill request: {error}")))?
    };
    let signal = match &kill.signal {
        Some(signal) => signal.number()?,
        None => 9,
    };
    let vm = running_local_vm(&state, vm_id, &identity).await?;
    let open = open_for(SessionOp::ExecSignal, &exec_id).u32(FIELD_SIGNAL, signal);
    let result = request(&state, &vm, open, Duration::ZERO).await;
    audit_command(
        &state,
        &identity,
        vm_id,
        audit_action::SIGNAL_EXEC,
        &exec_id,
        result.as_ref().map(|_| ()),
    );
    result?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/vms/{id}/exec/{exec_id}`: kill the command's process group if
/// it still runs, and remove its record.
pub(crate) async fn remove_command(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path((vm_id, exec_id)): Path<(Uuid, String)>,
) -> Result<StatusCode, ApiError> {
    validate_exec_id(&exec_id)?;
    let vm = running_local_vm(&state, vm_id, &identity).await?;
    let open = open_for(SessionOp::ExecRemove, &exec_id);
    // The agent waits up to 3 s for a killed command's record to settle.
    let result = request(&state, &vm, open, Duration::from_secs(3)).await;
    audit_command(
        &state,
        &identity,
        vm_id,
        audit_action::REMOVE_EXEC,
        &exec_id,
        result.as_ref().map(|_| ()),
    );
    result?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_session::testing;
    use tarit_proto::agent::{
        MAX_SESSION_FRAME_LEN, MAX_SESSION_LIST_FIELDS, RECORD_ARG, RECORD_COMMAND,
        RECORD_ENDED_MS, RECORD_EXIT_CODE, RECORD_ID, RECORD_PID, RECORD_STARTED_MS, RECORD_STATE,
        RECORD_STDERR_END, RECORD_STDERR_START, RECORD_STDOUT_END, RECORD_STDOUT_START,
    };

    /// The largest record `vmm-agent.c` sends: `send_exec_record` fills a
    /// buffer of `EXEC_TEXT_MAX * 2 + 512` bytes.
    const AGENT_RECORD_MAX: usize = 4096 * 2 + 512;
    /// Records the agent keeps at most (`EXEC_RECORDS_MAX`).
    const AGENT_RECORDS_MAX: usize = 256;

    /// A finished command's record laid out as the agent sends it, with
    /// `fill` arguments, or as many empty ones as fit when `fill` is `None`.
    fn agent_record(id: &str, fill: Option<&[&[u8]]>) -> Vec<u8> {
        let mut out = Vec::new();
        let field = |out: &mut Vec<u8>, tag: u8, value: &[u8]| {
            out.push(tag);
            out.extend_from_slice(&(value.len() as u32).to_be_bytes());
            out.extend_from_slice(value);
        };
        field(&mut out, RECORD_ID, id.as_bytes());
        field(&mut out, RECORD_PID, &7u32.to_be_bytes());
        field(&mut out, RECORD_STATE, &1u32.to_be_bytes());
        field(&mut out, RECORD_EXIT_CODE, &0u32.to_be_bytes());
        field(&mut out, RECORD_ENDED_MS, &2u64.to_be_bytes());
        field(&mut out, RECORD_STARTED_MS, &1u64.to_be_bytes());
        for tag in [
            RECORD_STDOUT_START,
            RECORD_STDOUT_END,
            RECORD_STDERR_START,
            RECORD_STDERR_END,
        ] {
            field(&mut out, tag, &0u64.to_be_bytes());
        }
        match fill {
            Some(args) => {
                for arg in args {
                    field(&mut out, RECORD_ARG, arg);
                }
            }
            None => {
                while out.len() + 5 <= AGENT_RECORD_MAX {
                    field(&mut out, RECORD_ARG, b"");
                }
            }
        }
        out
    }

    /// Plays an agent that answers with `records` and then `OK`, and returns
    /// what the host made of it.
    async fn reply_to(records: Vec<Vec<u8>>) -> Result<Reply, OrchError> {
        let (mut host, mut guest) = testing::pair();
        let agent = tokio::spawn(async move {
            for record in records {
                // The host hangs up once it refuses the reply.
                if guest.writer.send(FRAME_RECORD, &record).await.is_err() {
                    return;
                }
            }
            let _ = guest.writer.send(FRAME_OK, &0u64.to_be_bytes()).await;
        });
        let reply = read_reply(&mut host, Duration::ZERO).await;
        drop(host);
        agent.await.unwrap();
        reply
    }

    fn refused_for_size(reply: Result<Reply, OrchError>) -> bool {
        matches!(reply, Err(OrchError::Vmm(message)) if message == "guest agent sent more command records than it keeps")
    }

    #[tokio::test]
    async fn the_largest_listing_the_agent_sends_is_read_whole() {
        let records: Vec<Vec<u8>> = (0..AGENT_RECORDS_MAX)
            .map(|i| agent_record(&format!("{i:032x}"), None))
            .collect();
        assert!(records.iter().all(|r| r.len() <= AGENT_RECORD_MAX));
        let args = ExecRecord::decode(&records[0]).unwrap().argv.len();
        assert!(args > 1700, "{args} arguments");
        let reply = reply_to(records).await.unwrap();
        assert_eq!(reply.records.len(), AGENT_RECORDS_MAX);
        assert!(reply.record_bytes <= MAX_RECORD_BYTES);

        // The most text a record holds, in every record.
        let text = vec![b'x'; AGENT_RECORD_MAX - agent_record("", Some(&[])).len() - 32 - 5];
        let records: Vec<Vec<u8>> = (0..AGENT_RECORDS_MAX)
            .map(|i| agent_record(&format!("{i:032x}"), Some(&[&text])))
            .collect();
        assert!(records.iter().all(|r| r.len() == AGENT_RECORD_MAX));
        assert_eq!(
            reply_to(records).await.unwrap().records.len(),
            AGENT_RECORDS_MAX
        );

        let ordinary = agent_record("abc", Some(&[b"sh", b"-c", b"make test"]));
        let reply = reply_to(vec![ordinary]).await.unwrap();
        assert_eq!(reply.records[0].argv, ["sh", "-c", "make test"]);
    }

    #[tokio::test]
    async fn a_listing_larger_than_the_agent_keeps_is_refused() {
        // Each record fits in one frame and there are far fewer than
        // MAX_RECORDS; together they are past the reply's budget.
        let mut big = agent_record("big", Some(&[]));
        big.push(RECORD_COMMAND);
        let text = vec![b'x'; MAX_SESSION_FRAME_LEN - big.len() - 4];
        big.extend_from_slice(&(text.len() as u32).to_be_bytes());
        big.extend_from_slice(&text);
        assert_eq!(big.len(), MAX_SESSION_FRAME_LEN);
        let count = MAX_RECORD_BYTES / MAX_SESSION_FRAME_LEN + 1;
        assert!(count < MAX_RECORDS);
        assert!(refused_for_size(reply_to(vec![big; count]).await));

        // Empty arguments cost the reader more than their bytes on the wire.
        let empty: Vec<&[u8]> = vec![b""; MAX_SESSION_LIST_FIELDS];
        let wide = agent_record("wide", Some(&empty));
        let charged = wide.len() + MAX_SESSION_LIST_FIELDS * std::mem::size_of::<String>();
        let count = MAX_RECORD_BYTES / charged + 1;
        assert!(count < MAX_RECORDS && count * wide.len() < MAX_RECORD_BYTES);
        assert!(refused_for_size(reply_to(vec![wide; count]).await));

        // Bytes that are not UTF-8 decode to three bytes each.
        let mut lossy = agent_record("lossy", Some(&[]));
        lossy.push(RECORD_COMMAND);
        let text = vec![0xff; MAX_SESSION_FRAME_LEN - lossy.len() - 4];
        lossy.extend_from_slice(&(text.len() as u32).to_be_bytes());
        lossy.extend_from_slice(&text);
        let count = MAX_RECORD_BYTES / (4 * text.len()) + 1;
        assert!(count * lossy.len() < MAX_RECORD_BYTES);
        assert!(refused_for_size(reply_to(vec![lossy; count]).await));
    }

    #[test]
    fn signals_are_numbers_or_names() {
        let parse = |json: &str| {
            serde_json::from_str::<KillRequest>(json)
                .unwrap()
                .signal
                .unwrap()
                .number()
        };
        assert_eq!(parse(r#"{"signal": 15}"#).unwrap(), 15);
        assert_eq!(parse(r#"{"signal": "term"}"#).unwrap(), 15);
        assert_eq!(parse(r#"{"signal": "SIGINT"}"#).unwrap(), 2);
        assert!(parse(r#"{"signal": 0}"#).is_err());
        assert!(parse(r#"{"signal": 65}"#).is_err());
        assert!(parse(r#"{"signal": "SEGV"}"#).is_err());
        assert!(serde_json::from_str::<KillRequest>(r#"{"sig": 1}"#).is_err());
    }

    #[test]
    fn exec_ids_are_plain_words() {
        assert!(validate_exec_id("0f3a_b-C").is_ok());
        for bad in ["", "../x", "a b", &"x".repeat(65)] {
            assert!(matches!(validate_exec_id(bad), Err(OrchError::NotFound(_))));
        }
    }

    #[test]
    fn a_character_cut_at_the_end_waits_for_the_next_read() {
        let text = "ok 世".as_bytes();
        let cut = &text[..text.len() - 1];
        let slice = stream_slice(10, 0, 100, cut, false);
        assert_eq!(slice.text, "ok ");
        assert_eq!((slice.offset, slice.next_offset), (10, 13));
        // At the end of a finished stream there is no next read to wait for.
        let slice = stream_slice(10, 0, 10 + cut.len() as u64, cut, true);
        assert_eq!(slice.text, "ok \u{fffd}");
        assert_eq!(slice.next_offset, 10 + cut.len() as u64);
        // A cut character alone still moves the reader forward.
        let slice = stream_slice(0, 0, 100, &"世".as_bytes()[..2], false);
        assert_eq!(slice.next_offset, 2);
    }

    #[test]
    fn a_read_from_dropped_bytes_starts_at_the_first_kept_byte() {
        let slice = stream_slice(0, 4096, 5000, b"abc", false);
        assert_eq!((slice.offset, slice.next_offset), (4096, 4099));
        // Past the end: nothing, and the offset stays where it was asked.
        let slice = stream_slice(9000, 4096, 5000, b"", false);
        assert_eq!((slice.offset, slice.next_offset), (9000, 9000));
    }

    #[test]
    fn records_become_api_objects() {
        let record = ExecRecord {
            id: "abc".into(),
            pid: 7,
            state: ExecState::Exited,
            exit_code: Some(3),
            started_ms: 1_700_000_000_123,
            ended_ms: Some(1_700_000_001_000),
            stdout_start: 0,
            stdout_end: 4,
            stderr_start: 0,
            stderr_end: 0,
            command: None,
            argv: vec!["sh".into(), "-c".into(), "exit 3".into()],
        };
        let json = serde_json::to_value(ExecInfo::from(record)).unwrap();
        assert_eq!(json["status"], "exited");
        assert_eq!(json["exit_code"], 3);
        assert_eq!(json["command"], serde_json::Value::Null);
        assert_eq!(json["argv"][2], "exit 3");
        assert_eq!(json["stdout_bytes"], 4);
        assert_eq!(json["started_at"], "2023-11-14T22:13:20.123Z");
    }
}
