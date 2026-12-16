//! Client side of guest agent sessions (`tarit_proto::agent`).
//!
//! A session is one stream through the VMM to the guest agent that carries a
//! single command or file operation. Unlike the VMM's serialized `exec`, any
//! number run at once, they do not hold the VM's operation gate (so a
//! snapshot or fork can be taken while a command runs), and output arrives
//! as the command produces it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tarit_proto::agent::{
    decode_u32, decode_u64, SessionError, SessionOp, SessionOpen, FIELD_ARG, FIELD_COMMAND,
    FIELD_CWD, FIELD_ENV, FIELD_EXEC_ID, FIELD_FLAGS, FIELD_GID, FIELD_PATH, FIELD_UID,
    FLAG_DETACH, FLAG_STDIN, FRAME_DATA, FRAME_END, FRAME_ERR, FRAME_ERROR, FRAME_EXIT, FRAME_OK,
    FRAME_OPEN, FRAME_OUT, FRAME_STARTED, MAX_SESSION_FRAME_LEN, SESSION_CHUNK_LEN,
};
use tarit_types::{OrchError, VmRecord};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;

use crate::activity::ActivityGuard;
use crate::api::AppState;

/// How long a file operation may go without the guest sending or accepting
/// anything before it is abandoned. A paused or wedged guest would otherwise
/// hold the request, and its session slot, indefinitely.
pub(crate) const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Events buffered between the session and whoever consumes them. A slow
/// consumer fills it, which stops the session reading and so applies
/// backpressure to the command through its output pipe.
const EXEC_EVENT_BUFFER: usize = 64;

// Linux errno values. The agent reports the guest's, which do not depend on
// the host this daemon was built for.
const EPERM: u32 = 1;
const ENOENT: u32 = 2;
const ESRCH: u32 = 3;
const E2BIG: u32 = 7;
const EAGAIN: u32 = 11;
const EACCES: u32 = 13;
const EEXIST: u32 = 17;
const ENOTDIR: u32 = 20;
const EISDIR: u32 = 21;
const EINVAL: u32 = 22;
const ENOSPC: u32 = 28;
const EROFS: u32 = 30;
const ENAMETOOLONG: u32 = 36;
const ENOSYS: u32 = 38;
const ENOTEMPTY: u32 = 39;
const ELOOP: u32 = 40;

pub(crate) struct SessionReader {
    half: OwnedReadHalf,
}

pub(crate) struct SessionWriter {
    half: OwnedWriteHalf,
}

/// One open session. Dropping it closes the stream, and the agent then kills
/// a command that is still attached to it.
pub(crate) struct AgentSession {
    pub(crate) reader: SessionReader,
    pub(crate) writer: SessionWriter,
    guard: Option<ActivityGuard>,
}

impl SessionWriter {
    pub(crate) async fn send(&mut self, frame_type: u8, payload: &[u8]) -> std::io::Result<()> {
        if payload.len() > MAX_SESSION_FRAME_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "agent session frame too large",
            ));
        }
        let mut header = [0u8; 5];
        header[0] = frame_type;
        header[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        self.half.write_all(&header).await?;
        self.half.write_all(payload).await
    }

    /// Send `data` as `DATA` frames of at most one chunk each.
    pub(crate) async fn send_data(&mut self, data: &[u8]) -> std::io::Result<()> {
        for chunk in data.chunks(SESSION_CHUNK_LEN) {
            self.send(FRAME_DATA, chunk).await?;
        }
        Ok(())
    }
}

impl SessionReader {
    /// The next frame, or `None` once the guest has closed the stream.
    pub(crate) async fn recv(&mut self) -> Result<Option<(u8, Vec<u8>)>, OrchError> {
        let mut header = [0u8; 5];
        let mut filled = 0;
        while filled < header.len() {
            match self.half.read(&mut header[filled..]).await {
                Ok(0) if filled == 0 => return Ok(None),
                Ok(0) => return Err(truncated()),
                Ok(n) => filled += n,
                // The agent answered and exited without reading the rest of
                // what was sent; its answer has already been delivered.
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {
                    return if filled == 0 {
                        Ok(None)
                    } else {
                        Err(truncated())
                    };
                }
                Err(error) => return Err(stream_error(error)),
            }
        }
        let len = u32::from_be_bytes(header[1..5].try_into().expect("4 bytes")) as usize;
        if len > MAX_SESSION_FRAME_LEN {
            return Err(OrchError::Vmm(
                "guest agent sent an oversized session frame".into(),
            ));
        }
        let mut payload = vec![0u8; len];
        self.half
            .read_exact(&mut payload)
            .await
            .map_err(|_| truncated())?;
        Ok(Some((header[0], payload)))
    }

    /// [`Self::recv`], failing if the guest stays silent for `limit`.
    pub(crate) async fn recv_within(
        &mut self,
        limit: Duration,
    ) -> Result<Option<(u8, Vec<u8>)>, OrchError> {
        tokio::time::timeout(limit, self.recv())
            .await
            .map_err(|_| unresponsive())?
    }
}

fn truncated() -> OrchError {
    OrchError::Vmm("guest agent session ended in the middle of a frame".into())
}

fn stream_error(error: std::io::Error) -> OrchError {
    OrchError::Vmm(format!("guest agent session stream: {error}"))
}

fn unresponsive() -> OrchError {
    OrchError::Overloaded {
        message: "the guest did not respond in time; it may be paused or out of resources".into(),
        retry_after_secs: 5,
    }
}

/// The guest closed the session without answering. An agent built before
/// sessions existed has no listener, and the guest kernel refuses the stream.
pub(crate) fn no_reply() -> OrchError {
    OrchError::Unprocessable(
        "the guest agent in this VM did not answer; exec options, streaming and file \
         operations need an image built with the current agent"
            .into(),
    )
}

/// Turn the agent's report into an API error. The text comes from inside the
/// tenant's own guest, so it is bounded and stripped of control characters
/// before it is returned to that tenant.
pub(crate) fn guest_error(payload: &[u8]) -> OrchError {
    let error = SessionError::decode(payload);
    let message: String = error
        .message
        .chars()
        .filter(|c| !c.is_control())
        .take(300)
        .collect();
    match error.errno {
        ENOENT => OrchError::NotFound(message),
        EPERM | EACCES => OrchError::Forbidden(message),
        EEXIST | ENOTEMPTY | EROFS | ESRCH => OrchError::Conflict(message),
        EAGAIN => OrchError::Overloaded {
            message,
            retry_after_secs: 1,
        },
        ENOTDIR | EISDIR | EINVAL | ENAMETOOLONG | E2BIG | ELOOP => OrchError::BadRequest(message),
        ENOSPC | ENOSYS => OrchError::Unprocessable(message),
        // No errno: the VMM or the agent refused the session itself.
        _ => OrchError::Vmm(format!("guest agent session failed: {error}")),
    }
}

impl AgentSession {
    fn from_stream(stream: tokio::net::UnixStream, guard: Option<ActivityGuard>) -> Self {
        let (read, write) = stream.into_split();
        Self {
            reader: SessionReader { half: read },
            writer: SessionWriter { half: write },
            guard,
        }
    }

    /// Open a session on a running, locally owned VM and send its request.
    /// The session attaches only to the runtime of the VM record that was
    /// authorised, never to whatever VM holds its id by then.
    pub(crate) async fn open(
        state: &AppState,
        authorised: &VmRecord,
        request: SessionOpen,
    ) -> Result<Self, OrchError> {
        let vm_id = authorised.id;
        let payload = request
            .finish()
            .map_err(|error| OrchError::BadRequest(error.to_string()))?;
        let guard = state.activity.begin_session(vm_id)?;
        let supervisor = Arc::clone(&state.supervisor);
        let check_state = state.clone();
        let authorised = authorised.clone();
        let stream = tokio::task::spawn_blocking(move || {
            supervisor.attach_agent(vm_id, || {
                crate::ops::ensure_authorised_incarnation(&check_state, &authorised)
            })
        })
        .await
        .map_err(|error| OrchError::Internal(format!("join: {error}")))??;
        stream.set_nonblocking(true).map_err(stream_error)?;
        let stream = tokio::net::UnixStream::from_std(stream).map_err(stream_error)?;
        let mut session = Self::from_stream(stream, Some(guard));
        crate::api::ensure_command_requested()?;
        session
            .writer
            .send(FRAME_OPEN, &payload)
            .await
            .map_err(stream_error)?;
        Ok(session)
    }

    /// Read to the end of a file operation. Returns the count the agent
    /// reported and every `OUT` payload, which must fit in `out_limit`.
    pub(crate) async fn finish(&mut self, out_limit: usize) -> Result<(u64, Vec<u8>), OrchError> {
        let mut out = Vec::new();
        loop {
            match self.reader.recv_within(SESSION_IDLE_TIMEOUT).await? {
                Some((FRAME_OUT, payload)) => {
                    if out.len() + payload.len() > out_limit {
                        return Err(OrchError::Unprocessable(
                            "the result is too large to return in one response".into(),
                        ));
                    }
                    out.extend_from_slice(&payload);
                }
                Some((FRAME_OK, payload)) => {
                    let count = decode_u64(&payload).ok_or_else(|| {
                        OrchError::Vmm("guest agent sent a malformed OK frame".into())
                    })?;
                    return Ok((count, out));
                }
                Some((FRAME_ERROR, payload)) => return Err(guest_error(&payload)),
                Some(_) => {}
                None => return Err(no_reply()),
            }
        }
    }
}

/// A command to run in a guest.
#[derive(Debug, Clone, Default)]
pub(crate) struct ExecSpec {
    /// A shell command line. Exactly one of this and `argv` is set.
    pub(crate) command: Option<String>,
    /// An argument vector, run without a shell.
    pub(crate) argv: Vec<String>,
    pub(crate) env: Vec<(String, String)>,
    pub(crate) cwd: Option<String>,
    pub(crate) stdin: Option<Vec<u8>>,
    pub(crate) uid: Option<u32>,
    pub(crate) gid: Option<u32>,
    /// Leave the command running and return as soon as it has started.
    pub(crate) background: bool,
    /// Where a background command's output goes. Discarded when absent.
    pub(crate) log_path: Option<String>,
    /// Track a background command under this id, so its status and output
    /// can be read later. See [`SessionOp::ExecStart`].
    pub(crate) exec_id: Option<String>,
}

impl ExecSpec {
    pub(crate) fn to_open(&self) -> SessionOpen {
        let tracked = self.background && self.exec_id.is_some();
        let mut open = SessionOpen::new(if tracked {
            SessionOp::ExecStart
        } else {
            SessionOp::Exec
        });
        if let (true, Some(id)) = (tracked, &self.exec_id) {
            open = open.text(FIELD_EXEC_ID, id);
        }
        if let Some(command) = &self.command {
            open = open.text(FIELD_COMMAND, command);
        }
        for arg in &self.argv {
            open = open.text(FIELD_ARG, arg);
        }
        for (name, value) in &self.env {
            open = open.text(FIELD_ENV, &format!("{name}={value}"));
        }
        if let Some(cwd) = &self.cwd {
            open = open.text(FIELD_CWD, cwd);
        }
        let mut flags = 0;
        if self.stdin.is_some() && !self.background {
            flags |= FLAG_STDIN;
        }
        if self.background {
            if !tracked {
                flags |= FLAG_DETACH;
            }
            if let Some(path) = &self.log_path {
                open = open.text(FIELD_PATH, path);
            }
        }
        if flags != 0 {
            open = open.u32(FIELD_FLAGS, flags);
        }
        if let Some(uid) = self.uid {
            open = open.u32(FIELD_UID, uid);
        }
        if let Some(gid) = self.gid {
            open = open.u32(FIELD_GID, gid);
        }
        open
    }
}

/// What a running command reports, in order. `Exited`, `TimedOut` and
/// `Failed` are final.
#[derive(Debug)]
pub(crate) enum ExecEvent {
    Started {
        pid: u32,
    },
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exited {
        exit_code: i32,
        duration_ms: u64,
    },
    TimedOut {
        duration_ms: u64,
    },
    Failed(OrchError),
    /// The agent does not know tracked commands and started nothing.
    TrackingUnsupported,
}

/// Run the session's command and report its progress on the returned
/// channel. Dropping the receiver, or running past `timeout`, closes the
/// session, and the agent kills the command's process group.
pub(crate) fn spawn_exec(
    session: AgentSession,
    spec: &ExecSpec,
    timeout: Duration,
) -> mpsc::Receiver<ExecEvent> {
    let (tx, rx) = mpsc::channel(EXEC_EVENT_BUFFER);
    let stdin = if spec.background {
        None
    } else {
        spec.stdin.clone()
    };
    let background = spec.background;
    let tracked = spec.background && spec.exec_id.is_some();
    tokio::spawn(async move {
        let AgentSession {
            mut reader,
            mut writer,
            guard,
        } = session;
        let _guard = guard;
        let started = Instant::now();
        let elapsed = |started: Instant| started.elapsed().as_millis() as u64;
        // The writer must outlive the command even when there is no input:
        // closing its half would look like a hangup to the agent.
        let input = tokio::spawn(async move {
            if let Some(bytes) = stdin {
                // The command may exit without reading all of its input.
                if writer.send_data(&bytes).await.is_ok() {
                    let _ = writer.send(FRAME_END, &[]).await;
                }
            }
            writer
        });
        let deadline = tokio::time::Instant::now() + timeout;
        let mut got_reply = false;
        let last = loop {
            let frame = tokio::select! {
                frame = reader.recv() => frame,
                () = tokio::time::sleep_until(deadline) => {
                    break Some(ExecEvent::TimedOut { duration_ms: elapsed(started) });
                }
                () = tx.closed() => break None,
            };
            let event = match frame {
                Ok(Some((FRAME_STARTED, payload))) => match decode_u32(&payload) {
                    Some(pid) => ExecEvent::Started { pid },
                    None => break Some(malformed("STARTED")),
                },
                Ok(Some((FRAME_OUT, payload))) => ExecEvent::Stdout(payload),
                Ok(Some((FRAME_ERR, payload))) => ExecEvent::Stderr(payload),
                Ok(Some((FRAME_EXIT, payload))) => match decode_u32(&payload) {
                    Some(code) => {
                        break Some(ExecEvent::Exited {
                            exit_code: code as i32,
                            duration_ms: elapsed(started),
                        })
                    }
                    None => break Some(malformed("EXIT")),
                },
                Ok(Some((FRAME_ERROR, payload))) => {
                    if tracked && !got_reply && SessionError::decode(&payload).errno == ENOSYS {
                        break Some(ExecEvent::TrackingUnsupported);
                    }
                    break Some(ExecEvent::Failed(guest_error(&payload)));
                }
                // A tracked command's start ends with OK once it runs.
                Ok(Some((FRAME_OK, _))) if tracked && got_reply => break None,
                Ok(Some(_)) => continue,
                // A background command's session ends once it has started.
                Ok(None) if background && got_reply => break None,
                Ok(None) if got_reply => {
                    break Some(ExecEvent::Failed(OrchError::Vmm(
                        "guest agent session ended before the command exited".into(),
                    )))
                }
                Ok(None) => break Some(ExecEvent::Failed(no_reply())),
                Err(error) => break Some(ExecEvent::Failed(error)),
            };
            got_reply = true;
            if tx.send(event).await.is_err() {
                break None;
            }
        };
        if let Some(event) = last {
            let _ = tx.send(event).await;
        }
        input.abort();
    });
    rx
}

fn malformed(frame: &str) -> ExecEvent {
    ExecEvent::Failed(OrchError::Vmm(format!(
        "guest agent sent a malformed {frame} frame"
    )))
}

/// Decodes a byte stream that is delivered in arbitrary pieces as UTF-8
/// text, holding back a character split across two pieces. Invalid bytes
/// become U+FFFD, as `String::from_utf8_lossy` would make them.
#[derive(Debug, Default)]
pub(crate) struct Utf8Chunks {
    held: Vec<u8>,
}

impl Utf8Chunks {
    pub(crate) fn push(&mut self, bytes: &[u8]) -> String {
        self.held.extend_from_slice(bytes);
        // Hold back the longest suffix that is the start of a character. A
        // character is at most four bytes, so such a suffix is at most three.
        let len = self.held.len();
        let keep = (1..=len.min(3))
            .rev()
            .find(|&tail| {
                matches!(
                    std::str::from_utf8(&self.held[len - tail..]),
                    Err(error) if error.valid_up_to() == 0 && error.error_len().is_none()
                )
            })
            .unwrap_or(0);
        let split = len - keep;
        let text = String::from_utf8_lossy(&self.held[..split]).into_owned();
        self.held.drain(..split);
        text
    }

    /// The text of whatever was held back, at the end of the stream.
    pub(crate) fn finish(&mut self) -> String {
        let text = String::from_utf8_lossy(&self.held).into_owned();
        self.held.clear();
        text
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// A session whose other end the test plays the guest agent on.
    pub(crate) fn pair() -> (AgentSession, AgentSession) {
        let (host, guest) = tokio::net::UnixStream::pair().expect("socket pair");
        (
            AgentSession::from_stream(host, None),
            AgentSession::from_stream(guest, None),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tarit_proto::agent::FRAME_SIGNAL;

    async fn events(mut rx: mpsc::Receiver<ExecEvent>) -> Vec<ExecEvent> {
        let mut all = Vec::new();
        while let Some(event) = rx.recv().await {
            all.push(event);
        }
        all
    }

    #[test]
    fn exec_request_carries_every_option() {
        let spec = ExecSpec {
            argv: vec!["python3".into(), "-c".into(), "print(1)".into()],
            env: vec![("A".into(), "1".into())],
            cwd: Some("/work".into()),
            stdin: Some(b"in".to_vec()),
            uid: Some(1000),
            ..ExecSpec::default()
        };
        let payload = spec.to_open().finish().unwrap();
        assert_eq!(payload[0], SessionOp::Exec as u8);
        let text = String::from_utf8_lossy(&payload);
        for expected in ["python3", "print(1)", "A=1", "/work"] {
            assert!(text.contains(expected), "{expected} missing");
        }
        // Flags hold only STDIN; a foreground command has no log path.
        assert!(payload
            .windows(9)
            .any(|w| w == [FIELD_FLAGS, 0, 0, 0, 4, 0, 0, 0, FLAG_STDIN as u8]));

        let background = ExecSpec {
            command: Some("server".into()),
            stdin: Some(b"ignored".to_vec()),
            background: true,
            log_path: Some("/tmp/server.log".into()),
            ..ExecSpec::default()
        };
        let payload = background.to_open().finish().unwrap();
        assert!(payload
            .windows(9)
            .any(|w| w == [FIELD_FLAGS, 0, 0, 0, 4, 0, 0, 0, FLAG_DETACH as u8]));
        assert!(String::from_utf8_lossy(&payload).contains("/tmp/server.log"));
    }

    #[tokio::test]
    async fn a_command_streams_output_then_its_exit_code() {
        let (host, mut guest) = testing::pair();
        let spec = ExecSpec {
            command: Some("cat".into()),
            stdin: Some(b"typed".to_vec()),
            ..ExecSpec::default()
        };
        let rx = spawn_exec(host, &spec, Duration::from_secs(5));
        guest
            .writer
            .send(FRAME_STARTED, &7u32.to_be_bytes())
            .await
            .unwrap();
        // The host forwards standard input, then marks its end.
        let (kind, payload) = guest.reader.recv().await.unwrap().unwrap();
        assert_eq!((kind, payload.as_slice()), (FRAME_DATA, &b"typed"[..]));
        let (kind, _) = guest.reader.recv().await.unwrap().unwrap();
        assert_eq!(kind, FRAME_END);
        guest.writer.send(FRAME_OUT, b"typed").await.unwrap();
        guest.writer.send(FRAME_ERR, b"warn").await.unwrap();
        guest
            .writer
            .send(FRAME_EXIT, &(-1i32).to_be_bytes())
            .await
            .unwrap();
        let all = events(rx).await;
        assert!(matches!(all[0], ExecEvent::Started { pid: 7 }));
        assert!(matches!(&all[1], ExecEvent::Stdout(bytes) if bytes == b"typed"));
        assert!(matches!(&all[2], ExecEvent::Stderr(bytes) if bytes == b"warn"));
        assert!(matches!(all[3], ExecEvent::Exited { exit_code: -1, .. }));
        assert_eq!(all.len(), 4);
    }

    #[tokio::test]
    async fn a_timeout_closes_the_session_so_the_agent_kills_the_command() {
        let (host, mut guest) = testing::pair();
        let spec = ExecSpec {
            command: Some("sleep 600".into()),
            ..ExecSpec::default()
        };
        let rx = spawn_exec(host, &spec, Duration::from_millis(50));
        guest
            .writer
            .send(FRAME_STARTED, &1u32.to_be_bytes())
            .await
            .unwrap();
        let all = events(rx).await;
        assert!(matches!(all.last(), Some(ExecEvent::TimedOut { .. })));
        // The guest sees the stream close; that is its signal to kill.
        assert!(guest.reader.recv().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn dropping_the_receiver_closes_the_session() {
        let (host, mut guest) = testing::pair();
        let spec = ExecSpec {
            command: Some("sleep 600".into()),
            ..ExecSpec::default()
        };
        let rx = spawn_exec(host, &spec, Duration::from_secs(600));
        drop(rx);
        let closed = tokio::time::timeout(Duration::from_secs(5), guest.reader.recv()).await;
        assert!(closed.unwrap().unwrap().is_none());
    }

    #[tokio::test]
    async fn a_guest_without_the_session_listener_is_reported_as_such() {
        let (host, guest) = testing::pair();
        let spec = ExecSpec {
            command: Some("true".into()),
            ..ExecSpec::default()
        };
        let rx = spawn_exec(host, &spec, Duration::from_secs(5));
        drop(guest);
        let all = events(rx).await;
        assert!(
            matches!(&all[..], [ExecEvent::Failed(OrchError::Unprocessable(message))] if message.contains("current agent"))
        );
    }

    #[tokio::test]
    async fn a_background_command_ends_after_it_starts() {
        let (host, mut guest) = testing::pair();
        let spec = ExecSpec {
            command: Some("server".into()),
            background: true,
            ..ExecSpec::default()
        };
        let rx = spawn_exec(host, &spec, Duration::from_secs(5));
        guest
            .writer
            .send(FRAME_STARTED, &42u32.to_be_bytes())
            .await
            .unwrap();
        drop(guest);
        let all = events(rx).await;
        assert!(matches!(&all[..], [ExecEvent::Started { pid: 42 }]));
    }

    #[tokio::test]
    async fn guest_errors_map_to_the_matching_http_status() {
        for (errno, status) in [
            (ENOENT, 404),
            (EACCES, 403),
            (EEXIST, 409),
            (EISDIR, 400),
            (ENOSPC, 422),
        ] {
            let error = guest_error(&SessionError::encode(errno, "open: failed\n\u{7}"));
            assert_eq!(error.http_status(), status, "errno {errno}");
            assert!(!error.to_string().contains('\u{7}'));
        }
        // A refusal by the VMM itself is not the caller's mistake.
        let error = guest_error(&SessionError::encode(0, "agent sessions need a running VM"));
        assert!(matches!(error, OrchError::Vmm(_)));
    }

    #[tokio::test]
    async fn finish_collects_output_until_ok_and_bounds_it() {
        let (mut host, mut guest) = testing::pair();
        guest.writer.send(FRAME_OUT, b"abc").await.unwrap();
        guest.writer.send(FRAME_SIGNAL, b"?").await.unwrap(); // ignored
        guest.writer.send(FRAME_OUT, b"def").await.unwrap();
        guest
            .writer
            .send(FRAME_OK, &2u64.to_be_bytes())
            .await
            .unwrap();
        assert_eq!(host.finish(16).await.unwrap(), (2, b"abcdef".to_vec()));

        let (mut host, mut guest) = testing::pair();
        guest.writer.send(FRAME_OUT, b"abcdef").await.unwrap();
        assert!(matches!(
            host.finish(4).await,
            Err(OrchError::Unprocessable(_))
        ));

        let (mut host, guest) = testing::pair();
        drop(guest);
        assert!(matches!(
            host.finish(4).await,
            Err(OrchError::Unprocessable(_))
        ));
    }

    #[test]
    fn text_split_inside_a_character_is_not_corrupted() {
        let text = "héllo, 世界 🚀";
        let bytes = text.as_bytes();
        for split in 0..=bytes.len() {
            let mut chunks = Utf8Chunks::default();
            let mut out = chunks.push(&bytes[..split]);
            out.push_str(&chunks.push(&bytes[split..]));
            out.push_str(&chunks.finish());
            assert_eq!(out, text, "split at {split}");
        }
        // Bytes that are not text still come out, as replacement characters.
        let mut chunks = Utf8Chunks::default();
        let mut out = chunks.push(&[b'a', 0xff, b'b', 0xe4]);
        out.push_str(&chunks.finish());
        assert_eq!(out, "a\u{fffd}b\u{fffd}");
    }
    /// Like a terminal or SSH attach, a session opens the runtime of the VM
    /// record that was authorised and never one that has since taken its id
    /// under another owner or incarnation.
    #[test]
    fn a_session_attaches_only_to_the_authorised_vm_record() {
        use std::os::unix::net::UnixListener;
        use tarit_types::{Timestamp, VmStatus};

        let (state, _writes) = crate::api::tests::test_state_with_audit();
        let id = uuid::Uuid::new_v4();
        crate::api::tests::insert_vm(&state, id, "tenant-a", VmStatus::Running);
        let authorised = state.vm_cache.read().unwrap().get(&id).unwrap().clone();
        let socket = std::path::PathBuf::from(format!("/tmp/tarit-agent-bind-{id}.sock"));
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
        let runtime = crate::api::tests::test_runtime();
        let open = || {
            runtime.block_on(AgentSession::open(
                &state,
                &authorised,
                SessionOpen::new(SessionOp::Stat).text(FIELD_PATH, "/"),
            ))
        };
        for (owner_key, created_at) in [
            (Some("tenant-b".to_string()), authorised.created_at),
            (
                authorised.owner_key.clone(),
                authorised.created_at + time::SignedDuration::seconds(1),
            ),
        ] {
            set_record(owner_key, created_at);
            assert!(
                matches!(open(), Err(OrchError::NotFound(_))),
                "a reassigned id answers like a VM the caller does not own"
            );
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock,
                "the reassigned VM's runtime must never be opened"
            );
        }
        // Control: with the authorised record back the same open reaches the
        // runtime, so the refusals above came from the binding.
        set_record(authorised.owner_key.clone(), authorised.created_at);
        listener.set_nonblocking(false).unwrap();
        let server = std::thread::spawn(move || {
            drop(listener.accept().unwrap());
            listener
        });
        let _ = open();
        let listener = server.join().unwrap();

        // The id is rebound once the session has connected; the check after
        // the connect waits for that, so the order is fixed, and must drop
        // the connection.
        let (rebound_tx, rebound_rx) = std::sync::mpsc::channel();
        let cache = std::sync::Arc::clone(&state.vm_cache);
        let server = std::thread::spawn(move || {
            use std::io::Read;
            let (mut connected, _) = listener.accept().unwrap();
            cache.write().unwrap().get_mut(&id).unwrap().owner_key = Some("tenant-b".into());
            // Set this before letting the client reject and close the socket.
            // macOS can reject setsockopt on a socket the peer already closed.
            connected
                .set_read_timeout(Some(std::time::Duration::from_secs(1)))
                .unwrap();
            let _ = rebound_tx.send(());
            let mut received = [0_u8; 64];
            connected.read(&mut received).unwrap_or(0)
        });
        let checks = std::cell::Cell::new(0);
        let refused = state.supervisor.attach_agent(id, || {
            checks.set(checks.get() + 1);
            if checks.get() == 2 {
                rebound_rx.recv().unwrap();
            }
            crate::ops::ensure_authorised_incarnation(&state, &authorised)
        });
        assert!(
            matches!(refused, Err(OrchError::NotFound(_))),
            "a connection to a VM rebound while connecting is dropped"
        );
        assert_eq!(
            server.join().unwrap(),
            0,
            "the rebound VM's runtime must receive nothing, not the attach request"
        );
        let _ = std::fs::remove_file(&socket);
    }
}
