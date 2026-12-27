//! Host side of the vsock exec channel.
//!
//! The virtio-vsock device bridges the guest agent's outbound connection (guest
//! -> host CID 2, port 1024) to a per-VM Unix control socket. This module binds
//! that socket, accepts the guest's connection, and runs exec commands over it.
//! Newer guests advertise a chunked protocol with explicit stdout/stderr frames;
//! older guests stay on the legacy line protocol.

#![cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]

use crate::controller::AGENT_READY_LINE;
use crate::gc::OwnedScratchFile;
use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use vmm_devices::virtio::vsock_io_loop::{pump_diag_counters, PERF_DIAG_TARGET};
use vmm_sys_util::eventfd::EventFd;

const CHUNKED_CAPABILITY_LINE: &str = "VMM_VSOCK_EXEC_PROTO=2";
const ACCEPT_POLL_TIMEOUT: i32 = 250;
const CONNECT_READY_TIMEOUT: Duration = Duration::from_millis(500);
const CAPABILITY_PROBE_TIMEOUT: Duration = Duration::from_millis(25);
const EXEC_IO_TIMEOUT: Duration = Duration::from_millis(200);
const EXEC_ACC_TAIL_CAP: usize = 64 * 1024;
const EXEC_FRAME_MAGIC: &[u8; 4] = b"VEX2";
const EXEC_FRAME_VERSION: u8 = 2;
const EXEC_FRAME_HEADER_LEN: usize = 10;
const EXEC_FRAME_MAX_PAYLOAD: usize = 1024 * 1024;
const EXEC_CHUNK_MAX_BYTES: usize = 64 * 1024;
const EXEC_SPOOL_MEMORY_CAP: usize = 512 * 1024;
// JSON can escape one output byte as six bytes. Keep enough headroom for the
// response envelope so every successful aggregated Exec response is frameable.
const EXEC_OUTPUT_MAX_BYTES: usize = (tarit_proto::MAX_API_FRAME_LEN - 64 * 1024) / 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecProtocol {
    MarkerV1,
    ChunkedV2,
}

impl ExecProtocol {
    fn diag_label(self) -> &'static str {
        match self {
            Self::MarkerV1 => "v1",
            Self::ChunkedV2 => "v2",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum ExecFrameKind {
    Request = 1,
    Start = 2,
    Stdout = 3,
    Stderr = 4,
    Exit = 5,
    Error = 6,
}

impl ExecFrameKind {
    fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Request),
            2 => Some(Self::Start),
            3 => Some(Self::Stdout),
            4 => Some(Self::Stderr),
            5 => Some(Self::Exit),
            6 => Some(Self::Error),
            _ => None,
        }
    }
}

/// Timestamps of one exec on the framed channel. Recorded unconditionally
/// (a few `Instant::now()` calls) and logged only when the opt-in
/// [`PERF_DIAG_TARGET`] is enabled; nothing reads them to make a decision.
/// START and EXIT are host parse times: a delayed guest-to-host path that
/// delivers both frames together shows up in request->START, not START->EXIT.
#[derive(Debug, Default)]
struct ExecTrace {
    request_written: Option<Instant>,
    wake_ok: Option<bool>,
    started: Option<Instant>,
    exited: Option<Instant>,
}

fn micros_between(from: Option<Instant>, to: Option<Instant>) -> String {
    match (from, to) {
        (Some(from), Some(to)) => to.saturating_duration_since(from).as_micros().to_string(),
        _ => "-".into(),
    }
}

struct ExecConnection {
    id: u64,
    protocol: ExecProtocol,
    stream: UnixStream,
}

/// The exact filesystem entry created by `UnixListener::bind`.
///
/// A pathname Unix socket survives after its listener closes. Track its inode
/// so teardown removes only the socket this channel created and refuses a path
/// that was replaced while the VM was running.
struct OwnedControlSocket {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl OwnedControlSocket {
    fn claim(path: &Path) -> std::io::Result<Self> {
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.file_type().is_socket() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "bound control path is not a Unix socket: {}",
                    path.display()
                ),
            ));
        }
        Ok(Self {
            path: path.to_path_buf(),
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    fn remove(&self) -> std::io::Result<bool> {
        let metadata = match std::fs::symlink_metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        if !metadata.file_type().is_socket()
            || metadata.dev() != self.device
            || metadata.ino() != self.inode
        {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing to unlink replaced control socket: {}",
                    self.path.display()
                ),
            ));
        }
        std::fs::remove_file(&self.path)?;
        Ok(true)
    }
}

impl Drop for OwnedControlSocket {
    fn drop(&mut self) {
        match self.remove() {
            // The VM's runtime-directory guard removes the directory.
            Ok(_) => {}
            Err(error) => {
                log::warn!(
                    "remove vsock control socket {}: {error}",
                    self.path.display()
                );
            }
        }
    }
}

/// A live exec channel over vsock. Holds the accepted guest connection (if the
/// agent has dialed) and re-accepts on reconnect.
pub struct VsockExecChannel {
    _control_socket: Option<OwnedControlSocket>,
    stream: Arc<Mutex<Option<ExecConnection>>>,
    connected: Arc<Condvar>,
    stop: Arc<AtomicBool>,
    pump_wake: Option<EventFd>,
    /// Wakes the accept thread so teardown does not wait out its poll timeout.
    accept_wake: Option<EventFd>,
    handle: Mutex<Option<JoinHandle<()>>>,
    exec_gate: Mutex<()>,
    next_request_id: AtomicU64,
    initial_connect_waited: AtomicBool,
}

/// Why a vsock exec did not return a result. The split matters because exec is
/// not replay-safe: once the command line reached the guest, re-sending it on
/// another channel risks running it twice.
#[derive(Debug)]
pub enum VsockExecError {
    /// The command line was not delivered. Retrying on serial is safe.
    NotDelivered(String),
    /// The command was (or may have been) delivered but the exchange did not
    /// complete. The guest may still run it; do not re-send.
    Ambiguous(String),
}

impl std::fmt::Display for VsockExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotDelivered(e) => write!(f, "not delivered: {e}"),
            Self::Ambiguous(e) => write!(f, "ambiguous after dispatch: {e}"),
        }
    }
}

enum RunExecOutcome {
    Completed((i32, String, String, u64)),
    TimedOut {
        started: bool,
        stdout: String,
        stderr: String,
        duration_ms: u64,
    },
    WriteFailed(String),
    TransportFailed(String),
}

struct ExecFrame {
    kind: ExecFrameKind,
    payload: Vec<u8>,
}

struct OutputSpool {
    owned: OwnedScratchFile,
    writer: File,
}

impl Drop for OutputSpool {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_file(self.owned.path()) {
            if error.kind() != ErrorKind::NotFound {
                log::warn!("remove exec spool {}: {error}", self.owned.path().display());
            }
        }
    }
}

struct OutputSink {
    memory: Vec<u8>,
    spool: Option<OutputSpool>,
}

struct ExecOutputs {
    stdout: OutputSink,
    stderr: OutputSink,
    total_bytes: usize,
}

impl OutputSink {
    fn new() -> Self {
        Self {
            memory: Vec::new(),
            spool: None,
        }
    }

    fn append(&mut self, label: &str, bytes: &[u8]) -> std::io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        if self.spool.is_none()
            && self.memory.len().saturating_add(bytes.len()) > EXEC_SPOOL_MEMORY_CAP
        {
            let path = crate::controller::unique_runtime_file_path("vsock-exec", label)
                .map_err(|error| std::io::Error::other(error.to_string()))?;
            let owned = OwnedScratchFile::create_new(path)?;
            let writer = match owned.file().try_clone() {
                Ok(writer) => writer,
                Err(error) => {
                    let _ = std::fs::remove_file(owned.path());
                    return Err(error);
                }
            };
            self.spool = Some(OutputSpool { owned, writer });
            let Some(spool) = self.spool.as_mut() else {
                return Err(std::io::Error::other("exec spool initialization failed"));
            };
            spool.writer.write_all(&self.memory)?;
            self.memory.clear();
        }
        if let Some(spool) = self.spool.as_mut() {
            spool.writer.write_all(bytes)?;
        } else {
            self.memory.extend_from_slice(bytes);
        }
        Ok(())
    }

    fn finish(mut self) -> std::io::Result<String> {
        if let Some(mut spool) = self.spool.take() {
            spool.writer.flush()?;
            spool.writer.seek(SeekFrom::Start(0))?;
            let mut bytes = Vec::new();
            spool.writer.read_to_end(&mut bytes)?;
            drop(spool);
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        } else {
            Ok(String::from_utf8_lossy(&self.memory).into_owned())
        }
    }
}

impl ExecOutputs {
    fn new() -> Self {
        Self {
            stdout: OutputSink::new(),
            stderr: OutputSink::new(),
            total_bytes: 0,
        }
    }

    fn stdout(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.account(bytes.len())?;
        self.stdout.append("stdout", bytes)
    }

    fn stderr(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.account(bytes.len())?;
        self.stderr.append("stderr", bytes)
    }

    fn account(&mut self, len: usize) -> std::io::Result<()> {
        self.total_bytes = self
            .total_bytes
            .checked_add(len)
            .ok_or_else(|| std::io::Error::other("exec output length overflow"))?;
        if self.total_bytes > EXEC_OUTPUT_MAX_BYTES {
            return Err(std::io::Error::other(format!(
                "exec output exceeds {} MiB limit",
                EXEC_OUTPUT_MAX_BYTES / (1024 * 1024)
            )));
        }
        Ok(())
    }

    fn finish(self) -> Result<(String, String), String> {
        let stdout = self.stdout.finish().map_err(|error| error.to_string())?;
        let stderr = self.stderr.finish().map_err(|error| error.to_string())?;
        Ok((stdout, stderr))
    }
}

/// A control socket bound and owned, not yet served. Binding creates a file,
/// which can take milliseconds on a busy filesystem; a migration destination
/// binds before the guest's blackout. Dropped unserved, it removes the socket.
pub struct BoundControlSocket {
    listener: UnixListener,
    owned: OwnedControlSocket,
}

impl BoundControlSocket {
    pub fn bind(path: &Path) -> std::io::Result<Self> {
        let listener = UnixListener::bind(path)?;
        let owned = OwnedControlSocket::claim(path)?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener, owned })
    }

    pub fn path(&self) -> &Path {
        &self.owned.path
    }
}

impl VsockExecChannel {
    pub fn bind(control_socket: &Path) -> std::io::Result<Arc<Self>> {
        Self::bind_with_pump_wake(control_socket, None)
    }

    pub fn bind_with_pump_wake(
        control_socket: &Path,
        pump_wake: Option<EventFd>,
    ) -> std::io::Result<Arc<Self>> {
        Self::serve(BoundControlSocket::bind(control_socket)?, pump_wake)
    }

    /// Serve the guest agent on a control socket bound earlier.
    pub fn serve(
        bound: BoundControlSocket,
        pump_wake: Option<EventFd>,
    ) -> std::io::Result<Arc<Self>> {
        let BoundControlSocket {
            listener,
            owned: control_socket,
        } = bound;

        let stream = Arc::new(Mutex::new(None));
        let connected = Arc::new(Condvar::new());
        let stop = Arc::new(AtomicBool::new(false));
        let next_connection_id = Arc::new(AtomicU64::new(1));
        let stream_t = Arc::clone(&stream);
        let connected_t = Arc::clone(&connected);
        let stop_t = Arc::clone(&stop);
        let next_connection_id_t = Arc::clone(&next_connection_id);

        let listener_fd = listener.as_raw_fd();
        let accept_wake = EventFd::new(libc::EFD_NONBLOCK)?;
        let accept_wake_fd = accept_wake.as_raw_fd();
        let handle = std::thread::Builder::new()
            .name("vsock-exec-accept".into())
            .spawn(move || {
                // This thread reads the guest agent's handshake bytes.
                vmm_jailer::seccomp::SeccompProfile::helper().install_or_exit();
                while !stop_t.load(Ordering::Relaxed) {
                    let mut pfds = [
                        libc::pollfd {
                            fd: listener_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: accept_wake_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    // SAFETY: `pfds` holds two initialized pollfds; the
                    // listener and wake fds outlive this thread, which Drop
                    // joins before either is closed.
                    if unsafe { libc::poll(pfds.as_mut_ptr(), 2, ACCEPT_POLL_TIMEOUT) } <= 0
                        || pfds[0].revents == 0
                    {
                        continue;
                    }
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let id = next_connection_id_t.fetch_add(1, Ordering::Relaxed);
                            match prepare_connection(stream, id) {
                                Ok(connection) => {
                                    log::info!(
                                        "vsock exec: guest agent connected (protocol={:?}, conn={})",
                                        connection.protocol,
                                        connection.id
                                    );
                                    let (diag_id, diag_proto) =
                                        (connection.id, connection.protocol.diag_label());
                                    *stream_t.lock().unwrap_or_else(|e| e.into_inner()) = Some(connection);
                                    connected_t.notify_all();
                                    // Logged after publication so it cannot delay a waiting exec.
                                    log::debug!(
                                        target: PERF_DIAG_TARGET,
                                        "perfdiag connect conn={diag_id} proto={diag_proto}"
                                    );
                                }
                                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                                Err(error) => {
                                    log::warn!("vsock exec: rejected guest connection: {error}");
                                }
                            }
                        }
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                        Err(_) => std::thread::sleep(Duration::from_millis(50)),
                    }
                }
            })?;

        Ok(Arc::new(Self {
            _control_socket: Some(control_socket),
            stream,
            connected,
            stop,
            pump_wake,
            accept_wake: Some(accept_wake),
            handle: Mutex::new(Some(handle)),
            exec_gate: Mutex::new(()),
            next_request_id: AtomicU64::new(1),
            initial_connect_waited: AtomicBool::new(false),
        }))
    }

    pub fn is_connected(&self) -> bool {
        self.stream
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// Give a newly booted guest one bounded opportunity to establish its
    /// framed exec channel before callers fall back to the boot UART. The wait
    /// is consumed at most once per VM, so an older agent that never dials
    /// vsock does not add latency to every command.
    pub fn wait_for_initial_connection(&self, timeout: Duration) -> bool {
        if self.is_connected() {
            return true;
        }
        if self.initial_connect_waited.swap(true, Ordering::AcqRel) {
            return self.is_connected();
        }
        self.wait_until_connected(timeout)
    }

    /// Block until the guest agent is connected or `timeout` passes, waking as
    /// soon as the accept thread publishes a connection.
    pub fn wait_until_connected(&self, timeout: Duration) -> bool {
        let guard = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        let (guard, _) = self
            .connected
            .wait_timeout_while(guard, timeout, |connection| connection.is_none())
            .unwrap_or_else(|e| e.into_inner());
        guard.is_some()
    }

    pub fn exec(
        &self,
        command: &str,
        timeout: Duration,
    ) -> Option<Result<(i32, String, String, u64), VsockExecError>> {
        let _exec_guard = self.exec_gate.lock().unwrap_or_else(|e| e.into_inner());
        let (connection_id, protocol, mut stream) = {
            let guard = self.stream.lock().unwrap_or_else(|e| e.into_inner());
            let connection = guard.as_ref()?;
            let connection_id = connection.id;
            let stream = match connection.stream.try_clone() {
                Ok(stream) => stream,
                Err(error) => {
                    drop(guard);
                    self.clear_connection(connection_id);
                    return Some(Err(VsockExecError::Ambiguous(format!(
                        "clone exec stream: {error}"
                    ))));
                }
            };
            (connection_id, connection.protocol, stream)
        };
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let diag = log::log_enabled!(target: PERF_DIAG_TARGET, log::Level::Debug);
        let pump_before = if diag {
            pump_diag_counters()
        } else {
            Default::default()
        };
        let exec_start = Instant::now();
        let mut trace = ExecTrace::default();
        let outcome = run_exec(
            &mut stream,
            protocol,
            request_id,
            command,
            timeout,
            self.pump_wake.as_ref(),
            &mut trace,
        );
        let outcome_label = if diag {
            match &outcome {
                RunExecOutcome::Completed(_) => "completed",
                RunExecOutcome::TimedOut { started: true, .. } => "timeout_started",
                RunExecOutcome::TimedOut { started: false, .. } => "timeout_unstarted",
                RunExecOutcome::WriteFailed(_) => "write_failed",
                RunExecOutcome::TransportFailed(_) => "transport_failed",
            }
        } else {
            ""
        };
        let (result, stream_intact) = match outcome {
            RunExecOutcome::Completed(result) => (Ok(result), true),
            RunExecOutcome::TimedOut {
                started: true,
                stdout,
                stderr,
                duration_ms,
            } => (Ok((-1, stdout, stderr, duration_ms)), false),
            RunExecOutcome::TimedOut { started: false, .. } => (
                Err(VsockExecError::Ambiguous(
                    "timed out before the guest acknowledged the command".into(),
                )),
                false,
            ),
            RunExecOutcome::WriteFailed(error) => (Err(VsockExecError::NotDelivered(error)), false),
            RunExecOutcome::TransportFailed(error) => {
                (Err(VsockExecError::Ambiguous(error)), false)
            }
        };
        if !stream_intact {
            self.clear_connection(connection_id);
        }
        if diag {
            let pump = pump_diag_counters().saturating_sub(pump_before);
            log::debug!(
                target: PERF_DIAG_TARGET,
                "perfdiag exec transport=vsock conn={connection_id} proto={} req={request_id} \
                 outcome={outcome_label} intact={stream_intact} write_us={} wake={} \
                 req_to_start_us={} start_to_exit_us={} total_us={} pump_wake={} pump_tx={} \
                 pump_timeout={} pump_timeout_reads={} pump_timeout_rx={}",
                protocol.diag_label(),
                micros_between(Some(exec_start), trace.request_written),
                match trace.wake_ok {
                    Some(true) => "ok",
                    Some(false) => "err",
                    None => "none",
                },
                micros_between(trace.request_written, trace.started),
                micros_between(trace.started, trace.exited),
                exec_start.elapsed().as_micros(),
                pump.wake,
                pump.tx,
                pump.timeout,
                pump.timeout_host_reads,
                pump.timeout_rx_delivered,
            );
        }
        Some(result)
    }

    fn clear_connection(&self, connection_id: u64) {
        let mut guard = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .as_ref()
            .is_some_and(|connection| connection.id == connection_id)
        {
            *guard = None;
        }
    }
}

impl Drop for VsockExecChannel {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(wake) = &self.accept_wake {
            let _ = wake.write(1);
        }
        if let Some(handle) = self.handle.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
    }
}

fn prepare_connection(
    mut stream: UnixStream,
    connection_id: u64,
) -> std::io::Result<ExecConnection> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(CONNECT_READY_TIMEOUT));
    let ready = read_text_line(&mut stream, CONNECT_READY_TIMEOUT)?
        .ok_or_else(|| std::io::Error::new(ErrorKind::TimedOut, "guest agent ready timeout"))?;
    if ready != AGENT_READY_LINE {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("unexpected vsock exec banner: {ready:?}"),
        ));
    }
    let _ = stream.set_read_timeout(Some(CAPABILITY_PROBE_TIMEOUT));
    let protocol = match read_text_line(&mut stream, CAPABILITY_PROBE_TIMEOUT)? {
        Some(line) if line == CHUNKED_CAPABILITY_LINE => ExecProtocol::ChunkedV2,
        Some(line) => {
            log::warn!("vsock exec: ignoring unexpected capability line {line:?}");
            ExecProtocol::MarkerV1
        }
        None => ExecProtocol::MarkerV1,
    };
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    Ok(ExecConnection {
        id: connection_id,
        protocol,
        stream,
    })
}

fn run_exec(
    stream: &mut UnixStream,
    protocol: ExecProtocol,
    request_id: u64,
    command: &str,
    timeout: Duration,
    pump_wake: Option<&EventFd>,
    trace: &mut ExecTrace,
) -> RunExecOutcome {
    let _ = stream.set_read_timeout(Some(EXEC_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(EXEC_IO_TIMEOUT));
    match protocol {
        ExecProtocol::MarkerV1 => run_exec_marker_v1(stream, command, timeout, pump_wake, trace),
        ExecProtocol::ChunkedV2 => {
            run_exec_chunked_v2(stream, request_id, command, timeout, pump_wake, trace)
        }
    }
}

fn run_exec_marker_v1(
    stream: &mut UnixStream,
    command: &str,
    timeout: Duration,
    pump_wake: Option<&EventFd>,
    trace: &mut ExecTrace,
) -> RunExecOutcome {
    let start = Instant::now();
    let deadline = start.checked_add(timeout).unwrap_or(start);
    let msg = format!("VMM_EXEC:{command}\n");
    if let Err(error) =
        write_all_before(stream, msg.as_bytes(), deadline).and_then(|_| stream.flush())
    {
        return RunExecOutcome::WriteFailed(format!("vsock exec write: {error}"));
    }
    trace.request_written = Some(Instant::now());
    if let Some(evt) = pump_wake {
        trace.wake_ok = Some(evt.write(1).is_ok());
    }

    let mut acc = Vec::new();
    let mut outputs = ExecOutputs::new();
    let mut started = false;
    let mut buf = [0u8; 4096];

    while start.elapsed() < timeout {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        if let Err(error) = stream.set_read_timeout(Some(remaining.min(EXEC_IO_TIMEOUT))) {
            return RunExecOutcome::TransportFailed(format!(
                "set vsock exec read timeout: {error}"
            ));
        }
        match stream.read(&mut buf) {
            Ok(0) => return RunExecOutcome::TransportFailed("vsock exec: peer closed".into()),
            Ok(read) => acc.extend_from_slice(&buf[..read]),
            Err(error)
                if error.kind() == ErrorKind::WouldBlock || error.kind() == ErrorKind::TimedOut =>
            {
                continue
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => {
                return RunExecOutcome::TransportFailed(format!("vsock exec read: {error}"));
            }
        }
        while let Some(pos) = acc.iter().position(|&byte| byte == b'\n') {
            let mut line: Vec<u8> = acc.drain(..=pos).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            let text = String::from_utf8_lossy(&line);
            if text == AGENT_READY_LINE || text == CHUNKED_CAPABILITY_LINE {
                continue;
            }
            if text == "VMM_EXEC_START" {
                started = true;
                trace.started.get_or_insert_with(Instant::now);
                continue;
            }
            if let Some(code) = text.strip_prefix("VMM_EXEC_EXIT=") {
                trace.exited = Some(Instant::now());
                let exit_code: i32 = code.trim().parse().unwrap_or(0);
                let (stdout, stderr) = match outputs.finish() {
                    Ok(outputs) => outputs,
                    Err(error) => return RunExecOutcome::TransportFailed(error),
                };
                return RunExecOutcome::Completed((
                    exit_code,
                    stdout,
                    stderr,
                    start.elapsed().as_millis() as u64,
                ));
            }
            if started {
                if let Err(error) = outputs.stdout(&line).and_then(|()| outputs.stdout(b"\n")) {
                    return RunExecOutcome::TransportFailed(error.to_string());
                }
            }
        }
        if let Err(error) = trim_exec_accumulator(&mut acc, started, &mut outputs) {
            return RunExecOutcome::TransportFailed(error.to_string());
        }
    }
    // Preserve a final unterminated output fragment on timeout. Once START was
    // observed, the accumulator contains guest stdout rather than control
    // protocol, and dropping it makes timeout diagnostics incomplete.
    if started && !acc.is_empty() {
        if let Err(error) = outputs.stdout(&acc) {
            return RunExecOutcome::TransportFailed(error.to_string());
        }
    }
    let (stdout, stderr) = match outputs.finish() {
        Ok(outputs) => outputs,
        Err(error) => return RunExecOutcome::TransportFailed(error),
    };
    RunExecOutcome::TimedOut {
        started,
        stdout,
        stderr,
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

fn run_exec_chunked_v2(
    stream: &mut UnixStream,
    request_id: u64,
    command: &str,
    timeout: Duration,
    pump_wake: Option<&EventFd>,
    trace: &mut ExecTrace,
) -> RunExecOutcome {
    let start = Instant::now();
    let deadline = start.checked_add(timeout).unwrap_or(start);
    let mut payload = Vec::with_capacity(12 + command.len());
    payload.extend_from_slice(&request_id.to_be_bytes());
    let command_len = match u32::try_from(command.len()) {
        Ok(length) => length,
        Err(_) => {
            return RunExecOutcome::WriteFailed("vsock exec command too large for protocol".into())
        }
    };
    payload.extend_from_slice(&command_len.to_be_bytes());
    payload.extend_from_slice(command.as_bytes());
    if let Err(error) = write_exec_frame_before(stream, ExecFrameKind::Request, &payload, deadline)
    {
        return RunExecOutcome::WriteFailed(format!("vsock exec frame write: {error}"));
    }
    trace.request_written = Some(Instant::now());
    if let Some(evt) = pump_wake {
        trace.wake_ok = Some(evt.write(1).is_ok());
    }

    let mut outputs = ExecOutputs::new();
    let mut started = false;

    loop {
        let frame = match read_exec_frame_before(stream, deadline) {
            Ok(Some(frame)) => frame,
            Ok(None) => {
                let (stdout, stderr) = match outputs.finish() {
                    Ok(outputs) => outputs,
                    Err(error) => return RunExecOutcome::TransportFailed(error),
                };
                return RunExecOutcome::TimedOut {
                    started,
                    stdout,
                    stderr,
                    duration_ms: start.elapsed().as_millis() as u64,
                };
            }
            Err(error) => return RunExecOutcome::TransportFailed(error),
        };
        match frame.kind {
            ExecFrameKind::Request => {
                return RunExecOutcome::TransportFailed("guest echoed an exec request frame".into())
            }
            ExecFrameKind::Start => {
                let frame_request_id = match parse_request_only_frame(&frame.payload) {
                    Ok(request_id) => request_id,
                    Err(error) => return RunExecOutcome::TransportFailed(error),
                };
                if frame_request_id != request_id {
                    return RunExecOutcome::TransportFailed(format!(
                        "unexpected exec start for request {frame_request_id} (wanted {request_id})"
                    ));
                }
                started = true;
                trace.started.get_or_insert_with(Instant::now);
            }
            ExecFrameKind::Stdout => {
                let (frame_request_id, bytes) = match parse_chunk_frame(&frame.payload) {
                    Ok(parsed) => parsed,
                    Err(error) => return RunExecOutcome::TransportFailed(error),
                };
                if frame_request_id != request_id {
                    return RunExecOutcome::TransportFailed(format!(
                        "unexpected stdout frame for request {frame_request_id} (wanted {request_id})"
                    ));
                }
                if !started {
                    return RunExecOutcome::TransportFailed(
                        "stdout chunk arrived before exec start".into(),
                    );
                }
                if let Err(error) = outputs.stdout(bytes) {
                    return RunExecOutcome::TransportFailed(error.to_string());
                }
            }
            ExecFrameKind::Stderr => {
                let (frame_request_id, bytes) = match parse_chunk_frame(&frame.payload) {
                    Ok(parsed) => parsed,
                    Err(error) => return RunExecOutcome::TransportFailed(error),
                };
                if frame_request_id != request_id {
                    return RunExecOutcome::TransportFailed(format!(
                        "unexpected stderr frame for request {frame_request_id} (wanted {request_id})"
                    ));
                }
                if !started {
                    return RunExecOutcome::TransportFailed(
                        "stderr chunk arrived before exec start".into(),
                    );
                }
                if let Err(error) = outputs.stderr(bytes) {
                    return RunExecOutcome::TransportFailed(error.to_string());
                }
            }
            ExecFrameKind::Exit => {
                let (frame_request_id, exit_code) = match parse_exit_frame(&frame.payload) {
                    Ok(parsed) => parsed,
                    Err(error) => return RunExecOutcome::TransportFailed(error),
                };
                if frame_request_id != request_id {
                    return RunExecOutcome::TransportFailed(format!(
                        "unexpected exec exit for request {frame_request_id} (wanted {request_id})"
                    ));
                }
                trace.exited = Some(Instant::now());
                let (stdout, stderr) = match outputs.finish() {
                    Ok(outputs) => outputs,
                    Err(error) => return RunExecOutcome::TransportFailed(error),
                };
                return RunExecOutcome::Completed((
                    exit_code,
                    stdout,
                    stderr,
                    start.elapsed().as_millis() as u64,
                ));
            }
            ExecFrameKind::Error => {
                let (frame_request_id, message) = match parse_error_frame(&frame.payload) {
                    Ok(parsed) => parsed,
                    Err(error) => return RunExecOutcome::TransportFailed(error),
                };
                if frame_request_id != request_id {
                    return RunExecOutcome::TransportFailed(format!(
                        "unexpected exec error for request {frame_request_id} (wanted {request_id})"
                    ));
                }
                return RunExecOutcome::TransportFailed(format!(
                    "guest vsock exec error: {message}"
                ));
            }
        }
    }
}

fn trim_exec_accumulator(
    acc: &mut Vec<u8>,
    started: bool,
    outputs: &mut ExecOutputs,
) -> std::io::Result<()> {
    if acc.len() <= EXEC_ACC_TAIL_CAP {
        return Ok(());
    }
    let drain_len = acc.len() - EXEC_ACC_TAIL_CAP;
    let drained: Vec<u8> = acc.drain(..drain_len).collect();
    if started {
        outputs.stdout(&drained)?;
    }
    Ok(())
}

fn read_text_line(stream: &mut UnixStream, timeout: Duration) -> std::io::Result<Option<String>> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now);
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        // The deadline bounds the whole line. A peer that trickles bytes
        // faster than any per-read timeout must not hold the accept thread.
        let now = Instant::now();
        if now >= deadline {
            return Ok(None);
        }
        stream.set_read_timeout(Some(deadline.saturating_duration_since(now)))?;
        match stream.read(&mut byte) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "peer closed while reading line",
                ))
            }
            Ok(1) => {
                if byte[0] == b'\n' {
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
                }
                line.push(byte[0]);
                if line.len() > EXEC_ACC_TAIL_CAP {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        "line exceeds vsock exec control limit",
                    ));
                }
            }
            Ok(_) => unreachable!("single-byte reads return at most one byte"),
            Err(error)
                if error.kind() == ErrorKind::WouldBlock || error.kind() == ErrorKind::TimedOut =>
            {
                continue
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
fn write_exec_frame(
    stream: &mut UnixStream,
    kind: ExecFrameKind,
    payload: &[u8],
) -> std::io::Result<()> {
    if payload.len() > EXEC_FRAME_MAX_PAYLOAD {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "vsock exec frame exceeds payload cap",
        ));
    }
    let len = u32::try_from(payload.len()).map_err(|_| {
        std::io::Error::new(
            ErrorKind::InvalidInput,
            "vsock exec payload length overflow",
        )
    })?;
    let mut header = [0u8; EXEC_FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(EXEC_FRAME_MAGIC);
    header[4] = EXEC_FRAME_VERSION;
    header[5] = kind as u8;
    header[6..10].copy_from_slice(&len.to_be_bytes());
    stream.write_all(&header)?;
    stream.write_all(payload)?;
    stream.flush()
}

fn write_exec_frame_before(
    stream: &mut UnixStream,
    kind: ExecFrameKind,
    payload: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "exec frame too large"))?;
    let mut header = [0u8; EXEC_FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(EXEC_FRAME_MAGIC);
    header[4] = EXEC_FRAME_VERSION;
    header[5] = kind as u8;
    header[6..10].copy_from_slice(&len.to_be_bytes());
    write_all_before(stream, &header, deadline)?;
    write_all_before(stream, payload, deadline)?;
    stream.flush()
}

fn write_all_before(
    stream: &mut UnixStream,
    mut bytes: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    while !bytes.is_empty() {
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "exec write deadline exceeded",
            ));
        }
        stream.set_write_timeout(Some(
            deadline.saturating_duration_since(now).min(EXEC_IO_TIMEOUT),
        ))?;
        match stream.write(bytes) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "exec stream accepted zero bytes",
                ))
            }
            Ok(written) => bytes = &bytes[written..],
            Err(error)
                if error.kind() == ErrorKind::WouldBlock
                    || error.kind() == ErrorKind::TimedOut
                    || error.kind() == ErrorKind::Interrupted =>
            {
                continue
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn read_exec_frame_before(
    stream: &mut UnixStream,
    deadline: Instant,
) -> Result<Option<ExecFrame>, String> {
    let mut header = [0u8; EXEC_FRAME_HEADER_LEN];
    if !read_exact_before(stream, &mut header, deadline)? {
        return Ok(None);
    }
    if &header[0..4] != EXEC_FRAME_MAGIC {
        return Err("bad vsock exec frame magic".into());
    }
    if header[4] != EXEC_FRAME_VERSION {
        return Err(format!(
            "unsupported vsock exec frame version {}",
            header[4]
        ));
    }
    let kind = ExecFrameKind::from_u8(header[5])
        .ok_or_else(|| format!("unknown vsock exec frame kind {}", header[5]))?;
    let len = usize::try_from(u32::from_be_bytes(header[6..10].try_into().unwrap()))
        .map_err(|_| "vsock exec frame length overflow".to_string())?;
    if len > EXEC_FRAME_MAX_PAYLOAD {
        return Err(format!("vsock exec frame payload too large: {len}"));
    }
    let mut payload = vec![0u8; len];
    if !read_exact_before(stream, &mut payload, deadline)? {
        return Ok(None);
    }
    Ok(Some(ExecFrame { kind, payload }))
}

fn read_exact_before(
    stream: &mut UnixStream,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> Result<bool, String> {
    while !bytes.is_empty() {
        let now = Instant::now();
        if now >= deadline {
            return Ok(false);
        }
        let remaining = deadline.saturating_duration_since(now);
        stream
            .set_read_timeout(Some(remaining.min(EXEC_IO_TIMEOUT)))
            .map_err(|error| format!("set vsock exec read timeout: {error}"))?;
        match stream.read(bytes) {
            Ok(0) => return Err("vsock exec: peer closed".into()),
            Ok(read) => bytes = &mut bytes[read..],
            Err(error)
                if error.kind() == ErrorKind::WouldBlock || error.kind() == ErrorKind::TimedOut =>
            {
                continue
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(format!("vsock exec read: {error}")),
        }
    }
    Ok(true)
}

fn parse_request_only_frame(payload: &[u8]) -> Result<u64, String> {
    if payload.len() != 8 {
        return Err(format!(
            "unexpected control payload length: {}",
            payload.len()
        ));
    }
    Ok(u64::from_be_bytes(payload.try_into().unwrap()))
}

fn parse_chunk_frame(payload: &[u8]) -> Result<(u64, &[u8]), String> {
    if payload.len() < 8 {
        return Err("chunk payload too short".into());
    }
    let request_id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
    let bytes = &payload[8..];
    if bytes.len() > EXEC_CHUNK_MAX_BYTES {
        return Err(format!("exec chunk too large: {}", bytes.len()));
    }
    Ok((request_id, bytes))
}

fn parse_exit_frame(payload: &[u8]) -> Result<(u64, i32), String> {
    if payload.len() != 12 {
        return Err(format!(
            "exit payload has invalid length: {}",
            payload.len()
        ));
    }
    let request_id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
    let exit_code = i32::from_be_bytes(payload[8..12].try_into().unwrap());
    Ok((request_id, exit_code))
}

fn parse_error_frame(payload: &[u8]) -> Result<(u64, String), String> {
    if payload.len() < 8 {
        return Err("error payload too short".into());
    }
    let request_id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
    let message = String::from_utf8_lossy(&payload[8..]).into_owned();
    Ok((request_id, message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn test_socket_path(label: &str) -> (PathBuf, PathBuf) {
        let directory = std::env::temp_dir().join(format!(
            "tarit-vsock-exec-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let socket = directory.join("control.sock");
        (directory, socket)
    }

    fn disconnected_channel() -> Arc<VsockExecChannel> {
        Arc::new(VsockExecChannel {
            _control_socket: None,
            stream: Arc::new(Mutex::new(None)),
            connected: Arc::new(Condvar::new()),
            stop: Arc::new(AtomicBool::new(false)),
            pump_wake: None,
            accept_wake: None,
            handle: Mutex::new(None),
            exec_gate: Mutex::new(()),
            next_request_id: AtomicU64::new(1),
            initial_connect_waited: AtomicBool::new(false),
        })
    }

    #[test]
    fn channel_drop_unlinks_the_bound_socket() {
        let (directory, socket) = test_socket_path("cleanup");
        let channel = VsockExecChannel::bind(&socket).unwrap();
        assert!(std::fs::symlink_metadata(&socket)
            .unwrap()
            .file_type()
            .is_socket());

        drop(channel);

        assert!(!socket.exists());
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn bind_refuses_to_replace_an_existing_path() {
        let (directory, socket) = test_socket_path("existing");
        let mut file = std::fs::File::create(&socket).unwrap();
        file.write_all(b"keep").unwrap();
        drop(file);

        assert!(VsockExecChannel::bind(&socket).is_err());
        assert_eq!(std::fs::read(&socket).unwrap(), b"keep");

        std::fs::remove_file(socket).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn channel_drop_refuses_to_unlink_a_replaced_path() {
        let (directory, socket) = test_socket_path("replaced");
        let channel = VsockExecChannel::bind(&socket).unwrap();
        std::fs::remove_file(&socket).unwrap();
        let mut replacement = std::fs::File::create(&socket).unwrap();
        replacement.write_all(b"replacement").unwrap();
        drop(replacement);

        drop(channel);

        assert_eq!(std::fs::read(&socket).unwrap(), b"replacement");
        std::fs::remove_file(socket).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    fn exec_request(stream: &mut UnixStream) -> (u64, String) {
        let frame = read_exec_frame_before(stream, Instant::now() + Duration::from_secs(1))
            .expect("frame read")
            .expect("frame available");
        assert_eq!(frame.kind, ExecFrameKind::Request);
        let request_id = u64::from_be_bytes(frame.payload[0..8].try_into().unwrap());
        let len = u32::from_be_bytes(frame.payload[8..12].try_into().unwrap()) as usize;
        let command = String::from_utf8(frame.payload[12..12 + len].to_vec()).unwrap();
        (request_id, command)
    }

    fn write_start(stream: &mut UnixStream, request_id: u64) {
        write_exec_frame(stream, ExecFrameKind::Start, &request_id.to_be_bytes()).unwrap();
    }

    fn write_chunk(stream: &mut UnixStream, kind: ExecFrameKind, request_id: u64, bytes: &[u8]) {
        let mut payload = Vec::with_capacity(8 + bytes.len());
        payload.extend_from_slice(&request_id.to_be_bytes());
        payload.extend_from_slice(bytes);
        write_exec_frame(stream, kind, &payload).unwrap();
    }

    fn write_exit(stream: &mut UnixStream, request_id: u64, exit_code: i32) {
        let mut payload = Vec::with_capacity(12);
        payload.extend_from_slice(&request_id.to_be_bytes());
        payload.extend_from_slice(&exit_code.to_be_bytes());
        write_exec_frame(stream, ExecFrameKind::Exit, &payload).unwrap();
    }

    #[test]
    fn initial_connection_wait_wakes_when_guest_connects() {
        let channel = disconnected_channel();
        let connector = Arc::clone(&channel);
        let (_guest, host) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            *connector.stream.lock().unwrap() = Some(ExecConnection {
                id: 1,
                protocol: ExecProtocol::ChunkedV2,
                stream: host,
            });
            connector.connected.notify_all();
        });

        assert!(channel.wait_for_initial_connection(Duration::from_secs(1)));
        worker.join().unwrap();
    }

    #[test]
    fn initial_connection_wait_is_only_paid_once() {
        let channel = disconnected_channel();
        assert!(!channel.wait_for_initial_connection(Duration::from_millis(10)));
        let start = Instant::now();
        assert!(!channel.wait_for_initial_connection(Duration::from_secs(1)));
        assert!(start.elapsed() < Duration::from_millis(100));
    }

    #[test]
    fn connection_banner_deadline_bounds_a_trickling_peer() {
        let (mut guest, host) = UnixStream::pair().unwrap();
        let trickler = std::thread::spawn(move || {
            // Every byte arrives well inside the per-read timeout, but the
            // banner line never ends.
            for _ in 0..50 {
                if guest.write_all(b"x").is_err() {
                    return;
                }
                std::thread::sleep(CONNECT_READY_TIMEOUT / 5);
            }
        });

        let start = Instant::now();
        let Err(error) = prepare_connection(host, 1) else {
            panic!("a trickled banner must time out");
        };
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert!(start.elapsed() < CONNECT_READY_TIMEOUT * 3);
        trickler.join().unwrap();
    }

    #[test]
    fn chunked_exec_keeps_stdout_and_stderr_separate() {
        let (mut host, guest) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let mut guest = guest;
            let (request_id, command) = exec_request(&mut guest);
            assert_eq!(command, "echo separated");
            write_start(&mut guest, request_id);
            write_chunk(&mut guest, ExecFrameKind::Stdout, request_id, b"out\n");
            write_chunk(&mut guest, ExecFrameKind::Stderr, request_id, b"err\n");
            write_exit(&mut guest, request_id, 7);
        });

        let mut trace = ExecTrace::default();
        let outcome = run_exec_chunked_v2(
            &mut host,
            11,
            "echo separated",
            Duration::from_secs(1),
            None,
            &mut trace,
        );
        // The diagnostic trace sees the request write, START and EXIT in order.
        let written = trace.request_written.expect("request write recorded");
        let started = trace.started.expect("START recorded");
        let exited = trace.exited.expect("EXIT recorded");
        assert!(written <= started && started <= exited);
        assert_eq!(trace.wake_ok, None);
        match outcome {
            RunExecOutcome::Completed((exit, stdout, stderr, _)) => {
                assert_eq!(exit, 7);
                assert_eq!(stdout, "out\n");
                assert_eq!(stderr, "err\n");
            }
            _ => panic!("unexpected outcome"),
        }
        server.join().unwrap();
    }

    #[test]
    fn chunked_exec_spools_more_than_the_memory_cap_losslessly() {
        let (mut host, guest) = UnixStream::pair().unwrap();
        let total = EXEC_SPOOL_MEMORY_CAP + 2 * EXEC_CHUNK_MAX_BYTES;
        let server = std::thread::spawn(move || {
            let mut guest = guest;
            let (request_id, _) = exec_request(&mut guest);
            write_start(&mut guest, request_id);
            let chunk = vec![b'x'; EXEC_CHUNK_MAX_BYTES];
            let mut sent = 0usize;
            while sent < total {
                let remaining = total - sent;
                let bytes = &chunk[..remaining.min(chunk.len())];
                write_chunk(&mut guest, ExecFrameKind::Stdout, request_id, bytes);
                sent += bytes.len();
            }
            write_exit(&mut guest, request_id, 0);
        });

        let outcome = run_exec_chunked_v2(
            &mut host,
            12,
            "emit-big",
            Duration::from_secs(5),
            None,
            &mut ExecTrace::default(),
        );
        match outcome {
            RunExecOutcome::Completed((exit, stdout, stderr, _)) => {
                assert_eq!(exit, 0);
                assert_eq!(stdout.len(), total);
                assert!(stdout.bytes().all(|byte| byte == b'x'));
                assert!(stderr.is_empty());
            }
            _ => panic!("unexpected outcome"),
        }
        server.join().unwrap();
    }

    #[test]
    fn marker_exec_reports_timeout_with_partial_output() {
        let (mut host, mut guest) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let mut request = [0u8; 64];
            let _ = guest.read(&mut request).unwrap();
            guest.write_all(b"VMM_EXEC_START\npartial").unwrap();
            std::thread::sleep(Duration::from_millis(80));
        });

        let outcome = run_exec_marker_v1(
            &mut host,
            "sleep",
            Duration::from_millis(40),
            None,
            &mut ExecTrace::default(),
        );
        match outcome {
            RunExecOutcome::TimedOut {
                started,
                stdout,
                stderr,
                ..
            } => {
                assert!(started);
                assert_eq!(stdout, "partial");
                assert!(stderr.is_empty());
            }
            _ => panic!("unexpected outcome"),
        }
        server.join().unwrap();
    }

    #[test]
    fn chunked_exec_keeps_repair_progress_without_a_completion_frame() {
        let (mut host, mut guest) = UnixStream::pair().unwrap();
        write_start(&mut guest, 11);
        write_chunk(&mut guest, ExecFrameKind::Stderr, 11, b"stage=complete\n");

        let outcome = run_exec_chunked_v2(
            &mut host,
            11,
            "repair",
            Duration::from_millis(80),
            None,
            &mut ExecTrace::default(),
        );
        assert!(matches!(
            outcome,
            RunExecOutcome::TimedOut { started: true, stdout, stderr, .. }
                if stdout.is_empty() && stderr == "stage=complete\n"
        ));
    }

    #[test]
    fn chunked_exec_detects_disconnects() {
        let (mut host, guest) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let mut guest = guest;
            let _ = exec_request(&mut guest);
        });

        let outcome = run_exec_chunked_v2(
            &mut host,
            13,
            "disconnect",
            Duration::from_secs(1),
            None,
            &mut ExecTrace::default(),
        );
        assert!(
            matches!(outcome, RunExecOutcome::TransportFailed(message) if message.contains("peer closed"))
        );
        server.join().unwrap();
    }

    #[test]
    fn chunked_exec_rejects_reconnect_reply_with_wrong_request_id() {
        let (mut host, guest) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let mut guest = guest;
            let (request_id, _) = exec_request(&mut guest);
            write_start(&mut guest, request_id + 1);
        });

        let outcome = run_exec_chunked_v2(
            &mut host,
            14,
            "wrong-id",
            Duration::from_secs(1),
            None,
            &mut ExecTrace::default(),
        );
        assert!(
            matches!(outcome, RunExecOutcome::TransportFailed(message) if message.contains("unexpected exec start"))
        );
        server.join().unwrap();
    }
}
