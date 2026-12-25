//! Guest agent session protocol.
//!
//! A session is one host-initiated virtio-vsock stream to the guest agent's
//! session listener ([`AGENT_SESSION_VSOCK_PORT`]). It carries exactly one
//! operation: a command, or one file operation. Sessions are independent, so
//! any number can run in a guest at once, and none of them occupies the
//! agent's serialized exec connection that readiness and clone repair use.
//!
//! The VMM does not interpret a session. `ApiRequest::AttachAgent` turns the
//! API connection into a byte relay to the guest, and the caller speaks this
//! protocol through it.
//!
//! Frames use the PTY stream framing, `[1 byte TYPE][4 bytes BE LEN][PAYLOAD]`,
//! with a smaller payload limit ([`MAX_SESSION_FRAME_LEN`]).
//!
//! The first frame is [`FRAME_OPEN`]: one operation byte followed by fields,
//! each `[1 byte TAG][4 bytes BE LEN][VALUE]`. Fields are binary so the agent,
//! which is a small static C program, never parses or escapes text.

use std::io::{self, Read, Write};

/// Guest vsock port the agent listens on for sessions.
pub const AGENT_SESSION_VSOCK_PORT: u32 = 1021;

/// Largest payload of one session frame, in either direction.
pub const MAX_SESSION_FRAME_LEN: usize = 1024 * 1024;

/// Largest data payload a sender puts in one frame.
pub const SESSION_CHUNK_LEN: usize = 64 * 1024;

/// Most `ARG` or `ENV` fields the agent accepts in one `OPEN`.
pub const MAX_SESSION_LIST_FIELDS: usize = 4096;

// Host to guest.
/// Starts the operation. Sent once, first.
pub const FRAME_OPEN: u8 = 1;
/// Standard input of a command, or the contents of a file being written.
pub const FRAME_DATA: u8 = 2;
/// End of standard input, or end of the file being written.
pub const FRAME_END: u8 = 3;
/// One byte: the signal to deliver to the command's process group.
pub const FRAME_SIGNAL: u8 = 4;

// Guest to host.
/// A command started. Payload: its process id, 4 bytes big-endian.
pub const FRAME_STARTED: u8 = 16;
/// Standard output, file contents, or directory entry records.
pub const FRAME_OUT: u8 = 17;
/// Standard error.
pub const FRAME_ERR: u8 = 18;
/// A command exited. Payload: its exit code, 4 bytes big-endian signed.
pub const FRAME_EXIT: u8 = 19;
/// A file operation finished. Payload: a count, 8 bytes big-endian.
pub const FRAME_OK: u8 = 20;
/// The operation failed. Payload: errno (4 bytes big-endian), then a message.
pub const FRAME_ERROR: u8 = 21;
/// One tracked command's record, as `RECORD_*` fields (see [`ExecRecord`]).
pub const FRAME_RECORD: u8 = 22;

/// What a session does. The byte value is the first byte of `OPEN`.
///
/// The `Exec*` operations other than `Exec` act on tracked commands: background
/// commands whose exit status and output the agent keeps in a record named by
/// a host-chosen id ([`FIELD_EXEC_ID`]). An agent that predates them answers
/// `ERROR` with `ENOSYS` before doing anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionOp {
    Exec = 1,
    WriteFile = 2,
    ReadFile = 3,
    ListDir = 4,
    Stat = 5,
    MakeDir = 6,
    Remove = 7,
    Rename = 8,
    /// Start a tracked command: the `Exec` fields plus [`FIELD_EXEC_ID`], and
    /// [`FIELD_PATH`] for a log file that also gets its output. Answers
    /// `STARTED`, then `OK`.
    ExecStart = 9,
    /// With [`FIELD_EXEC_ID`], one `RECORD`, after waiting up to
    /// [`FIELD_WAIT_MS`] for the command to end; without it, a `RECORD` for
    /// every command. Then `OK` with the count.
    ExecInfo = 10,
    /// A `RECORD`, then standard output from [`FIELD_OFFSET`] as `OUT` and
    /// standard error from [`FIELD_ERR_OFFSET`] as `ERR`, at most
    /// [`FIELD_LENGTH`] bytes of each, then `OK`. Waits up to
    /// [`FIELD_WAIT_MS`] for output past the offsets or the end of the command.
    ExecRead = 11,
    /// Send [`FIELD_SIGNAL`] (default `SIGKILL`) to a running command's process
    /// group. `ESRCH` once it has ended.
    ExecSignal = 12,
    /// Kill a running command's process group and remove its record.
    ExecRemove = 13,
}

// `OPEN` field tags.
/// A command line, run through `/bin/sh -c` (split on blanks without a shell).
pub const FIELD_COMMAND: u8 = 1;
/// One argument vector element. Repeated; runs the program directly.
pub const FIELD_ARG: u8 = 2;
/// One `NAME=value` environment entry. Repeated.
pub const FIELD_ENV: u8 = 3;
/// Working directory of the command.
pub const FIELD_CWD: u8 = 4;
/// Flag bits, 4 bytes big-endian.
pub const FIELD_FLAGS: u8 = 5;
/// The path a file operation acts on; the log file of a detached command.
pub const FIELD_PATH: u8 = 6;
/// The destination of a rename.
pub const FIELD_PATH2: u8 = 7;
/// Permission bits, 4 bytes big-endian.
pub const FIELD_MODE: u8 = 8;
/// Byte offset to start reading at, 8 bytes big-endian.
pub const FIELD_OFFSET: u8 = 9;
/// Most bytes to read, 8 bytes big-endian. Zero or absent reads to the end.
pub const FIELD_LENGTH: u8 = 10;
/// Numeric user id, 4 bytes big-endian.
pub const FIELD_UID: u8 = 11;
/// Numeric group id, 4 bytes big-endian.
pub const FIELD_GID: u8 = 12;
/// A tracked command's id: 1 to 64 ASCII letters, digits, `-` or `_`.
pub const FIELD_EXEC_ID: u8 = 13;
/// Longest wait, in milliseconds, 4 bytes big-endian. The agent caps it at
/// five minutes.
pub const FIELD_WAIT_MS: u8 = 14;
/// A signal number, 4 bytes big-endian.
pub const FIELD_SIGNAL: u8 = 15;
/// Byte offset to read standard error from, 8 bytes big-endian.
pub const FIELD_ERR_OFFSET: u8 = 16;

// `RECORD` field tags. Numbers are big-endian; the exit code is signed.
pub const RECORD_ID: u8 = 1;
pub const RECORD_PID: u8 = 2;
/// [`ExecState`] as 4 bytes.
pub const RECORD_STATE: u8 = 3;
/// Only once the command has ended.
pub const RECORD_EXIT_CODE: u8 = 4;
/// Unix time in milliseconds, 8 bytes.
pub const RECORD_STARTED_MS: u8 = 5;
/// Only once the command has ended.
pub const RECORD_ENDED_MS: u8 = 6;
/// First byte of standard output still kept. Older bytes were dropped.
pub const RECORD_STDOUT_START: u8 = 7;
/// Bytes of standard output written so far.
pub const RECORD_STDOUT_END: u8 = 8;
pub const RECORD_STDERR_START: u8 = 9;
pub const RECORD_STDERR_END: u8 = 10;
/// The command line, cut to 4096 bytes.
pub const RECORD_COMMAND: u8 = 11;
/// One argument. Repeated; arguments past the first 4096 bytes are left out.
pub const RECORD_ARG: u8 = 12;

/// The host sends standard input. Without it the command reads `/dev/null`.
pub const FLAG_STDIN: u32 = 1 << 0;
/// The command outlives the session. Its output goes to `FIELD_PATH`, or
/// nowhere, and the session ends with `STARTED` instead of `EXIT`.
pub const FLAG_DETACH: u32 = 1 << 1;
/// Create missing parent directories.
pub const FLAG_PARENTS: u32 = 1 << 2;
/// Remove a directory and everything in it.
pub const FLAG_RECURSIVE: u32 = 1 << 3;

/// Fixed bytes of a directory entry record before its name.
pub const DIR_ENTRY_HEADER_LEN: usize = 1 + 4 + 4 + 4 + 8 + 8 + 2;

/// Builds the payload of an `OPEN` frame.
#[derive(Debug, Clone)]
pub struct SessionOpen {
    payload: Vec<u8>,
}

impl SessionOpen {
    #[must_use]
    pub fn new(op: SessionOp) -> Self {
        Self {
            payload: vec![op as u8],
        }
    }

    /// Append a field. Fields may repeat and may come in any order.
    #[must_use]
    pub fn bytes(mut self, tag: u8, value: &[u8]) -> Self {
        self.payload.push(tag);
        self.payload
            .extend_from_slice(&(value.len() as u32).to_be_bytes());
        self.payload.extend_from_slice(value);
        self
    }

    #[must_use]
    pub fn text(self, tag: u8, value: &str) -> Self {
        self.bytes(tag, value.as_bytes())
    }

    #[must_use]
    pub fn u32(self, tag: u8, value: u32) -> Self {
        self.bytes(tag, &value.to_be_bytes())
    }

    #[must_use]
    pub fn u64(self, tag: u8, value: u64) -> Self {
        self.bytes(tag, &value.to_be_bytes())
    }

    /// The finished payload, or an error if it cannot fit in one frame.
    pub fn finish(self) -> io::Result<Vec<u8>> {
        if self.payload.len() > MAX_SESSION_FRAME_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "agent session request is too large",
            ));
        }
        Ok(self.payload)
    }
}

/// The kind of a directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

impl EntryKind {
    fn from_byte(byte: u8) -> Self {
        match byte {
            b'f' => Self::File,
            b'd' => Self::Dir,
            b'l' => Self::Symlink,
            _ => Self::Other,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::Symlink => "symlink",
            Self::Other => "other",
        }
    }
}

/// One record of a `ListDir` or `Stat` reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub kind: EntryKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub mtime_secs: i64,
    /// Raw name bytes. A Linux file name need not be UTF-8.
    pub name: Vec<u8>,
}

/// Decodes the directory entry records carried by `OUT` frames. A record may
/// be split across frames, so the decoder keeps what is left over.
#[derive(Debug, Default)]
pub struct DirEntryDecoder {
    pending: Vec<u8>,
}

impl DirEntryDecoder {
    /// Add the payload of one `OUT` frame and return every complete record.
    pub fn push(&mut self, payload: &[u8]) -> Vec<DirEntry> {
        self.pending.extend_from_slice(payload);
        let mut entries = Vec::new();
        let mut at = 0;
        while self.pending.len() - at >= DIR_ENTRY_HEADER_LEN {
            let header = &self.pending[at..at + DIR_ENTRY_HEADER_LEN];
            let name_len = usize::from(u16::from_be_bytes([header[29], header[30]]));
            let end = at + DIR_ENTRY_HEADER_LEN + name_len;
            if self.pending.len() < end {
                break;
            }
            entries.push(DirEntry {
                kind: EntryKind::from_byte(header[0]),
                mode: u32::from_be_bytes(header[1..5].try_into().expect("4 bytes")),
                uid: u32::from_be_bytes(header[5..9].try_into().expect("4 bytes")),
                gid: u32::from_be_bytes(header[9..13].try_into().expect("4 bytes")),
                size: u64::from_be_bytes(header[13..21].try_into().expect("8 bytes")),
                mtime_secs: i64::from_be_bytes(header[21..29].try_into().expect("8 bytes")),
                name: self.pending[at + DIR_ENTRY_HEADER_LEN..end].to_vec(),
            });
            at = end;
        }
        self.pending.drain(..at);
        entries
    }

    /// True when no partial record is waiting for more bytes.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.pending.is_empty()
    }
}

/// Where a tracked command is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecState {
    Running,
    Exited,
    /// The process that watched the command died without recording how it
    /// ended, for example at the hands of the guest's OOM killer.
    Lost,
}

impl ExecState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Exited => "exited",
            Self::Lost => "lost",
        }
    }
}

/// A tracked command's record, decoded from a `RECORD` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRecord {
    pub id: String,
    pub pid: u32,
    pub state: ExecState,
    pub exit_code: Option<i32>,
    pub started_ms: u64,
    pub ended_ms: Option<u64>,
    pub stdout_start: u64,
    pub stdout_end: u64,
    pub stderr_start: u64,
    pub stderr_end: u64,
    pub command: Option<String>,
    pub argv: Vec<String>,
}

impl ExecRecord {
    /// Decode a `RECORD` payload. Unknown fields are skipped, so a newer agent
    /// can add some.
    pub fn decode(payload: &[u8]) -> Result<Self, String> {
        let mut record = Self {
            id: String::new(),
            pid: 0,
            state: ExecState::Running,
            exit_code: None,
            started_ms: 0,
            ended_ms: None,
            stdout_start: 0,
            stdout_end: 0,
            stderr_start: 0,
            stderr_end: 0,
            command: None,
            argv: Vec::new(),
        };
        let mut state = None;
        let mut at = 0;
        while at < payload.len() {
            let header = payload
                .get(at..at + 5)
                .ok_or("record field header is cut short")?;
            let len = u32::from_be_bytes(header[1..5].try_into().expect("4 bytes")) as usize;
            let value = payload
                .get(at + 5..at + 5 + len)
                .ok_or("record field value is cut short")?;
            at += 5 + len;
            let u32_value = || {
                decode_u32(value)
                    .ok_or_else(|| format!("record field {} is not 4 bytes", header[0]))
            };
            let u64_value = || {
                decode_u64(value)
                    .ok_or_else(|| format!("record field {} is not 8 bytes", header[0]))
            };
            let text = || String::from_utf8_lossy(value).into_owned();
            match header[0] {
                RECORD_ID => record.id = text(),
                RECORD_PID => record.pid = u32_value()?,
                RECORD_STATE => {
                    state = Some(match u32_value()? {
                        0 => ExecState::Running,
                        1 => ExecState::Exited,
                        2 => ExecState::Lost,
                        other => return Err(format!("unknown command state {other}")),
                    });
                }
                RECORD_EXIT_CODE => record.exit_code = Some(u32_value()? as i32),
                RECORD_STARTED_MS => record.started_ms = u64_value()?,
                RECORD_ENDED_MS => record.ended_ms = Some(u64_value()?),
                RECORD_STDOUT_START => record.stdout_start = u64_value()?,
                RECORD_STDOUT_END => record.stdout_end = u64_value()?,
                RECORD_STDERR_START => record.stderr_start = u64_value()?,
                RECORD_STDERR_END => record.stderr_end = u64_value()?,
                RECORD_COMMAND => record.command = Some(text()),
                RECORD_ARG => {
                    // The agent sends at most 4096 bytes of arguments, so far
                    // fewer than this; more would only cost the reader memory.
                    if record.argv.len() >= MAX_SESSION_LIST_FIELDS {
                        return Err("record has more arguments than a command can".into());
                    }
                    record.argv.push(text());
                }
                _ => {}
            }
        }
        record.state = state.ok_or("record has no state")?;
        if record.id.is_empty() {
            return Err("record has no id".into());
        }
        if record.stdout_start > record.stdout_end || record.stderr_start > record.stderr_end {
            return Err("record output extent is inverted".into());
        }
        Ok(record)
    }
}

/// `errno` of an `ERROR` frame the VMM sends when the VM is paused or
/// suspended (`ENOTCONN`; the agent never reports it). Nothing reached the
/// guest, so the same session can be opened again once the VM runs.
pub const ERRNO_VM_NOT_RUNNING: u32 = 107;

/// A failure the agent reported for the operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionError {
    /// The guest's `errno`, or zero when the failure has none.
    pub errno: u32,
    pub message: String,
}

impl SessionError {
    /// Decode the payload of an `ERROR` frame.
    #[must_use]
    pub fn decode(payload: &[u8]) -> Self {
        if payload.len() < 4 {
            return Self {
                errno: 0,
                message: String::from_utf8_lossy(payload).into_owned(),
            };
        }
        Self {
            errno: u32::from_be_bytes(payload[..4].try_into().expect("4 bytes")),
            message: String::from_utf8_lossy(&payload[4..]).into_owned(),
        }
    }

    /// Encode an `ERROR` payload. The VMM uses this for failures of its own.
    #[must_use]
    pub fn encode(errno: u32, message: &str) -> Vec<u8> {
        let mut payload = errno.to_be_bytes().to_vec();
        payload.extend_from_slice(message.as_bytes());
        payload
    }
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.errno == 0 {
            write!(f, "{}", self.message)
        } else {
            write!(f, "{} (errno {})", self.message, self.errno)
        }
    }
}

impl std::error::Error for SessionError {}

/// Decode a 4-byte big-endian payload (`STARTED`, `EXIT`).
#[must_use]
pub fn decode_u32(payload: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(payload.try_into().ok()?))
}

/// Decode an 8-byte big-endian payload (`OK`).
#[must_use]
pub fn decode_u64(payload: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(payload.try_into().ok()?))
}

/// Write one session frame.
pub fn write_session_frame<W: Write>(
    writer: &mut W,
    frame_type: u8,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() > MAX_SESSION_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "agent session frame too large",
        ));
    }
    crate::pty::write_frame(writer, frame_type, payload)
}

/// Read one session frame, rejecting an oversized length before allocating.
pub fn read_session_frame<R: Read>(reader: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header[1..5].try_into().expect("4 bytes")) as usize;
    if len > MAX_SESSION_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "agent session frame too large",
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok((header[0], payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_payload_is_an_operation_byte_then_tagged_fields() {
        let payload = SessionOpen::new(SessionOp::Exec)
            .text(FIELD_COMMAND, "echo hi")
            .text(FIELD_ENV, "A=1")
            .u32(FIELD_FLAGS, FLAG_STDIN)
            .finish()
            .unwrap();
        assert_eq!(payload[0], SessionOp::Exec as u8);
        assert_eq!(&payload[1..6], &[FIELD_COMMAND, 0, 0, 0, 7]);
        assert_eq!(&payload[6..13], b"echo hi");
        assert_eq!(&payload[13..18], &[FIELD_ENV, 0, 0, 0, 3]);
        assert_eq!(&payload[21..26], &[FIELD_FLAGS, 0, 0, 0, 4]);
        assert_eq!(&payload[26..], &[0, 0, 0, 1]);
    }

    #[test]
    fn oversized_open_is_rejected() {
        let big = vec![b'x'; MAX_SESSION_FRAME_LEN];
        assert!(SessionOpen::new(SessionOp::WriteFile)
            .bytes(FIELD_PATH, &big)
            .finish()
            .is_err());
    }

    fn record(kind: u8, size: u64, name: &[u8]) -> Vec<u8> {
        let mut out = vec![kind];
        out.extend_from_slice(&0o644u32.to_be_bytes());
        out.extend_from_slice(&1000u32.to_be_bytes());
        out.extend_from_slice(&1001u32.to_be_bytes());
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(&(-5i64).to_be_bytes());
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name);
        out
    }

    #[test]
    fn dir_entries_decode_across_frame_boundaries() {
        let mut bytes = record(b'f', 12, b"a.txt");
        bytes.extend_from_slice(&record(b'd', 4096, b"src"));
        let mut decoder = DirEntryDecoder::default();
        let (first, second) = bytes.split_at(DIR_ENTRY_HEADER_LEN + 2);
        assert!(decoder.push(first).is_empty());
        assert!(!decoder.is_complete());
        let entries = decoder.push(second);
        assert!(decoder.is_complete());
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].kind, EntryKind::File);
        assert_eq!(entries[0].name, b"a.txt");
        assert_eq!(entries[0].size, 12);
        assert_eq!(entries[0].mode, 0o644);
        assert_eq!(entries[0].uid, 1000);
        assert_eq!(entries[0].gid, 1001);
        assert_eq!(entries[0].mtime_secs, -5);
        assert_eq!(entries[1].kind, EntryKind::Dir);
        assert_eq!(entries[1].name, b"src");
    }

    fn field(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn exec_records_decode_and_reject_malformed_payloads() {
        let mut payload = Vec::new();
        payload.extend(field(RECORD_ID, b"abc"));
        payload.extend(field(RECORD_PID, &42u32.to_be_bytes()));
        payload.extend(field(RECORD_STATE, &1u32.to_be_bytes()));
        payload.extend(field(RECORD_EXIT_CODE, &(-1i32).to_be_bytes()));
        payload.extend(field(RECORD_STARTED_MS, &5u64.to_be_bytes()));
        payload.extend(field(RECORD_ENDED_MS, &9u64.to_be_bytes()));
        payload.extend(field(RECORD_STDOUT_START, &2u64.to_be_bytes()));
        payload.extend(field(RECORD_STDOUT_END, &7u64.to_be_bytes()));
        payload.extend(field(RECORD_ARG, b"sh"));
        payload.extend(field(RECORD_ARG, b"-c"));
        payload.extend(field(200, b"from a newer agent"));
        let record = ExecRecord::decode(&payload).unwrap();
        assert_eq!(record.id, "abc");
        assert_eq!(record.pid, 42);
        assert_eq!(record.state, ExecState::Exited);
        assert_eq!(record.exit_code, Some(-1));
        assert_eq!((record.started_ms, record.ended_ms), (5, Some(9)));
        assert_eq!((record.stdout_start, record.stdout_end), (2, 7));
        assert_eq!(record.argv, ["sh", "-c"]);
        assert_eq!(record.command, None);

        // Cut short, a wrongly sized number, no state, an inverted extent.
        assert!(ExecRecord::decode(&payload[..payload.len() - 1]).is_err());
        let mut bad = field(RECORD_ID, b"x");
        bad.extend(field(RECORD_STATE, &[0, 0]));
        assert!(ExecRecord::decode(&bad).is_err());
        assert!(ExecRecord::decode(&field(RECORD_ID, b"x")).is_err());
        let mut inverted = field(RECORD_ID, b"x");
        inverted.extend(field(RECORD_STATE, &0u32.to_be_bytes()));
        inverted.extend(field(RECORD_STDERR_START, &3u64.to_be_bytes()));
        assert!(ExecRecord::decode(&inverted).is_err());
    }

    #[test]
    fn exec_records_hold_no_more_arguments_than_a_command_takes() {
        let mut payload = field(RECORD_ID, b"abc");
        payload.extend(field(RECORD_STATE, &0u32.to_be_bytes()));
        for _ in 0..MAX_SESSION_LIST_FIELDS {
            payload.extend(field(RECORD_ARG, b""));
        }
        let record = ExecRecord::decode(&payload).unwrap();
        assert_eq!(record.argv.len(), MAX_SESSION_LIST_FIELDS);
        payload.extend(field(RECORD_ARG, b""));
        assert!(ExecRecord::decode(&payload).is_err());
    }

    #[test]
    fn error_payload_round_trips_and_tolerates_a_short_payload() {
        let error = SessionError::decode(&SessionError::encode(2, "no such file"));
        assert_eq!(error.errno, 2);
        assert_eq!(error.message, "no such file");
        assert_eq!(error.to_string(), "no such file (errno 2)");
        assert_eq!(SessionError::decode(b"x").errno, 0);
    }

    #[test]
    fn session_frames_reject_an_oversized_length_before_reading_it() {
        let mut header = vec![FRAME_OUT];
        header.extend_from_slice(&((MAX_SESSION_FRAME_LEN as u32) + 1).to_be_bytes());
        assert!(read_session_frame(&mut &header[..]).is_err());

        let mut buf = Vec::new();
        write_session_frame(&mut buf, FRAME_EXIT, &7i32.to_be_bytes()).unwrap();
        let (kind, payload) = read_session_frame(&mut &buf[..]).unwrap();
        assert_eq!(kind, FRAME_EXIT);
        assert_eq!(decode_u32(&payload), Some(7));
    }
}
