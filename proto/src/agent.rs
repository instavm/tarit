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

/// What a session does. The byte value is the first byte of `OPEN`.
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
