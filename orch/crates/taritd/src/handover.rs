//! The text a post-fork hook leaves for the create that gets its VM.
//!
//! A warm class with `handover` lets the hook of each restored VM write one
//! small file. taritd reads and removes it before the VM enters the pool,
//! keeps it with the waiting VM, in memory only, and returns it once, in the
//! answer to the create. The text is treated as a secret: it is not part of
//! any record, and errors here never quote it.

use std::path::Path;
use std::time::Duration;

use tarit_proto::agent::{
    DirEntryDecoder, EntryKind, SessionOp, SessionOpen, FIELD_LENGTH, FIELD_PATH, FRAME_ERROR,
    FRAME_OK, FRAME_OUT,
};
use tarit_types::OrchError;
use zeroize::{Zeroize, Zeroizing};

use crate::agent_session::{guest_error, no_reply, AgentSession};

/// Written by the hook: the clone id it was given, a newline, then the text.
const HANDOVER_PATH: &str = "/run/tarit/handover";
/// Written by the guest agent at every repair, before it runs the hook.
const CLONE_ID_PATH: &str = "/run/tarit/clone-id";
const MAX_BYTES: usize = 4096;
/// The files are in the guest's memory; a guest that takes longer is stuck.
const TIMEOUT: Duration = Duration::from_secs(10);

/// Cleared from memory when dropped, and never printed.
pub(crate) struct Handover(Zeroizing<String>);

impl std::fmt::Debug for Handover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Handover(..)")
    }
}

/// For the answer to the create, and nothing else.
impl serde::Serialize for Handover {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// Read and remove the file the hook left in the VM behind `socket_path`.
pub(crate) async fn take(socket_path: &Path) -> Result<Handover, OrchError> {
    tokio::time::timeout(TIMEOUT, take_file(socket_path))
        .await
        .unwrap_or_else(|_| Err(OrchError::Vmm("the guest did not answer in time".into())))
        .map_err(|error| OrchError::Vmm(format!("post-fork handover: {error}")))
}

async fn take_file(socket_path: &Path) -> Result<Handover, OrchError> {
    let refuse = |reason: &str| OrchError::Vmm(format!("{HANDOVER_PATH} {reason}"));
    let stat = file_op(socket_path, SessionOp::Stat, HANDOVER_PATH).await?;
    let entries = DirEntryDecoder::default().push(&stat);
    let entry = entries
        .first()
        .ok_or_else(|| refuse("could not be examined"))?;
    if entry.kind != EntryKind::File || entry.uid != 0 || entry.mode & 0o077 != 0 {
        return Err(refuse("must be a regular file that only root can use"));
    }
    let contents = file_op(socket_path, SessionOp::ReadFile, HANDOVER_PATH).await?;
    if contents.len() > MAX_BYTES {
        return Err(refuse("is larger than 4096 bytes"));
    }
    let clone_id = file_op(socket_path, SessionOp::ReadFile, CLONE_ID_PATH).await?;
    file_op(socket_path, SessionOp::Remove, HANDOVER_PATH).await?;
    parse(&contents, &clone_id).map_err(refuse)
}

fn parse(contents: &[u8], clone_id: &[u8]) -> Result<Handover, &'static str> {
    let contents = std::str::from_utf8(contents).map_err(|_| "is not text")?;
    let (id, text) = contents.split_once('\n').unwrap_or((contents, ""));
    if id.is_empty() || id.as_bytes() != clone_id.trim_ascii_end() {
        return Err("does not begin with the clone id of this VM");
    }
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.is_empty() || text.contains('\0') {
        return Err("holds no text after the clone id");
    }
    Ok(Handover(Zeroizing::new(text.to_owned())))
}

/// One file operation in the guest, and what it returned. At most one byte
/// more than a handover may have is read.
async fn file_op(
    socket_path: &Path,
    op: SessionOp,
    path: &str,
) -> Result<Zeroizing<Vec<u8>>, OrchError> {
    let request = SessionOpen::new(op)
        .text(FIELD_PATH, path)
        .u64(FIELD_LENGTH, MAX_BYTES as u64 + 1);
    let mut session = AgentSession::open_unowned(socket_path, request).await?;
    // Never grows, so it leaves no copy behind.
    let mut out = Zeroizing::new(Vec::with_capacity(MAX_BYTES + 1));
    loop {
        match session.recv().await? {
            Some((FRAME_OUT, mut payload)) => {
                let room = MAX_BYTES + 1 - out.len();
                out.extend_from_slice(&payload[..payload.len().min(room)]);
                payload.zeroize();
            }
            Some((FRAME_OK, _)) => return Ok(out),
            Some((FRAME_ERROR, payload)) => return Err(guest_error(&payload)),
            Some(_) => {}
            None => return Err(no_reply()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_handover_is_the_text_after_the_clone_id_of_this_vm() {
        let id = b"0123456789abcdef0123456789abcdef\n";
        let with = |rest: &str| {
            parse(
                format!("0123456789abcdef0123456789abcdef{rest}").as_bytes(),
                id,
            )
        };
        assert_eq!(with("\none\ntwo\n").unwrap().0.as_str(), "one\ntwo");
        assert_eq!(with("\none").unwrap().0.as_str(), "one");
        for rest in ["", "\n", "\n\n", "0\none", "\no\0ne"] {
            assert!(with(rest).is_err(), "{rest:?}");
        }
        assert!(parse(b"\none", b"").is_err());
        assert!(parse(b"fedcba9876543210fedcba9876543210\none", id).is_err());
        assert!(parse(b"0123456789abcdef0123456789abcdef\n\xff", id).is_err());
        assert_eq!(format!("{:?}", with("\none").unwrap()), "Handover(..)");
    }
}
