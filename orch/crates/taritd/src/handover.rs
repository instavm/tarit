//! The text a post-fork hook leaves for the create that gets its VM.
//!
//! A warm class with `handover` lets the hook of each restored VM write one
//! small file. taritd reads and removes it before the VM enters the pool,
//! keeps it with the waiting VM, in memory only, and returns it once, in the
//! answer to the create. The text is treated as a secret: it is not part of
//! any record. The guest can put it into anything it sends, so errors here say
//! only which step failed.

use std::path::Path;
use std::time::Duration;

use tarit_proto::agent::{
    DirEntryDecoder, EntryKind, SessionOp, SessionOpen, FIELD_LENGTH, FIELD_PATH, FRAME_OK,
    FRAME_OUT,
};
use tarit_types::OrchError;
use zeroize::{Zeroize, Zeroizing};

use crate::agent_session::AgentSession;

/// Written by the hook: the clone id it was given, a newline, then the text.
const HANDOVER_PATH: &str = "/run/tarit/handover";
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
/// `clone_id` is the one the VMM gave this restore: files in the guest can all
/// be from the VM it is a copy of.
pub(crate) async fn take(
    socket_path: &Path,
    clone_id: Option<&str>,
) -> Result<Handover, OrchError> {
    tokio::time::timeout(TIMEOUT, take_file(socket_path, clone_id))
        .await
        .unwrap_or(Err("was not handed over in time"))
        .map_err(|reason| OrchError::Vmm(format!("post-fork handover: {HANDOVER_PATH} {reason}")))
}

async fn take_file(socket_path: &Path, clone_id: Option<&str>) -> Result<Handover, &'static str> {
    let clone_id = clone_id.ok_or("cannot be checked: this VMM does not report the clone id")?;
    let run = |op| file_op(socket_path, op);
    let stat = run(SessionOp::Stat)
        .await
        .ok_or("is missing or cannot be examined")?;
    let entries = DirEntryDecoder::default().push(&stat);
    let entry = entries.first().ok_or("cannot be examined")?;
    if entry.kind != EntryKind::File || entry.uid != 0 || entry.mode & 0o077 != 0 {
        return Err("must be a regular file that only root can use");
    }
    let contents = run(SessionOp::ReadFile).await.ok_or("cannot be read")?;
    if contents.len() > MAX_BYTES {
        return Err("is larger than 4096 bytes");
    }
    run(SessionOp::Remove).await.ok_or("cannot be removed")?;
    parse(&contents, clone_id)
}

fn parse(contents: &[u8], clone_id: &str) -> Result<Handover, &'static str> {
    let contents = std::str::from_utf8(contents).map_err(|_| "is not text")?;
    let (id, text) = contents.split_once('\n').unwrap_or((contents, ""));
    if id.is_empty() || id != clone_id {
        return Err("does not begin with the clone id of this VM");
    }
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.is_empty() || text.contains('\0') {
        return Err("holds no text after the clone id");
    }
    Ok(Handover(Zeroizing::new(text.to_owned())))
}

/// One operation on the file, and what it returned; `None` for any failure.
/// At most one byte more than a handover may have is read.
async fn file_op(socket_path: &Path, op: SessionOp) -> Option<Zeroizing<Vec<u8>>> {
    let request = SessionOpen::new(op)
        .text(FIELD_PATH, HANDOVER_PATH)
        .u64(FIELD_LENGTH, MAX_BYTES as u64 + 1);
    let mut session = AgentSession::open_unowned(socket_path, request)
        .await
        .ok()?;
    // Never grows, so it leaves no copy behind.
    let mut out = Zeroizing::new(Vec::with_capacity(MAX_BYTES + 1));
    loop {
        match session.recv().await.ok()?? {
            (FRAME_OUT, mut payload) => {
                let room = MAX_BYTES + 1 - out.len();
                out.extend_from_slice(&payload[..payload.len().min(room)]);
                payload.zeroize();
            }
            (FRAME_OK, _) => return Some(out),
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_handover_is_the_text_after_the_clone_id_of_this_vm() {
        let id = "0123456789abcdef0123456789abcdef";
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
        assert!(parse(b"\none", "").is_err());
        assert!(parse(b"fedcba9876543210fedcba9876543210\none", id).is_err());
        assert!(parse(b"0123456789abcdef0123456789abcdef\n\xff", id).is_err());
        assert_eq!(format!("{:?}", with("\none").unwrap()), "Handover(..)");
    }
}
