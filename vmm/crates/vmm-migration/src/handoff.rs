//! Host resources handed from the source VMM to the destination on one host.
//!
//! The VM's TAP queues and disk files move as open descriptors over the
//! migration socket (`SCM_RIGHTS`), never as paths: the destination may sit in
//! another jail, and a source-private disk upper has no path it could open.
//! Both processes then hold the same open files. Only the side that runs the
//! VM uses them: the destination starts its devices after the VM state
//! arrives, and by then the source has parked its own for good.
//!
//! The handoff is the first frame on the socket. The destination reads it with
//! exact-length reads before it wraps the socket in any buffered reader, so
//! the frames after it are never consumed by a read that drops descriptors.

use serde::{Deserialize, Serialize};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

/// Frame tag of the handoff, outside the range [`crate::wire`] uses.
const TAG_HANDOFF: u8 = 0x48;
/// Largest handoff description.
const MAX_LAYOUT_BYTES: u32 = 16 * 1024;
/// Most descriptors one handoff carries.
pub const MAX_HANDOFF_FDS: usize = 64;

/// What the descriptors are, in the order they are attached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layout {
    /// One TAP queue per network device, by interface name.
    pub taps: Vec<String>,
    /// Descriptors per block device, in device order: one for a raw disk, two
    /// (read-only base, then upper) for a copy-on-write disk.
    pub volumes: Vec<u8>,
    /// Per block device, whether the source holds the right to remove its
    /// upper when the VM stops, and hands that right over. Empty: none. An
    /// upper whose cleanup the caller kept is never taken over.
    #[serde(default)]
    pub owned_uppers: Vec<bool>,
}

impl Layout {
    fn check(&self) -> Result<usize, HandoffError> {
        let count = self
            .fd_count()
            .ok_or_else(|| invalid("a volume must carry one or two descriptors"))?;
        if !self.owned_uppers.is_empty() && self.owned_uppers.len() != self.volumes.len() {
            return Err(invalid("cleanup rights must name every volume or none"));
        }
        if self
            .owned_uppers
            .iter()
            .zip(&self.volumes)
            .any(|(owned, files)| *owned && *files != 2)
        {
            return Err(invalid("only a copy-on-write upper has cleanup rights"));
        }
        Ok(count)
    }

    /// Whether the source handed over the right to remove volume `index`'s upper.
    pub fn owns_upper(&self, index: usize) -> bool {
        self.owned_uppers.get(index).copied().unwrap_or(false)
    }

    fn fd_count(&self) -> Option<usize> {
        self.volumes
            .iter()
            .try_fold(self.taps.len(), |count, files| {
                matches!(files, 1 | 2).then(|| count + usize::from(*files))
            })
    }
}

/// The descriptors a destination received, split by device.
#[derive(Debug)]
pub struct Received {
    pub taps: Vec<(String, OwnedFd)>,
    pub volumes: Vec<Vec<OwnedFd>>,
    /// See [`Layout::owned_uppers`], one entry per volume.
    pub owned_uppers: Vec<bool>,
}

#[derive(Debug, thiserror::Error)]
pub enum HandoffError {
    #[error("handoff: {0}")]
    Io(#[from] io::Error),
    #[error("handoff: {0}")]
    Invalid(String),
}

fn invalid(message: impl Into<String>) -> HandoffError {
    HandoffError::Invalid(message.into())
}

/// Send `layout` with its descriptors, `taps` first and then each volume's.
pub fn send(
    stream: &UnixStream,
    layout: &Layout,
    fds: &[BorrowedFd<'_>],
) -> Result<(), HandoffError> {
    let expected = layout.check()?;
    if expected != fds.len() || fds.len() > MAX_HANDOFF_FDS {
        return Err(invalid(format!(
            "layout names {expected} descriptors, {} given (at most {MAX_HANDOFF_FDS})",
            fds.len()
        )));
    }
    let body = serde_json::to_vec(layout).map_err(|error| invalid(error.to_string()))?;
    let len = u32::try_from(body.len())
        .ok()
        .filter(|len| *len <= MAX_LAYOUT_BYTES)
        .ok_or_else(|| invalid("layout too large"))?;
    let mut frame = Vec::with_capacity(5 + body.len());
    frame.push(TAG_HANDOFF);
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&body);

    let raw: Vec<RawFd> = fds.iter().map(AsRawFd::as_raw_fd).collect();
    let mut control = vec![0u8; control_len(raw.len())];
    let mut iov = libc::iovec {
        iov_base: frame.as_ptr() as *mut libc::c_void,
        iov_len: frame.len(),
    };
    // SAFETY: an all-zero msghdr is a valid empty message.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !raw.is_empty() {
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = control.len() as _;
        // SAFETY: the control buffer is sized by CMSG_SPACE for `raw`, so the
        // first header and its data fit.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(raw.as_slice()) as u32) as _;
            std::ptr::copy_nonoverlapping(
                raw.as_ptr(),
                libc::CMSG_DATA(cmsg).cast::<RawFd>(),
                raw.len(),
            );
        }
    }
    // The descriptors travel with the first byte; the rest may follow in
    // further writes.
    // SAFETY: msg points at live buffers for the duration of the call.
    let sent = loop {
        let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
        if sent >= 0 {
            break sent as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error.into());
        }
    };
    if sent < frame.len() {
        io::Write::write_all(&mut &*stream, &frame[sent..])?;
    }
    Ok(())
}

fn control_len(fds: usize) -> usize {
    if fds == 0 {
        return 0;
    }
    // SAFETY: CMSG_SPACE is a pure size computation.
    unsafe { libc::CMSG_SPACE((fds * std::mem::size_of::<RawFd>()) as u32) as usize }
}

/// Receive the handoff. Reads exactly its bytes and nothing after them.
pub fn recv(stream: &UnixStream) -> Result<(Layout, Received), HandoffError> {
    let mut header = [0u8; 5];
    let mut control = vec![0u8; control_len(MAX_HANDOFF_FDS)];
    let mut iov = libc::iovec {
        iov_base: header.as_mut_ptr().cast(),
        iov_len: header.len(),
    };
    // SAFETY: an all-zero msghdr is a valid empty message.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = control.len() as _;
    let got = loop {
        // SAFETY: msg points at live buffers for the duration of the call.
        let got = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, cmsg_cloexec()) };
        if got >= 0 {
            break got as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error.into());
        }
    };
    // Take ownership of every descriptor before any check, so each one is
    // closed on every error below.
    let fds = take_fds(&msg);
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(invalid(format!(
            "more than {MAX_HANDOFF_FDS} descriptors were sent"
        )));
    }
    if got == 0 {
        return Err(invalid("the source closed the connection"));
    }
    (&*stream).read_exact(&mut header[got..])?;
    if header[0] != TAG_HANDOFF {
        return Err(invalid(format!(
            "expected the handoff, got frame {}",
            header[0]
        )));
    }
    let len = u32::from_le_bytes(header[1..].try_into().expect("four bytes"));
    if len > MAX_LAYOUT_BYTES {
        return Err(invalid(format!("layout of {len} bytes is too large")));
    }
    let mut body = vec![0u8; len as usize];
    (&*stream).read_exact(&mut body)?;
    let layout: Layout =
        serde_json::from_slice(&body).map_err(|error| invalid(format!("layout: {error}")))?;
    let expected = layout.check()?;
    if expected != fds.len() {
        return Err(invalid(format!(
            "layout names {expected} descriptors, {} arrived",
            fds.len()
        )));
    }
    let mut fds = fds.into_iter();
    let taps = layout
        .taps
        .iter()
        .map(|name| (name.clone(), fds.next().expect("counted")))
        .collect();
    let volumes = layout
        .volumes
        .iter()
        .map(|files| (0..*files).map(|_| fds.next().expect("counted")).collect())
        .collect();
    let owned_uppers = (0..layout.volumes.len())
        .map(|index| layout.owns_upper(index))
        .collect();
    Ok((
        layout,
        Received {
            taps,
            volumes,
            owned_uppers,
        },
    ))
}

#[cfg(target_os = "linux")]
fn cmsg_cloexec() -> libc::c_int {
    libc::MSG_CMSG_CLOEXEC
}

#[cfg(not(target_os = "linux"))]
fn cmsg_cloexec() -> libc::c_int {
    0
}

fn take_fds(msg: &libc::msghdr) -> Vec<OwnedFd> {
    let mut fds = Vec::new();
    // SAFETY: the kernel filled msg_control; CMSG_* walk only within
    // msg_controllen, and each SCM_RIGHTS payload is an array of new
    // descriptors this process now owns.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(cmsg) as *const RawFd;
                let header = libc::CMSG_LEN(0) as usize;
                let count = ((*cmsg).cmsg_len as usize).saturating_sub(header)
                    / std::mem::size_of::<RawFd>();
                for index in 0..count {
                    let fd = std::ptr::read_unaligned(data.add(index));
                    fds.push(OwnedFd::from_raw_fd(fd));
                }
            }
            cmsg = libc::CMSG_NXTHDR(msg, cmsg);
        }
    }
    fds
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsFd;

    fn layout(taps: &[&str], volumes: &[u8]) -> Layout {
        Layout {
            taps: taps.iter().map(|tap| tap.to_string()).collect(),
            volumes: volumes.to_vec(),
            owned_uppers: Vec::new(),
        }
    }

    #[test]
    fn cleanup_rights_travel_per_disk_and_only_for_uppers() {
        let (source, dest) = UnixStream::pair().unwrap();
        let files = [
            temp_file(b"a"),
            temp_file(b"b"),
            temp_file(b"c"),
            temp_file(b"d"),
            temp_file(b"e"),
        ];
        let mut sent = layout(&[], &[2, 1, 2]);
        sent.owned_uppers = vec![true, false, false];
        let fds: Vec<_> = files.iter().map(|file| file.as_fd()).collect();
        send(&source, &sent, &fds).unwrap();
        let (got, received) = recv(&dest).unwrap();
        assert!(got.owns_upper(0) && !got.owns_upper(1) && !got.owns_upper(2));
        assert_eq!(received.owned_uppers, vec![true, false, false]);

        // A raw disk has no upper to hand over, and rights name every disk.
        let mut raw = layout(&[], &[1]);
        raw.owned_uppers = vec![true];
        assert!(send(&source, &raw, &fds[..1]).is_err());
        let mut short = layout(&[], &[2, 2]);
        short.owned_uppers = vec![true];
        assert!(send(&source, &short, &fds[..4]).is_err());
        // An old source sends none: nothing is taken over.
        let (source, dest) = UnixStream::pair().unwrap();
        send(&source, &layout(&[], &[2]), &fds[..2]).unwrap();
        assert_eq!(recv(&dest).unwrap().1.owned_uppers, vec![false]);
    }

    fn temp_file(contents: &[u8]) -> std::fs::File {
        let path = std::env::temp_dir().join(format!(
            "handoff-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        file.write_all(contents).unwrap();
        file
    }

    #[test]
    fn descriptors_arrive_split_by_device_and_name_the_same_files() {
        let (source, dest) = UnixStream::pair().unwrap();
        let tap = temp_file(b"tap");
        let raw = temp_file(b"raw");
        let base = temp_file(b"base");
        let upper = temp_file(b"upper");
        let sent = layout(&["tap0"], &[1, 2]);
        send(
            &source,
            &sent,
            &[tap.as_fd(), raw.as_fd(), base.as_fd(), upper.as_fd()],
        )
        .unwrap();
        // A frame right behind the handoff must stay in the socket.
        (&source).write_all(b"next").unwrap();

        let (got, received) = recv(&dest).unwrap();
        assert_eq!(got, sent);
        assert_eq!(received.taps.len(), 1);
        assert_eq!(received.taps[0].0, "tap0");
        let read = |fd: &OwnedFd| {
            let mut file = std::fs::File::from(fd.try_clone().unwrap());
            let mut text = String::new();
            std::io::Seek::rewind(&mut file).unwrap();
            file.read_to_string(&mut text).unwrap();
            text
        };
        assert_eq!(read(&received.taps[0].1), "tap");
        assert_eq!(received.volumes.len(), 2);
        assert_eq!(read(&received.volumes[0][0]), "raw");
        assert_eq!(read(&received.volumes[1][0]), "base");
        assert_eq!(read(&received.volumes[1][1]), "upper");
        let mut next = [0u8; 4];
        (&dest).read_exact(&mut next).unwrap();
        assert_eq!(&next, b"next");
    }

    #[test]
    fn an_empty_handoff_carries_no_descriptors() {
        let (source, dest) = UnixStream::pair().unwrap();
        send(&source, &layout(&[], &[]), &[]).unwrap();
        let (got, received) = recv(&dest).unwrap();
        assert!(got.taps.is_empty() && got.volumes.is_empty());
        assert!(received.taps.is_empty() && received.volumes.is_empty());
    }

    #[test]
    fn the_sender_refuses_a_layout_that_does_not_match_its_descriptors() {
        let (source, _dest) = UnixStream::pair().unwrap();
        let file = temp_file(b"x");
        assert!(send(&source, &layout(&["tap0"], &[1]), &[file.as_fd()]).is_err());
        assert!(send(&source, &layout(&[], &[3]), &[file.as_fd(); 3]).is_err());
        assert!(send(&source, &layout(&[], &[0]), &[]).is_err());
    }

    /// A hostile source: the layout claims fewer descriptors than it sent.
    #[test]
    fn the_receiver_refuses_a_count_mismatch_and_closes_what_arrived() {
        let (source, dest) = UnixStream::pair().unwrap();
        let file = temp_file(b"x");
        let body = serde_json::to_vec(&layout(&[], &[1])).unwrap();
        let mut frame = vec![TAG_HANDOFF];
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(&body);
        let raw = [file.as_raw_fd(), file.as_raw_fd()];
        let mut control = vec![0u8; control_len(2)];
        let mut iov = libc::iovec {
            iov_base: frame.as_ptr() as *mut libc::c_void,
            iov_len: frame.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = control.len() as _;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(8) as _;
            std::ptr::copy_nonoverlapping(raw.as_ptr(), libc::CMSG_DATA(cmsg).cast(), 2);
            assert!(libc::sendmsg(source.as_raw_fd(), &msg, 0) > 0);
        }
        let error = recv(&dest).unwrap_err().to_string();
        assert!(error.contains("names 1 descriptors, 2 arrived"), "{error}");
    }

    #[test]
    fn the_receiver_refuses_another_frame_and_an_oversized_layout() {
        let (source, dest) = UnixStream::pair().unwrap();
        (&source).write_all(&[1, 0, 0, 0, 0]).unwrap();
        assert!(recv(&dest)
            .unwrap_err()
            .to_string()
            .contains("expected the handoff"));

        let (source, dest) = UnixStream::pair().unwrap();
        let mut frame = vec![TAG_HANDOFF];
        frame.extend_from_slice(&(MAX_LAYOUT_BYTES + 1).to_le_bytes());
        (&source).write_all(&frame).unwrap();
        assert!(recv(&dest).unwrap_err().to_string().contains("too large"));

        let (source, dest) = UnixStream::pair().unwrap();
        drop(source);
        assert!(recv(&dest).is_err());
    }
}
