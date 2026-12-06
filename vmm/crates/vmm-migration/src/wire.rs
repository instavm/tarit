//! The migration stream: tagged, length-prefixed frames over any byte stream.
//!
//! A frame is a one-byte tag, a little-endian `u32` payload length, then the
//! payload. Pages are a guest-physical address and raw bytes, read straight
//! into guest memory; metadata frames are JSON. Every length and address is
//! checked before anything is read into memory: the destination treats the
//! stream as untrusted input.

use crate::negotiation::{NegotiationError, NegotiationRequest, MAX_REJECT_REASON_BYTES};
use std::io::{self, Read, Write};

/// Guest page size; page frames carry whole pages only.
pub const PAGE_SIZE: u64 = 4096;
/// Largest page frame payload after its address: 2 MiB of pages.
pub const MAX_PAGES_BYTES: u32 = 2 * 1024 * 1024;
/// Largest serialized VM state. Device and vCPU state is far below this.
pub const MAX_STATE_BYTES: u32 = 64 * 1024 * 1024;
/// Largest JSON metadata frame.
pub const MAX_METADATA_BYTES: u32 = 64 * 1024;

const TAG_HELLO: u8 = 1;
const TAG_ACCEPT: u8 = 2;
const TAG_REJECT: u8 = 3;
const TAG_PAGES: u8 = 4;
const TAG_ROUND_END: u8 = 5;
const TAG_STATE: u8 = 6;
const TAG_RUNNING: u8 = 7;
const TAG_FAILED: u8 = 8;

#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("migration stream: {0}")]
    Io(#[from] io::Error),
    #[error("migration stream ended")]
    Closed,
    #[error("unknown frame tag {0}")]
    UnknownTag(u8),
    #[error("frame {tag} of {len} bytes exceeds its limit of {max}")]
    TooLarge { tag: u8, len: u32, max: u32 },
    #[error("expected {expected}, got frame {got}")]
    Unexpected { expected: &'static str, got: u8 },
    #[error("page frame at {gpa:#x} of {len} bytes is not whole pages within {limit:#x}")]
    PageBounds { gpa: u64, len: u64, limit: u64 },
    #[error("malformed {0} frame")]
    Malformed(&'static str),
    #[error("negotiation: {0}")]
    Negotiation(#[from] NegotiationError),
}

/// What the destination answers after the VM state arrives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The destination runs the VM. `resumed_at_ns` is its `CLOCK_MONOTONIC`
    /// instant of resuming the first vCPU.
    Running { resumed_at_ns: u64 },
    /// The destination did not start the VM; the source may resume it.
    Failed(String),
}

/// One frame header: its tag and payload length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub tag: u8,
    pub len: u32,
}

impl Header {
    fn limit(tag: u8) -> Result<u32, WireError> {
        Ok(match tag {
            TAG_HELLO | TAG_REJECT | TAG_FAILED => MAX_METADATA_BYTES,
            TAG_ACCEPT => 0,
            TAG_PAGES => 8 + MAX_PAGES_BYTES,
            TAG_ROUND_END => 4,
            TAG_STATE => MAX_STATE_BYTES,
            TAG_RUNNING => 8,
            other => return Err(WireError::UnknownTag(other)),
        })
    }
}

/// Writes frames. Pages are buffered by the caller's writer; metadata frames
/// that end a phase flush.
pub struct FrameWriter<W: Write> {
    inner: W,
}

impl<W: Write> FrameWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner }
    }

    pub fn into_inner(self) -> W {
        self.inner
    }

    fn header(&mut self, tag: u8, len: usize) -> Result<(), WireError> {
        let len = u32::try_from(len).map_err(|_| WireError::TooLarge {
            tag,
            len: u32::MAX,
            max: Header::limit(tag).unwrap_or(0),
        })?;
        let max = Header::limit(tag)?;
        if len > max {
            return Err(WireError::TooLarge { tag, len, max });
        }
        let mut header = [0u8; 5];
        header[0] = tag;
        header[1..].copy_from_slice(&len.to_le_bytes());
        self.inner.write_all(&header)?;
        Ok(())
    }

    fn json<T: serde::Serialize>(&mut self, tag: u8, value: &T) -> Result<(), WireError> {
        let body = serde_json::to_vec(value).map_err(|_| WireError::Malformed("metadata"))?;
        self.header(tag, body.len())?;
        self.inner.write_all(&body)?;
        self.inner.flush()?;
        Ok(())
    }

    pub fn hello(&mut self, request: &NegotiationRequest) -> Result<(), WireError> {
        request.validate()?;
        self.json(TAG_HELLO, request)
    }

    pub fn accept(&mut self) -> Result<(), WireError> {
        self.header(TAG_ACCEPT, 0)?;
        self.inner.flush()?;
        Ok(())
    }

    pub fn reject(&mut self, reason: &str) -> Result<(), WireError> {
        self.text(TAG_REJECT, reason)
    }

    /// Whole pages starting at guest-physical `gpa`, in frames of at most
    /// [`MAX_PAGES_BYTES`]. Not flushed: the round's end flushes.
    pub fn pages(&mut self, gpa: u64, bytes: &[u8]) -> Result<(), WireError> {
        if !(bytes.len() as u64).is_multiple_of(PAGE_SIZE) {
            return Err(WireError::PageBounds {
                gpa,
                len: bytes.len() as u64,
                limit: u64::MAX,
            });
        }
        let mut at = gpa;
        for chunk in bytes.chunks(MAX_PAGES_BYTES as usize) {
            self.header(TAG_PAGES, 8 + chunk.len())?;
            self.inner.write_all(&at.to_le_bytes())?;
            self.inner.write_all(chunk)?;
            at = at
                .checked_add(chunk.len() as u64)
                .ok_or(WireError::Malformed("pages"))?;
        }
        Ok(())
    }

    pub fn round_end(&mut self, round: u32) -> Result<(), WireError> {
        self.header(TAG_ROUND_END, 4)?;
        self.inner.write_all(&round.to_le_bytes())?;
        self.inner.flush()?;
        Ok(())
    }

    /// The VM state, with the instants the guest's clocks were read, so the
    /// destination can advance them over the blackout.
    pub fn state(&mut self, times: CaptureTimes, blob: &[u8]) -> Result<(), WireError> {
        self.state_unflushed(times, blob)?;
        self.inner.flush()?;
        Ok(())
    }

    /// [`Self::state`] left in the writer's buffer. A failure injected after
    /// this reproduces a send that failed with the state still buffered.
    #[doc(hidden)]
    pub fn state_unflushed(&mut self, times: CaptureTimes, blob: &[u8]) -> Result<(), WireError> {
        self.header(TAG_STATE, CaptureTimes::BYTES + blob.len())?;
        self.inner.write_all(&times.vcpus_ns.to_le_bytes())?;
        self.inner.write_all(&times.vm_ns.to_le_bytes())?;
        self.inner.write_all(blob)?;
        Ok(())
    }

    pub fn outcome(&mut self, outcome: &Outcome) -> Result<(), WireError> {
        match outcome {
            Outcome::Running { resumed_at_ns } => {
                self.header(TAG_RUNNING, 8)?;
                self.inner.write_all(&resumed_at_ns.to_le_bytes())?;
                self.inner.flush()?;
                Ok(())
            }
            Outcome::Failed(reason) => self.text(TAG_FAILED, reason),
        }
    }

    fn text(&mut self, tag: u8, text: &str) -> Result<(), WireError> {
        let mut end = text.len().min(MAX_REJECT_REASON_BYTES);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        self.header(tag, end)?;
        self.inner.write_all(&text.as_bytes()[..end])?;
        self.inner.flush()?;
        Ok(())
    }
}

/// What a destination reads during pre-copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inbound {
    /// A page frame; read its bytes with [`FrameReader::read_pages_into`].
    Pages {
        gpa: u64,
        len: u64,
    },
    RoundEnd(u32),
    /// The final VM state; the residual pages came before it.
    State {
        blob: Vec<u8>,
        times: CaptureTimes,
    },
}

/// The source's `CLOCK_REALTIME`, in nanoseconds, when it read the guest's
/// clocks: each vCPU's TSC when the vCPUs paused for the final stop, and
/// kvmclock with the rest of the VM state, after the residual pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureTimes {
    pub vcpus_ns: u64,
    pub vm_ns: u64,
}

impl CaptureTimes {
    const BYTES: usize = 16;
}

/// Reads frames, checking every length against its tag's limit.
pub struct FrameReader<R: Read> {
    inner: R,
}

impl<R: Read> FrameReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner }
    }

    fn header(&mut self) -> Result<Header, WireError> {
        let mut header = [0u8; 5];
        if let Err(error) = self.inner.read_exact(&mut header) {
            return Err(if error.kind() == io::ErrorKind::UnexpectedEof {
                WireError::Closed
            } else {
                error.into()
            });
        }
        let tag = header[0];
        let len = u32::from_le_bytes(header[1..].try_into().expect("four bytes"));
        let max = Header::limit(tag)?;
        if len > max {
            return Err(WireError::TooLarge { tag, len, max });
        }
        Ok(Header { tag, len })
    }

    fn payload(&mut self, len: u32) -> Result<Vec<u8>, WireError> {
        let mut body = vec![0u8; len as usize];
        self.inner.read_exact(&mut body).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                WireError::Closed
            } else {
                error.into()
            }
        })?;
        Ok(body)
    }

    pub fn hello(&mut self) -> Result<NegotiationRequest, WireError> {
        let header = self.header()?;
        if header.tag != TAG_HELLO {
            return Err(WireError::Unexpected {
                expected: "Hello",
                got: header.tag,
            });
        }
        let body = self.payload(header.len)?;
        let request: NegotiationRequest =
            serde_json::from_slice(&body).map_err(|_| WireError::Malformed("Hello"))?;
        request.validate()?;
        Ok(request)
    }

    /// `Ok(())` for Accept; the reason for Reject.
    pub fn answer(&mut self) -> Result<Result<(), String>, WireError> {
        let header = self.header()?;
        match header.tag {
            TAG_ACCEPT => Ok(Ok(())),
            TAG_REJECT => Ok(Err(self.text(header.len)?)),
            got => Err(WireError::Unexpected {
                expected: "Accept or Reject",
                got,
            }),
        }
    }

    /// The next pre-copy frame. `limit` is the guest memory size: a page frame
    /// that does not fit inside it is an error, before any byte is read.
    pub fn next(&mut self, limit: u64) -> Result<Inbound, WireError> {
        let header = self.header()?;
        match header.tag {
            TAG_PAGES => {
                if header.len < 8 {
                    return Err(WireError::Malformed("Pages"));
                }
                let mut gpa = [0u8; 8];
                self.inner.read_exact(&mut gpa)?;
                let gpa = u64::from_le_bytes(gpa);
                let len = u64::from(header.len - 8);
                let fits = gpa.is_multiple_of(PAGE_SIZE)
                    && len.is_multiple_of(PAGE_SIZE)
                    && len > 0
                    && gpa.checked_add(len).is_some_and(|end| end <= limit);
                if !fits {
                    return Err(WireError::PageBounds { gpa, len, limit });
                }
                Ok(Inbound::Pages { gpa, len })
            }
            TAG_ROUND_END => {
                let body = self.payload(header.len)?;
                let round = body
                    .try_into()
                    .map(u32::from_le_bytes)
                    .map_err(|_| WireError::Malformed("RoundEnd"))?;
                Ok(Inbound::RoundEnd(round))
            }
            TAG_STATE => {
                let mut body = self.payload(header.len)?;
                if body.len() < CaptureTimes::BYTES {
                    return Err(WireError::Malformed("State"));
                }
                let blob = body.split_off(CaptureTimes::BYTES);
                let time = |at: usize| {
                    u64::from_le_bytes(body[at..at + 8].try_into().expect("eight bytes"))
                };
                Ok(Inbound::State {
                    blob,
                    times: CaptureTimes {
                        vcpus_ns: time(0),
                        vm_ns: time(8),
                    },
                })
            }
            got => Err(WireError::Unexpected {
                expected: "Pages, RoundEnd or State",
                got,
            }),
        }
    }

    /// The bytes of the page frame [`Self::next`] just returned, into `dest`,
    /// which must be exactly that frame's length.
    pub fn read_pages_into(&mut self, dest: &mut [u8]) -> Result<(), WireError> {
        self.inner.read_exact(dest).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                WireError::Closed
            } else {
                error.into()
            }
        })
    }

    pub fn outcome(&mut self) -> Result<Outcome, WireError> {
        let header = self.header()?;
        match header.tag {
            TAG_RUNNING => {
                let body = self.payload(header.len)?;
                let at = body
                    .try_into()
                    .map(u64::from_le_bytes)
                    .map_err(|_| WireError::Malformed("Running"))?;
                Ok(Outcome::Running { resumed_at_ns: at })
            }
            TAG_FAILED => Ok(Outcome::Failed(self.text(header.len)?)),
            got => Err(WireError::Unexpected {
                expected: "Running or Failed",
                got,
            }),
        }
    }

    fn text(&mut self, len: u32) -> Result<String, WireError> {
        let body = self.payload(len)?;
        String::from_utf8(body).map_err(|_| WireError::Malformed("text"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMES: CaptureTimes = CaptureTimes {
        vcpus_ns: 1_700_000_000_123_456_789,
        vm_ns: 1_700_000_000_125_000_000,
    };
    use std::io::Cursor;

    fn hello() -> NegotiationRequest {
        NegotiationRequest {
            protocol_version: crate::negotiation::SUPPORTED_PROTOCOL_VERSION,
            vmm_version: "0.2.0".into(),
            cpu_template: "bare".into(),
            ram_mib: 256,
            vcpu_count: 2,
            device_model_hash: [7; 32],
            volume_ids: vec!["vol-1".into()],
            memory_bytes: 0,
            hotplug_boot_bytes: None,
            migration_id: 0,
            resume_secret: String::new(),
        }
    }

    #[test]
    fn a_whole_migration_stream_round_trips() {
        let mut out = FrameWriter::new(Vec::new());
        out.hello(&hello()).unwrap();
        let page = vec![0xAB; PAGE_SIZE as usize * 3];
        out.pages(PAGE_SIZE * 2, &page).unwrap();
        out.round_end(1).unwrap();
        out.state(TIMES, b"state-blob").unwrap();
        let bytes = out.into_inner();

        let mut input = FrameReader::new(Cursor::new(bytes));
        assert_eq!(input.hello().unwrap().ram_mib, 256);
        let limit = 256 * 1024 * 1024;
        let Inbound::Pages { gpa, len } = input.next(limit).unwrap() else {
            panic!("expected pages");
        };
        assert_eq!((gpa, len), (PAGE_SIZE * 2, PAGE_SIZE * 3));
        let mut got = vec![0u8; len as usize];
        input.read_pages_into(&mut got).unwrap();
        assert_eq!(got, page);
        assert_eq!(input.next(limit).unwrap(), Inbound::RoundEnd(1));
        assert_eq!(
            input.next(limit).unwrap(),
            Inbound::State {
                blob: b"state-blob".to_vec(),
                times: TIMES,
            }
        );
        assert!(matches!(input.next(limit), Err(WireError::Closed)));
    }

    #[test]
    fn large_runs_split_into_bounded_frames() {
        let mut out = FrameWriter::new(Vec::new());
        let run = vec![1u8; MAX_PAGES_BYTES as usize + PAGE_SIZE as usize];
        out.pages(0, &run).unwrap();
        let mut input = FrameReader::new(Cursor::new(out.into_inner()));
        let mut seen = Vec::new();
        while let Ok(Inbound::Pages { gpa, len }) = input.next(u64::MAX) {
            let mut sink = vec![0u8; len as usize];
            input.read_pages_into(&mut sink).unwrap();
            seen.push((gpa, len));
        }
        assert_eq!(
            seen,
            [
                (0, u64::from(MAX_PAGES_BYTES)),
                (u64::from(MAX_PAGES_BYTES), PAGE_SIZE)
            ]
        );
    }

    #[test]
    fn answers_and_outcomes_round_trip() {
        let mut out = FrameWriter::new(Vec::new());
        out.accept().unwrap();
        out.reject("different CPU template").unwrap();
        out.outcome(&Outcome::Running { resumed_at_ns: 42 })
            .unwrap();
        out.outcome(&Outcome::Failed("device build failed".into()))
            .unwrap();
        let mut input = FrameReader::new(Cursor::new(out.into_inner()));
        assert_eq!(input.answer().unwrap(), Ok(()));
        assert_eq!(
            input.answer().unwrap(),
            Err("different CPU template".into())
        );
        assert_eq!(
            input.outcome().unwrap(),
            Outcome::Running { resumed_at_ns: 42 }
        );
        assert_eq!(
            input.outcome().unwrap(),
            Outcome::Failed("device build failed".into())
        );
    }

    fn frame(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![tag];
        bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn page_frames_outside_guest_memory_are_refused_before_their_bytes_are_read() {
        let limit = 16 * PAGE_SIZE;
        for (gpa, len) in [
            (limit, PAGE_SIZE),                    // starts past the end
            (limit - PAGE_SIZE, 2 * PAGE_SIZE),    // runs past the end
            (u64::MAX - PAGE_SIZE + 1, PAGE_SIZE), // wraps
            (100, PAGE_SIZE),                      // unaligned address
        ] {
            let mut payload = gpa.to_le_bytes().to_vec();
            payload.extend(vec![0u8; len as usize]);
            let mut input = FrameReader::new(Cursor::new(frame(TAG_PAGES, &payload)));
            assert!(
                matches!(input.next(limit), Err(WireError::PageBounds { .. })),
                "{gpa:#x}+{len}"
            );
        }
        // A partial page.
        let mut payload = 0u64.to_le_bytes().to_vec();
        payload.extend(vec![0u8; 100]);
        let mut input = FrameReader::new(Cursor::new(frame(TAG_PAGES, &payload)));
        assert!(matches!(
            input.next(limit),
            Err(WireError::PageBounds { .. })
        ));
    }

    #[test]
    fn oversized_unknown_and_out_of_order_frames_are_refused() {
        let mut huge = vec![TAG_STATE];
        huge.extend_from_slice(&(MAX_STATE_BYTES + 1).to_le_bytes());
        assert!(matches!(
            FrameReader::new(Cursor::new(huge)).next(u64::MAX),
            Err(WireError::TooLarge { .. })
        ));
        assert!(matches!(
            FrameReader::new(Cursor::new(frame(99, b""))).next(u64::MAX),
            Err(WireError::UnknownTag(99))
        ));
        assert!(matches!(
            FrameReader::new(Cursor::new(frame(TAG_ACCEPT, b""))).next(u64::MAX),
            Err(WireError::Unexpected { .. })
        ));
        assert!(matches!(
            FrameReader::new(Cursor::new(frame(TAG_STATE, b"x"))).hello(),
            Err(WireError::Unexpected { .. })
        ));
        // A Hello that fails validation.
        let mut bad = hello();
        bad.ram_mib = 0;
        let body = serde_json::to_vec(&bad).unwrap();
        assert!(FrameReader::new(Cursor::new(frame(TAG_HELLO, &body)))
            .hello()
            .is_err());
        // A stream cut inside a frame.
        let mut cut = frame(TAG_STATE, b"0123456789");
        cut.truncate(9);
        assert!(matches!(
            FrameReader::new(Cursor::new(cut)).next(u64::MAX),
            Err(WireError::Closed)
        ));
        // A state too short to carry its capture times.
        assert!(matches!(
            FrameReader::new(Cursor::new(frame(TAG_STATE, b"fifteen bytes.."))).next(u64::MAX),
            Err(WireError::Malformed("State"))
        ));
    }
}
