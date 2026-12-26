//! UFFD lazy restore — the critical path to <10ms restore.
//!
//! Register guest memory with userfaultfd, hand the fd to a
//! userspace handler; the handler `mmap`s the snapshot file and resolves
//! each fault with a single `UFFDIO_COPY` directly from the mapping. A restore
//! with an integrity manifest reads the file instead, chunk by chunk.

#![cfg(target_os = "linux")]

use crate::dirty::SoftwareDirtyBitmap;
use sha2::{Digest, Sha256};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum UffdRestoreError {
    #[error(
        "/dev/userfaultfd: {0} (lazy restore needs Linux 6.1 or newer and the device \
         opened before the jail, or a node this process may open)"
    )]
    Userfaultfd(#[source] std::io::Error),
    #[error("userfaultfd: {0}")]
    Uffd(String),
    #[error("mmap: {0}")]
    Mmap(String),
    #[error("snapshot length mismatch: expected {expected} bytes, got {got} bytes")]
    SnapshotLength { expected: u64, got: u64 },
    #[error("snapshot range exceeds file length: end {end} > file length {file_len}")]
    SnapshotRange { end: u64, file_len: u64 },
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

#[allow(dead_code)]
pub struct LazyRestore {
    snapshot_mmap: *const u8,
    snapshot_mmap_len: usize,
    uffd_fd: Option<OwnedFd>,
    handler_thread: Option<std::thread::JoinHandle<()>>,
    pages_served: std::sync::Arc<std::sync::atomic::AtomicU64>,
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Written on drop so the handler sees `shutdown` at once rather than
    /// at the end of its poll timeout.
    wake_fd: Option<OwnedFd>,
    page_discard: LazyPageDiscard,
}

/// Coordinates an intentional guest-page discard with the UFFD fault handler.
/// Without this fence a later missing-page fault would resurrect snapshot data
/// that virtio-balloon had explicitly returned to the host.
#[derive(Clone)]
pub struct LazyPageDiscard {
    guest_base: usize,
    guest_len: usize,
    discarded_pages: std::sync::Arc<std::sync::Mutex<Vec<bool>>>,
    // Discards so far, each counted before it releases a page.
    discards: std::sync::Arc<std::sync::atomic::AtomicU64>,
    // Excludes MADV_DONTNEED while a host-side snapshot reader is walking the
    // UFFD-backed range. The fault handler intentionally does not take this
    // fence: it must always remain able to resolve the snapshot reader's
    // missing-page fault.
    snapshot_fence: std::sync::Arc<std::sync::RwLock<()>>,
    // The snapshot the handler serves missing pages from.
    source: LazySource,
    // Chunks the guest has needed since restore, plus the working set it was
    // restored with. A live snapshot of this guest records it as the next
    // restore's working set.
    touched: Option<TouchedChunks>,
    initially_missing: bool,
}

/// One bit per integrity chunk, set by the fault handler.
#[derive(Clone)]
struct TouchedChunks {
    bits: std::sync::Arc<Vec<std::sync::atomic::AtomicU64>>,
    chunks: usize,
}

impl TouchedChunks {
    fn new(chunks: usize, initial: &[u32]) -> Self {
        let bits = (0..chunks.div_ceil(64))
            .map(|_| std::sync::atomic::AtomicU64::new(0))
            .collect::<Vec<_>>();
        let touched = Self {
            bits: std::sync::Arc::new(bits),
            chunks,
        };
        for &chunk in initial {
            touched.mark(chunk as usize);
        }
        touched
    }

    fn mark(&self, chunk: usize) {
        if chunk < self.chunks {
            self.bits[chunk / 64].fetch_or(1 << (chunk % 64), std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn indices(&self) -> Vec<u32> {
        let mut indices = Vec::new();
        for (word_index, word) in self.bits.iter().enumerate() {
            let mut word = word.load(std::sync::atomic::Ordering::Relaxed);
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                word &= word - 1;
                if let Ok(index) = u32::try_from(word_index * 64 + bit) {
                    indices.push(index);
                }
            }
        }
        indices
    }
}

/// What [`LazyPageDiscard::clone_untouched`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloneOutcome {
    /// The range now shares the snapshot's blocks.
    Cloned,
    /// Not for this range (a discarded page, or misaligned); others may clone.
    NotThisRange,
    /// The files cannot share blocks; no range will clone.
    Unsupported,
}

/// Where a lazily restored guest's missing pages come from.
#[derive(Clone)]
struct LazySource {
    file: std::sync::Arc<std::fs::File>,
    offset: u64,
    integrity: Option<std::sync::Arc<ChunkIntegrity>>,
    /// The manifest hash of an all-zero chunk, when there is a manifest.
    zero_chunk_hash: Option<[u8; 32]>,
}

/// Chunk size of [`LazyPageDiscard::read_untouched`] without a manifest.
const UNTOUCHED_READ_CHUNK: usize = 2 * 1024 * 1024;

impl LazyPageDiscard {
    pub fn snapshot_fence(&self) -> std::sync::Arc<std::sync::RwLock<()>> {
        self.snapshot_fence.clone()
    }

    /// How many discards this guest has made. While the write side of
    /// [`Self::snapshot_fence`] is held, a count that differs from an earlier
    /// one means a page map read back then may name released pages.
    pub fn discards(&self) -> u64 {
        self.discards.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Integrity chunks this guest has needed since its restore, together
    /// with the working set it was restored with, ascending. Empty for a
    /// restore without an integrity manifest.
    pub fn working_set(&self) -> Vec<u32> {
        self.touched
            .as_ref()
            .map_or_else(Vec::new, TouchedChunks::indices)
    }

    /// A conservative page map when this range started entirely missing. A
    /// chunk that the handler has never attempted to populate still comes
    /// from the snapshot. A marked chunk can include pages still missing.
    pub fn possibly_populated_pages(&self) -> Option<Vec<bool>> {
        const PAGE: usize = 4096;
        if !self.initially_missing {
            return None;
        }
        let touched = self.touched.as_ref()?;
        let chunk_pages = self.untouched_chunk() / PAGE;
        let mut pages = vec![false; self.guest_len / PAGE];
        // Synchronize with in-flight copy/zeropage ioctls before sampling the
        // bits. Subsequent writes are covered by the live snapshot dirty log.
        let _guard = self.discarded_pages.lock().ok()?;
        for chunk in touched.indices() {
            let start = chunk as usize * chunk_pages;
            let end = (start + chunk_pages).min(pages.len());
            pages[start..end].fill(true);
        }
        Some(pages)
    }

    /// The unit [`Self::read_untouched`] reads: one integrity chunk, or
    /// 2 MiB without a manifest.
    pub fn untouched_chunk(&self) -> usize {
        self.source
            .integrity
            .as_ref()
            .map_or(UNTOUCHED_READ_CHUNK, |integrity| integrity.chunk_size)
    }

    /// The bytes guest RAM at `offset..offset + out.len()` resolves to where
    /// the guest has not touched it, produced the way the fault handler
    /// produces them: read from the snapshot, each chunk checked against the
    /// integrity manifest when there is one, balloon-discarded pages zero.
    /// A host-side reader (a snapshot) uses this instead of reading through
    /// the mapping, which would fault every page into guest memory.
    /// `offset` must start a chunk; `out` covers whole chunks, the last one
    /// possibly cut short by the end of RAM. A chunk that fails its check is
    /// an error here (the handler, which cannot leave a fault unresolved,
    /// terminates the VMM on one).
    pub fn read_untouched(&self, offset: usize, out: &mut [u8]) -> Result<(), UffdRestoreError> {
        use std::os::unix::fs::FileExt;
        const PAGE_SIZE: usize = 4096;
        let chunk = self.untouched_chunk();
        let end = offset
            .checked_add(out.len())
            .filter(|end| *end <= self.guest_len)
            .ok_or_else(|| UffdRestoreError::Uffd("untouched read beyond guest RAM".into()))?;
        if !offset.is_multiple_of(chunk)
            || (!out.len().is_multiple_of(chunk) && end != self.guest_len)
        {
            return Err(UffdRestoreError::Uffd(
                "untouched read must cover whole chunks".into(),
            ));
        }
        if let Some(integrity) = self.source.integrity.as_ref() {
            for (index, bytes) in out.chunks_mut(chunk).enumerate() {
                let chunk_index = offset / chunk + index;
                let expected = integrity.chunk_hashes.get(chunk_index).ok_or_else(|| {
                    UffdRestoreError::Uffd(format!("no integrity hash for chunk {chunk_index}"))
                })?;
                // As in the fault handler: a chunk recorded as all zeros is
                // zeros, with nothing to read or verify.
                if bytes.len() == chunk && self.source.zero_chunk_hash.as_ref() == Some(expected) {
                    bytes.fill(0);
                    continue;
                }
                self.source
                    .file
                    .read_exact_at(bytes, self.source.offset + (offset + index * chunk) as u64)?;
                if !chunk_sha256_matches(bytes, expected) {
                    return Err(UffdRestoreError::Uffd(format!(
                        "snapshot integrity failure at chunk {chunk_index}"
                    )));
                }
            }
        } else {
            self.source
                .file
                .read_exact_at(out, self.source.offset + offset as u64)?;
        }
        let discarded = self
            .discarded_pages
            .lock()
            .map_err(|_| UffdRestoreError::Uffd("discard bitmap lock poisoned".into()))?;
        for (index, page) in out.chunks_mut(PAGE_SIZE).enumerate() {
            if discarded
                .get(offset / PAGE_SIZE + index)
                .copied()
                .unwrap_or(false)
            {
                page.fill(0);
            }
        }
        Ok(())
    }

    /// Copy snapshot-visible bytes without faulting missing guest pages in.
    /// `guest` is the live guest RAM this restore serves; resident pages are
    /// copied from it. `populated` must describe present OR swapped pages
    /// while discard is excluded by snapshot_fence (or all guest/device
    /// workers are paused). Resident/swapped pages contain current guest
    /// writes; missing discarded pages are zero, and other missing pages come
    /// from the verified source, read only for the integrity chunks that have
    /// such a page.
    pub fn read_snapshot_range(
        &self,
        guest: &[u8],
        offset: usize,
        out: &mut [u8],
        populated: &[bool],
    ) -> Result<(), UffdRestoreError> {
        const PAGE: usize = 4096;
        if guest.as_ptr() as usize != self.guest_base || guest.len() != self.guest_len {
            return Err(UffdRestoreError::Uffd(
                "snapshot read from memory this restore does not serve".into(),
            ));
        }
        let end = offset
            .checked_add(out.len())
            .filter(|end| *end <= self.guest_len)
            .ok_or_else(|| UffdRestoreError::Uffd("snapshot read beyond guest RAM".into()))?;
        if populated.len() != self.guest_len / PAGE {
            return Err(UffdRestoreError::Uffd(
                "snapshot population map length mismatch".into(),
            ));
        }
        if out.is_empty() {
            return Ok(());
        }
        let chunk = self.untouched_chunk();
        let first_chunk = offset / chunk * chunk;
        let source_chunks = {
            let discarded = self
                .discarded_pages
                .lock()
                .map_err(|_| UffdRestoreError::Uffd("discard bitmap lock poisoned".into()))?;
            (first_chunk..end)
                .step_by(chunk)
                .filter(|&at| {
                    let from = at.max(offset);
                    let to = (at + chunk).min(end);
                    (from / PAGE..to.div_ceil(PAGE))
                        .any(|page| !populated[page] && !discarded[page])
                })
                .collect::<Vec<_>>()
        };
        out.fill(0);
        if !source_chunks.is_empty() {
            let mut bytes = vec![0; chunk.min(self.guest_len)];
            for at in source_chunks {
                let chunk_end = (at + chunk).min(self.guest_len);
                self.read_untouched(at, &mut bytes[..chunk_end - at])?;
                let from = at.max(offset);
                let to = chunk_end.min(end);
                out[from - offset..to - offset].copy_from_slice(&bytes[from - at..to - at]);
            }
        }
        // Never touch a missing page: doing so would allocate a zero page for
        // a balloon discard and undo the host-memory reclaim.
        for (page, present) in populated
            .iter()
            .enumerate()
            .take(end.div_ceil(PAGE))
            .skip(offset / PAGE)
        {
            if *present {
                let from = (page * PAGE).max(offset);
                let to = ((page + 1) * PAGE).min(end);
                out[from - offset..to - offset].copy_from_slice(&guest[from..to]);
            }
        }
        Ok(())
    }

    /// Put the snapshot bytes behind untouched guest RAM `offset..offset +
    /// len` into `dest` at `dest_offset` by sharing the snapshot file's
    /// blocks (a reflink) instead of writing them. Each chunk is first
    /// checked against the integrity manifest, as [`Self::read_untouched`]
    /// checks it, so a damaged chunk is an error rather than carried into
    /// `dest` under a new hash. A chunk the manifest records as all zeros is
    /// not cloned at all: its bytes are never read, so they stay a hole in
    /// `dest`, which must still be one there (a freshly sized file is). When
    /// nothing was cloned the caller writes the bytes itself.
    pub fn clone_untouched(
        &self,
        offset: usize,
        len: usize,
        dest: &std::fs::File,
        dest_offset: u64,
    ) -> Result<CloneOutcome, UffdRestoreError> {
        use std::os::unix::fs::FileExt;
        const PAGE_SIZE: usize = 4096;
        const BLOCK: u64 = 4096;
        // struct file_clone_range from linux/fs.h.
        #[repr(C)]
        struct FileCloneRange {
            src_fd: i64,
            src_offset: u64,
            src_length: u64,
            dest_offset: u64,
        }
        const FICLONERANGE: libc::Ioctl = 0x4020_940D;

        let src_offset = self.source.offset + offset as u64;
        let end = offset
            .checked_add(len)
            .filter(|end| *end <= self.guest_len)
            .ok_or_else(|| UffdRestoreError::Uffd("untouched clone beyond guest RAM".into()))?;
        if len == 0
            || !src_offset.is_multiple_of(BLOCK)
            || !dest_offset.is_multiple_of(BLOCK)
            || !(len as u64).is_multiple_of(BLOCK)
        {
            return Ok(CloneOutcome::NotThisRange);
        }
        {
            let discarded = self
                .discarded_pages
                .lock()
                .map_err(|_| UffdRestoreError::Uffd("discard bitmap lock poisoned".into()))?;
            if (offset / PAGE_SIZE..end.div_ceil(PAGE_SIZE))
                .any(|page| discarded.get(page).copied().unwrap_or(false))
            {
                return Ok(CloneOutcome::NotThisRange);
            }
        }
        // Runs of guest offsets to clone: everything without a manifest,
        // otherwise each run of verified chunks between all-zero ones.
        let mut runs: Vec<(usize, usize)> = Vec::new();
        if let Some(integrity) = self.source.integrity.as_ref() {
            let chunk = integrity.chunk_size;
            if !offset.is_multiple_of(chunk)
                || (!len.is_multiple_of(chunk) && end != self.guest_len)
            {
                return Ok(CloneOutcome::NotThisRange);
            }
            let mut buffer = vec![0u8; chunk];
            for at in (offset..end).step_by(chunk) {
                let chunk_index = at / chunk;
                let expected = integrity.chunk_hashes.get(chunk_index).ok_or_else(|| {
                    UffdRestoreError::Uffd(format!("no integrity hash for chunk {chunk_index}"))
                })?;
                let bytes = &mut buffer[..chunk.min(end - at)];
                if bytes.len() == chunk && self.source.zero_chunk_hash.as_ref() == Some(expected) {
                    continue;
                }
                self.source
                    .file
                    .read_exact_at(bytes, self.source.offset + at as u64)?;
                if !chunk_sha256_matches(bytes, expected) {
                    return Err(UffdRestoreError::Uffd(format!(
                        "snapshot integrity failure at chunk {chunk_index}"
                    )));
                }
                match runs.last_mut() {
                    Some((_, run_end)) if *run_end == at => *run_end = at + bytes.len(),
                    _ => runs.push((at, at + bytes.len())),
                }
            }
        } else {
            runs.push((offset, end));
        }
        for (run_start, run_end) in runs {
            let length = (run_end - run_start) as u64;
            let range = FileCloneRange {
                src_fd: i64::from(self.source.file.as_raw_fd()),
                src_offset: self.source.offset + run_start as u64,
                // The last chunk of RAM may be short; the clone still covers
                // whole blocks, as RAM ends on one.
                src_length: length.next_multiple_of(BLOCK),
                dest_offset: dest_offset + (run_start - offset) as u64,
            };
            // SAFETY: `range` is a fully initialised file_clone_range that
            // the kernel only reads; both descriptors are open.
            let rc = unsafe {
                libc::ioctl(
                    dest.as_raw_fd(),
                    FICLONERANGE,
                    &range as *const FileCloneRange,
                )
            };
            if rc != 0 {
                return Ok(CloneOutcome::Unsupported);
            }
        }
        Ok(CloneOutcome::Cloned)
    }

    pub fn discard(&self, offset: usize, len: usize) -> Result<(), UffdRestoreError> {
        const PAGE_SIZE: usize = 4096;
        if len == 0
            || !offset.is_multiple_of(PAGE_SIZE)
            || !len.is_multiple_of(PAGE_SIZE)
            || offset
                .checked_add(len)
                .is_none_or(|end| end > self.guest_len)
        {
            return Err(UffdRestoreError::Uffd(
                "discard range must be non-empty, page-aligned, and inside guest memory".into(),
            ));
        }
        let _snapshot_exclusion = self
            .snapshot_fence
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.discards
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut discarded = self
            .discarded_pages
            .lock()
            .map_err(|_| UffdRestoreError::Uffd("discard bitmap lock poisoned".into()))?;
        let page_range = offset / PAGE_SIZE..(offset + len) / PAGE_SIZE;
        for page in page_range.clone() {
            discarded[page] = true;
        }
        // Do not hold the bitmap mutex through MADV_DONTNEED. More
        // importantly, never madvise a missing page: the kernel call may wait
        // for its UFFD fault while the handler is concurrently resolving that
        // same range. Missing pages already consume no resident RAM and the
        // bitmap makes their eventual fault resolve to zero. `mincore` lets us
        // reclaim only pages that are presently resident.
        //
        // * copy first -> discard marks and removes the copied page;
        // * discard first -> the handler observes the bit and copies zeroes.
        //
        // A failed madvise deliberately leaves the bit set. Rolling it back
        // could resurrect snapshot bytes on a later fault after the guest has
        // already relinquished the page.
        drop(discarded);
        let address = self
            .guest_base
            .checked_add(offset)
            .ok_or_else(|| UffdRestoreError::Uffd("discard address overflows".into()))?;
        for page_offset in (0..len).step_by(PAGE_SIZE) {
            let page_address = address
                .checked_add(page_offset)
                .ok_or_else(|| UffdRestoreError::Uffd("discard page overflows".into()))?;
            let mut residency = 0u8;
            // SAFETY: this page-aligned page is inside the validated live mmap;
            // mincore writes exactly one residency byte for one page.
            let rc = unsafe {
                libc::mincore(page_address as *mut libc::c_void, PAGE_SIZE, &mut residency)
            };
            if rc < 0 {
                return Err(UffdRestoreError::Uffd(format!(
                    "mincore before balloon discard: {}",
                    std::io::Error::last_os_error()
                )));
            }
            if residency & 1 == 0 {
                continue;
            }
            // SAFETY: the resident page is inside the guest mmap. Missing
            // pages are skipped above, preventing a UFFD/madvise wait cycle.
            let rc = unsafe {
                libc::madvise(
                    page_address as *mut libc::c_void,
                    PAGE_SIZE,
                    libc::MADV_DONTNEED,
                )
            };
            if rc < 0 {
                return Err(UffdRestoreError::Uffd(format!(
                    "madvise balloon discard: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }
        Ok(())
    }
}

impl LazyRestore {
    pub fn page_discard(&self) -> LazyPageDiscard {
        self.page_discard.clone()
    }

    /// Use only for a newly allocated, untouched anonymous mapping. An
    /// in-place restore can have live pages that never faulted through UFFD.
    pub fn page_discard_for_fresh_mapping(&self) -> LazyPageDiscard {
        LazyPageDiscard {
            initially_missing: true,
            ..self.page_discard()
        }
    }

    #[cfg(all(feature = "test-failpoints", test))]
    fn close_uffd_for_test(&mut self) {
        self.uffd_fd.take();
    }
}

#[derive(Debug, Clone)]
pub struct ChunkIntegrity {
    pub chunk_size: usize,
    pub chunk_hashes: Vec<[u8; 32]>,
    /// Chunks to load before the guest asks for them, ascending: the working
    /// set the snapshot recorded. The fault handler serves them only while no
    /// fault is waiting, and verifies each one like a faulted chunk.
    pub prefetch: Vec<u32>,
}

// SAFETY: `LazyRestore` owns the UFFD fd and mmap lifetime, and the raw mmap
// pointer is read-only after construction. Drop synchronizes shutdown by joining
// the handler thread, then closing the fd, before unmapping the snapshot.
unsafe impl Send for LazyRestore {}
// SAFETY: Shared access only observes atomics/fd ownership; mutable teardown is
// guarded by `Drop`'s unique `&mut self`, so concurrent readers cannot mutate
// the raw mapping.
unsafe impl Sync for LazyRestore {}

impl Drop for LazyRestore {
    fn drop(&mut self) {
        // Signal the handler thread to shut down, and wake it.
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(wake) = self.wake_fd.as_ref() {
            let one = 1u64.to_ne_bytes();
            // SAFETY: writes 8 bytes from a live buffer to an eventfd we own.
            unsafe { libc::write(wake.as_raw_fd(), one.as_ptr().cast(), one.len()) };
        }
        // Join the handler thread before closing the uffd or the wake fd. The
        // handler only holds the raw fd numbers, so closing first would let
        // another thread reuse a number while the handler can still read or
        // ioctl it. Without the wake (it failed), the handler still observes
        // the shutdown flag within one poll interval.
        if let Some(handle) = self.handler_thread.take() {
            let _ = handle.join();
        }
        if let Some(uffd_fd) = self.uffd_fd.take() {
            drop(uffd_fd);
        }
        drop(self.wake_fd.take());
        // Unmap the snapshot.
        if !self.snapshot_mmap.is_null() && self.snapshot_mmap_len > 0 {
            // SAFETY: `snapshot_mmap` was returned by `mmap` with exactly
            // `snapshot_mmap_len` bytes and is unmapped at most once in Drop.
            unsafe { libc::munmap(self.snapshot_mmap as *mut _, self.snapshot_mmap_len) };
        }
    }
}

/// Compute an `_IOWR` ioctl number, matching the kernel's `_IOWR(type, nr, struct_type)` macro.
///
/// The kernel encodes ioctls as:
///   direction (2 bits) | size (14 bits) | type (8 bits) | nr (8 bits)
/// where direction for _IOWR = 0xc0 (READ|WRITE).
const fn iowr(io_type: u8, nr: u8, size: usize) -> u32 {
    const IOC_WRITE: u32 = 1;
    const IOC_READ: u32 = 2;
    const IOC_NRBITS: u32 = 8;
    const IOC_TYPEBITS: u32 = 8;
    const IOC_SIZEBITS: u32 = 14;
    const IOC_NRSHIFT: u32 = 0;
    const IOC_TYPESHIFT: u32 = IOC_NRBITS;
    const IOC_SIZESHIFT: u32 = IOC_NRBITS + IOC_TYPEBITS;
    const IOC_DIRSHIFT: u32 = IOC_NRBITS + IOC_TYPEBITS + IOC_SIZEBITS;
    let dir = (IOC_READ | IOC_WRITE) << IOC_DIRSHIFT;
    let size_shifted = (size as u32 & ((1 << IOC_SIZEBITS) - 1)) << IOC_SIZESHIFT;
    let type_shifted = (io_type as u32) << IOC_TYPESHIFT;
    let nr_shifted = (nr as u32) << IOC_NRSHIFT;
    dir | size_shifted | type_shifted | nr_shifted
}

const UFFD_API: u64 = 0xAA;
const UFFDIO: u8 = 0xAA;
const UFFDIO_API: u32 = iowr(UFFDIO, 0x3F, std::mem::size_of::<UffdioApi>());
const UFFDIO_REGISTER: u32 = iowr(UFFDIO, 0x00, std::mem::size_of::<UffdioRegister>());
const UFFDIO_COPY: u32 = iowr(UFFDIO, 0x03, std::mem::size_of::<UffdioCopy>());
const UFFDIO_ZEROPAGE: u32 = iowr(UFFDIO, 0x04, std::mem::size_of::<UffdioZeropage>());
// Ask the kernel to report MADV_DONTNEED/MADV_REMOVE operations. A pending
// REMOVE event makes UFFDIO_COPY return EAGAIN, so a production handler must
// drain these events and retry deferred faults rather than losing the fault and
// hanging the caller forever.
const UFFD_FEATURE_EVENT_REMOVE: u64 = 1 << 3;
const UFFD_FEATURE_EVENT_REMAP: u64 = 1 << 2;
const UFFD_FEATURE_EVENT_UNMAP: u64 = 1 << 6;
const UFFD_REQUIRED_EVENT_FEATURES: u64 =
    UFFD_FEATURE_EVENT_REMAP | UFFD_FEATURE_EVENT_REMOVE | UFFD_FEATURE_EVENT_UNMAP;
const UFFDIO_REGISTER_MODE_MISSING: u64 = 1;

#[repr(C)]
struct UffdioCopy {
    dst: u64,
    src: u64,
    len: u64,
    mode: u64,
    copy: i64,
}

#[repr(C)]
struct UffdioZeropage {
    range: UffdioRange,
    mode: u64,
    zeropage: i64,
}

/// Map zeros into `len` bytes of registered, missing guest memory at `dst`.
/// Returns the ioctl result; on failure `errno` holds the reason.
fn uffd_zeropage(uffd_fd: libc::c_int, dst: u64, len: usize) -> libc::c_int {
    let zeropage = UffdioZeropage {
        range: UffdioRange {
            start: dst,
            len: len as u64,
        },
        mode: 0,
        zeropage: 0,
    };
    // SAFETY: `zeropage` is a fully initialized ABI struct the kernel reads
    // and whose `zeropage` field it writes back; it outlives the call.
    unsafe { libc::ioctl(uffd_fd, UFFDIO_ZEROPAGE as _, &zeropage) }
}

#[repr(C)]
struct UffdioRegister {
    range: UffdioRange,
    mode: u64,
    /// Output field the kernel fills with the ioctls valid for this range.
    /// It is part of the ABI struct (total 32 bytes); omitting it makes the
    /// computed `_IOWR` size wrong (24 vs 32), so the kernel does not match
    /// `UFFDIO_REGISTER` and returns EINVAL.
    ioctls: u64,
}

#[repr(C)]
struct UffdioRange {
    start: u64,
    len: u64,
}

#[repr(C)]
struct UffdioApi {
    api: u64,
    features: u64,
    ioctls: u64,
}

// The kernel's uffd_msg struct is 32 bytes. We use a raw byte array to
// avoid union issues and extract the event type + fault address at known
// offsets (verified against kernel headers on Linux 6.17).
const UFFD_MSG_SIZE: usize = 32;
const UFFD_MSG_EVENT_OFFSET: usize = 0;
const UFFD_EVENT_PAGEFAULT: u8 = 0x12;
const UFFD_EVENT_REMAP: u8 = 0x14;
const UFFD_EVENT_REMOVE: u8 = 0x15;
const UFFD_EVENT_UNMAP: u8 = 0x16;
/// Absolute byte offset of `arg.pagefault.address` within the 32-byte
/// `uffd_msg`: event at 0, the arg union at 8, `pagefault.flags` at 8, and
/// `pagefault.address` at 16.
const UFFD_PAGEFAULT_ADDRESS_OFFSET: usize = 16;
const UFFD_REMOVE_START_OFFSET: usize = 8;
const UFFD_REMOVE_END_OFFSET: usize = 16;

/// `USERFAULTFD_IOC_NEW` (`_IO(0xAA, 0x00)`): create a userfaultfd from an open
/// `/dev/userfaultfd`.
const USERFAULTFD_IOC_NEW: u32 = (UFFDIO as u32) << 8;

/// `/dev/userfaultfd`, kept open by [`preopen_userfaultfd_device`].
static USERFAULTFD_DEVICE: std::sync::OnceLock<OwnedFd> = std::sync::OnceLock::new();

fn open_userfaultfd_device() -> std::io::Result<OwnedFd> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/userfaultfd")
        .map(Into::into)
}

/// Open `/dev/userfaultfd` and keep it for later lazy restores. A jailed VMM
/// calls this before it enters the jail and drops privileges, because the
/// node is then out of reach and normally openable by root only.
pub fn preopen_userfaultfd_device() -> std::io::Result<()> {
    if USERFAULTFD_DEVICE.get().is_none() {
        let _ = USERFAULTFD_DEVICE.set(open_userfaultfd_device()?);
    }
    Ok(())
}

/// Create a userfaultfd through `/dev/userfaultfd` (Linux 6.1+). Access to
/// that node, not a host-wide sysctl, decides who may handle the kernel-mode
/// faults KVM takes on guest memory. `userfaultfd(2)` is deliberately not
/// used: without CAP_SYS_PTRACE it needs `vm.unprivileged_userfaultfd=1`,
/// which gives the same ability to every process on the host.
fn new_userfaultfd() -> std::io::Result<OwnedFd> {
    let opened;
    let device = match USERFAULTFD_DEVICE.get() {
        Some(device) => device,
        None => {
            opened = open_userfaultfd_device()?;
            &opened
        }
    };
    // SAFETY: `device` is an open `/dev/userfaultfd`; the request takes its
    // flags by value and returns a new descriptor owned here.
    let fd = unsafe {
        libc::ioctl(
            device.as_raw_fd(),
            USERFAULTFD_IOC_NEW as _,
            libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn start_lazy_restore(
    guest_mem_ptr: *mut u8,
    guest_mem_len: usize,
    snapshot_file: &std::fs::File,
    snapshot_offset: u64,
    snapshot_len: u64,
    host_dirty: Option<SoftwareDirtyBitmap>,
) -> Result<LazyRestore, UffdRestoreError> {
    start_lazy_restore_with_integrity(
        guest_mem_ptr,
        guest_mem_len,
        snapshot_file,
        snapshot_offset,
        snapshot_len,
        host_dirty,
        None,
    )
}

pub fn start_lazy_restore_with_integrity(
    guest_mem_ptr: *mut u8,
    guest_mem_len: usize,
    snapshot_file: &std::fs::File,
    snapshot_offset: u64,
    snapshot_len: u64,
    host_dirty: Option<SoftwareDirtyBitmap>,
    chunk_integrity: Option<ChunkIntegrity>,
) -> Result<LazyRestore, UffdRestoreError> {
    if guest_mem_ptr.is_null() || guest_mem_len == 0 {
        return Err(UffdRestoreError::Uffd("guest memory range is empty".into()));
    }
    let guest_mem_len_u64 = u64::try_from(guest_mem_len)
        .map_err(|_| UffdRestoreError::Uffd("guest memory length overflows u64".into()))?;
    if snapshot_len != guest_mem_len_u64 {
        return Err(UffdRestoreError::SnapshotLength {
            expected: guest_mem_len_u64,
            got: snapshot_len,
        });
    }
    let snapshot_end = snapshot_offset
        .checked_add(snapshot_len)
        .ok_or_else(|| UffdRestoreError::Mmap("snapshot file range overflows".into()))?;
    let file_len = snapshot_file.metadata()?.len();
    if snapshot_end > file_len {
        return Err(UffdRestoreError::SnapshotRange {
            end: snapshot_end,
            file_len,
        });
    }

    let pages_served = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let discarded_pages = std::sync::Arc::new(std::sync::Mutex::new(vec![
        false;
        guest_mem_len
            .div_ceil(4096)
    ]));
    let snapshot_fence = std::sync::Arc::new(std::sync::RwLock::new(()));

    // 1. mmap the snapshot file read-only.
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no memory-safety preconditions and
    // does not retain pointers; a non-positive result is handled below.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_size = if page_size > 0 {
        page_size as u64
    } else {
        4096
    };
    let page_size_usize = page_size as usize;
    if !(guest_mem_ptr as usize).is_multiple_of(page_size_usize)
        || !guest_mem_len.is_multiple_of(page_size_usize)
    {
        return Err(UffdRestoreError::Uffd(format!(
            "guest memory range must be page-aligned: ptr={guest_mem_ptr:p} len={guest_mem_len}"
        )));
    }
    if let Some(integrity) = chunk_integrity.as_ref() {
        if integrity.chunk_size < page_size_usize
            || !integrity.chunk_size.is_power_of_two()
            || !integrity.chunk_size.is_multiple_of(page_size_usize)
        {
            return Err(UffdRestoreError::Uffd(
                "integrity chunk size must be a page-aligned power of two".into(),
            ));
        }
        let expected_chunks = guest_mem_len.div_ceil(integrity.chunk_size);
        if integrity.chunk_hashes.len() != expected_chunks {
            return Err(UffdRestoreError::Uffd(format!(
                "integrity manifest has {} chunks, expected {expected_chunks}",
                integrity.chunk_hashes.len()
            )));
        }
        if integrity
            .prefetch
            .iter()
            .any(|&chunk| chunk as usize >= expected_chunks)
        {
            return Err(UffdRestoreError::Uffd(
                "working set names a chunk past the end of guest memory".into(),
            ));
        }
    }
    let touched = chunk_integrity
        .as_ref()
        .map(|integrity| TouchedChunks::new(integrity.chunk_hashes.len(), &integrity.prefetch));

    let snapshot_mmap_offset = snapshot_offset / page_size * page_size;
    let snapshot_offset_delta = snapshot_offset - snapshot_mmap_offset;
    let snapshot_payload_len = usize::try_from(snapshot_len)
        .map_err(|_| UffdRestoreError::Mmap("snapshot length overflows usize".into()))?;
    let snapshot_offset_delta_usize = usize::try_from(snapshot_offset_delta)
        .map_err(|_| UffdRestoreError::Mmap("snapshot offset delta overflows usize".into()))?;
    let snapshot_mmap_len = snapshot_payload_len
        .checked_add(snapshot_offset_delta_usize)
        .ok_or_else(|| UffdRestoreError::Mmap("snapshot mmap length overflows usize".into()))?;
    let snapshot_mmap_offset_i64 = i64::try_from(snapshot_mmap_offset)
        .map_err(|_| UffdRestoreError::Mmap("snapshot mmap offset overflows off_t".into()))?;
    // SAFETY: the file descriptor is valid for the duration of `mmap`, the
    // offset is page-aligned and checked to fit `off_t`, and the returned
    // mapping is treated as read-only until it is unmapped in all error/Drop
    // paths.
    let snapshot_mmap = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            snapshot_mmap_len,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            snapshot_file.as_raw_fd(),
            snapshot_mmap_offset_i64,
        )
    };
    if snapshot_mmap == libc::MAP_FAILED {
        return Err(UffdRestoreError::Mmap(format!(
            "mmap snapshot: {}",
            std::io::Error::last_os_error()
        )));
    }

    // 2. Create the userfaultfd.
    let uffd_fd = match new_userfaultfd() {
        Ok(uffd_fd) => uffd_fd,
        Err(error) => {
            // SAFETY: `snapshot_mmap` is the successful `mmap` result above
            // with length `snapshot_mmap_len`, and has not been unmapped yet.
            unsafe { libc::munmap(snapshot_mmap, snapshot_mmap_len) };
            return Err(UffdRestoreError::Userfaultfd(error));
        }
    };

    // 3. UFFDIO_API.
    let mut api = UffdioApi {
        api: UFFD_API,
        features: UFFD_REQUIRED_EVENT_FEATURES,
        ioctls: 0,
    };
    // SAFETY: `uffd_fd` is a valid userfaultfd and `api` points to an initialized
    // `uffdio_api` ABI struct for the kernel to read/write during the ioctl.
    let rc = unsafe { libc::ioctl(uffd_fd.as_raw_fd(), UFFDIO_API as _, &mut api) };
    if rc < 0 {
        // SAFETY: `snapshot_mmap` is still mapped with `snapshot_mmap_len`.
        unsafe { libc::munmap(snapshot_mmap, snapshot_mmap_len) };
        return Err(UffdRestoreError::Uffd(format!(
            "UFFDIO_API: {}",
            std::io::Error::last_os_error()
        )));
    }
    if api.features & UFFD_REQUIRED_EVENT_FEATURES != UFFD_REQUIRED_EVENT_FEATURES {
        // SAFETY: `snapshot_mmap` is still mapped with `snapshot_mmap_len`.
        unsafe { libc::munmap(snapshot_mmap, snapshot_mmap_len) };
        return Err(UffdRestoreError::Uffd(format!(
            "kernel omitted required userfaultfd event features: requested={UFFD_REQUIRED_EVENT_FEATURES:#x} available={:#x}",
            api.features
        )));
    }

    // 4. UFFDIO_REGISTER.
    let mut register = UffdioRegister {
        range: UffdioRange {
            start: guest_mem_ptr as u64,
            len: guest_mem_len as u64,
        },
        mode: UFFDIO_REGISTER_MODE_MISSING,
        ioctls: 0,
    };
    // SAFETY: `register` is an initialized `uffdio_register` ABI struct and
    // the registered guest range was checked to be non-empty and page-aligned.
    let rc = unsafe { libc::ioctl(uffd_fd.as_raw_fd(), UFFDIO_REGISTER as _, &mut register) };
    if rc < 0 {
        // SAFETY: `snapshot_mmap` is still mapped with `snapshot_mmap_len`.
        unsafe { libc::munmap(snapshot_mmap, snapshot_mmap_len) };
        return Err(UffdRestoreError::Uffd(format!(
            "UFFDIO_REGISTER: {}",
            std::io::Error::last_os_error()
        )));
    }

    // 5. Spawn the fault-handler thread.
    let uffd_fd_raw = uffd_fd.as_raw_fd();
    // SAFETY: eventfd takes no pointers; a non-negative result is a new fd
    // that this function owns.
    let wake_raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if wake_raw < 0 {
        let error = std::io::Error::last_os_error();
        // SAFETY: the mapping is live and not yet owned by a `LazyRestore`.
        unsafe { libc::munmap(snapshot_mmap, snapshot_mmap_len) };
        return Err(UffdRestoreError::Io(error));
    }
    // SAFETY: `wake_raw` is a fresh fd nothing else owns.
    let wake_fd = unsafe { OwnedFd::from_raw_fd(wake_raw) };
    // SAFETY: `snapshot_offset_delta <= snapshot_mmap_len` by construction and
    // the resulting pointer stays within the live read-only mapping.
    let snapshot_ptr = unsafe { (snapshot_mmap as *const u8).add(snapshot_offset_delta_usize) };
    let snapshot_ptr_val = snapshot_ptr as usize;
    let guest_base_val = guest_mem_ptr as usize;
    let snapshot_len_clone = snapshot_payload_len;
    let pages_clone = pages_served.clone();
    // A host-side snapshot reads untouched pages from the same snapshot.
    let source_file = std::sync::Arc::new(snapshot_file.try_clone()?);
    let handler_source = source_file.clone();
    let source_integrity = chunk_integrity.clone().map(std::sync::Arc::new);
    let shutdown_clone = shutdown.clone();
    let handler_shutdown = shutdown.clone();
    let handler_discarded_pages = discarded_pages.clone();
    let handler_touched = touched.clone();
    let handler_thread = match std::thread::Builder::new()
        .name("uffd-restore".into())
        .spawn(move || {
            vmm_jailer::seccomp::SeccompProfile::uffd().install_or_exit();
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                fault_handler_loop(FaultHandlerContext {
                    uffd_fd_raw,
                    wake_fd_raw: wake_raw,
                    snapshot_ptr: snapshot_ptr_val,
                    snapshot_file: handler_source,
                    snapshot_offset,
                    snapshot_len: snapshot_len_clone,
                    guest_base: guest_base_val,
                    pages_served: pages_clone,
                    shutdown: shutdown_clone,
                    host_dirty,
                    chunk_integrity,
                    discarded_pages: handler_discarded_pages,
                    touched: handler_touched,
                });
            }));
            if !handler_shutdown.load(std::sync::atomic::Ordering::Acquire) {
                let reason = if outcome.is_err() {
                    "panicked"
                } else {
                    "exited"
                };
                eprintln!("SECURITY: userfaultfd handler {reason} unexpectedly; terminating VMM");
                log::error!("userfaultfd handler {reason} unexpectedly");
                // An absent UFFD handler leaves guest accesses blocked forever.
                // This process owns one VM, so fail closed and let the orchestrator
                // reconcile the exit instead of retaining an unresponsive VM.
                // SAFETY: `_exit` terminates the current VMM without running
                // destructors that may themselves touch the unresolved mapping.
                unsafe { libc::_exit(78) }
            }
        }) {
        Ok(thread) => thread,
        Err(error) => {
            // SAFETY: the mapping is live and has not been transferred into a
            // `LazyRestore` because the handler thread could not be created.
            unsafe { libc::munmap(snapshot_mmap, snapshot_mmap_len) };
            return Err(UffdRestoreError::Io(error));
        }
    };

    #[cfg(feature = "test-failpoints")]
    trigger_registered_mapping_event_for_test(guest_mem_ptr, guest_mem_len);

    log::info!("UFFD lazy restore started: {guest_mem_len} bytes registered");

    Ok(LazyRestore {
        snapshot_mmap: snapshot_mmap as *const u8,
        snapshot_mmap_len,
        uffd_fd: Some(uffd_fd),
        handler_thread: Some(handler_thread),
        pages_served,
        shutdown,
        wake_fd: Some(wake_fd),
        page_discard: LazyPageDiscard {
            guest_base: guest_mem_ptr as usize,
            guest_len: guest_mem_len,
            discarded_pages,
            discards: std::sync::Arc::default(),
            snapshot_fence,
            source: LazySource {
                file: source_file,
                offset: snapshot_offset,
                zero_chunk_hash: source_integrity
                    .as_ref()
                    .map(|integrity| Sha256::digest(vec![0u8; integrity.chunk_size]).into()),
                integrity: source_integrity,
            },
            touched,
            initially_missing: false,
        },
    })
}

#[cfg(feature = "test-failpoints")]
fn trigger_registered_mapping_event_for_test(guest_mem_ptr: *mut u8, guest_mem_len: usize) {
    match std::env::var("TARIT_TEST_UFFD_MAPPING_EVENT").as_deref() {
        Ok("unmap") => {
            // SAFETY: the production-disabled failpoint intentionally unmaps
            // the complete validated guest range to exercise UFFD_EVENT_UNMAP.
            if unsafe { libc::munmap(guest_mem_ptr.cast(), guest_mem_len) } != 0 {
                eprintln!(
                    "test failpoint: munmap registered guest memory failed: {}",
                    std::io::Error::last_os_error()
                );
                // SAFETY: the test VMM cannot continue with an indeterminate
                // mapping and uses a distinct code for harness diagnosis.
                unsafe { libc::_exit(76) }
            }
        }
        Ok("remap") => {
            // SAFETY: creates a distinct process-private destination mapping.
            let destination = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    guest_mem_len,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if destination == libc::MAP_FAILED || destination == guest_mem_ptr.cast() {
                eprintln!(
                    "test failpoint: reserve remap destination failed: {}",
                    std::io::Error::last_os_error()
                );
                // SAFETY: this is a dedicated test VMM process.
                unsafe { libc::_exit(76) }
            }
            // SAFETY: source and destination are distinct, page-aligned,
            // process-owned VMAs with the validated guest-memory length.
            let moved = unsafe {
                libc::mremap(
                    guest_mem_ptr.cast::<libc::c_void>(),
                    guest_mem_len,
                    guest_mem_len,
                    libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED,
                    destination,
                )
            };
            if moved != destination {
                eprintln!(
                    "test failpoint: mremap registered guest memory failed: {}",
                    std::io::Error::last_os_error()
                );
                // SAFETY: this is a dedicated test VMM process.
                unsafe { libc::_exit(76) }
            }
        }
        Ok(action) => {
            eprintln!("test failpoint: unsupported UFFD mapping event {action}");
            // SAFETY: a malformed test configuration must not run a VM.
            unsafe { libc::_exit(76) }
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(error) => {
            eprintln!("test failpoint: invalid UFFD mapping event: {error}");
            // SAFETY: a malformed test configuration must not run a VM.
            unsafe { libc::_exit(76) }
        }
    }
}

/// Alias for callers that arm UFFD over an already-live guest memory mapping.
///
/// `start_lazy_restore` never allocates or replaces guest memory; it registers
/// the supplied address range in place. This wrapper makes that contract explicit
/// for suspend/resume, where the existing KVM memory slot must stay intact.
pub fn start_lazy_restore_in_place(
    guest_mem_ptr: *mut u8,
    guest_mem_len: usize,
    snapshot_file: &std::fs::File,
    snapshot_offset: u64,
    snapshot_len: u64,
    host_dirty: Option<SoftwareDirtyBitmap>,
) -> Result<LazyRestore, UffdRestoreError> {
    start_lazy_restore(
        guest_mem_ptr,
        guest_mem_len,
        snapshot_file,
        snapshot_offset,
        snapshot_len,
        host_dirty,
    )
}

/// Drop resident anonymous guest-memory pages after UFFD has been registered.
///
/// On refault, the UFFD handler rehydrates each page from the saved image instead
/// of letting the kernel zero-fill the MAP_ANONYMOUS range.
pub fn madvise_dontneed(
    guest_mem_ptr: *mut u8,
    guest_mem_len: usize,
) -> Result<(), UffdRestoreError> {
    if guest_mem_ptr.is_null() || guest_mem_len == 0 {
        return Err(UffdRestoreError::Uffd("guest memory range is empty".into()));
    }
    // SAFETY: the caller provides a valid mapped guest-memory range. `madvise`
    // does not outlive the range and cannot move it; errors are reported.
    let rc = unsafe { libc::madvise(guest_mem_ptr.cast(), guest_mem_len, libc::MADV_DONTNEED) };
    if rc < 0 {
        return Err(UffdRestoreError::Uffd(format!(
            "madvise(MADV_DONTNEED): {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

struct FaultHandlerContext {
    uffd_fd_raw: RawFd,
    wake_fd_raw: RawFd,
    snapshot_ptr: usize,
    snapshot_file: std::sync::Arc<std::fs::File>,
    snapshot_offset: u64,
    snapshot_len: usize,
    guest_base: usize,
    pages_served: std::sync::Arc<std::sync::atomic::AtomicU64>,
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
    host_dirty: Option<SoftwareDirtyBitmap>,
    chunk_integrity: Option<ChunkIntegrity>,
    discarded_pages: std::sync::Arc<std::sync::Mutex<Vec<bool>>>,
    touched: Option<TouchedChunks>,
}

fn fault_handler_loop(context: FaultHandlerContext) {
    use std::os::unix::fs::FileExt;
    const PAGE_SIZE: usize = 4096;
    let FaultHandlerContext {
        uffd_fd_raw: uffd_fd,
        wake_fd_raw: wake_fd,
        snapshot_ptr,
        snapshot_file,
        snapshot_offset,
        snapshot_len,
        guest_base,
        pages_served,
        shutdown,
        host_dirty,
        chunk_integrity,
        discarded_pages,
        touched,
    } = context;
    let snapshot_ptr = snapshot_ptr as *const u8;
    let mut pending_faults = std::collections::VecDeque::<u64>::new();
    // The recorded working set, loaded only while no fault is waiting: one
    // chunk per pass, after draining every queued event, so a fault waits
    // for at most one chunk and REMOVE ordering is the same as for faults.
    let mut prefetch = chunk_integrity
        .as_ref()
        .map(|integrity| {
            integrity
                .prefetch
                .iter()
                .map(|&chunk| guest_base + chunk as usize * integrity.chunk_size)
                .collect::<std::collections::VecDeque<_>>()
        })
        .unwrap_or_default();
    let prefetch_total = prefetch.len();
    // Chunks this handler has already mapped, so prefetch skips them without
    // reading and hashing them again only to be refused with EEXIST.
    let mut served_chunks = vec![
        0u64;
        chunk_integrity.as_ref().map_or(0, |integrity| integrity
            .chunk_hashes
            .len()
            .div_ceil(64))
    ];
    let mut prefetched_chunks = 0usize;
    let prefetch_started = std::time::Instant::now();
    // The manifest hash of an all-zero chunk. Memory the snapshotted guest
    // never wrote is such a chunk, and it is most of a freshly booted guest.
    let zero_chunk_hash: Option<[u8; 32]> = chunk_integrity
        .as_ref()
        .map(|integrity| Sha256::digest(vec![0u8; integrity.chunk_size]).into());
    // Cleared if the kernel refuses UFFDIO_ZEROPAGE for this memory (hugetlbfs
    // does); zero chunks are then copied like any other.
    let mut zeropage_supported = true;

    let mut prefetch_reported = prefetch_total == 0;
    loop {
        // Check shutdown flag first.
        if shutdown.load(std::sync::atomic::Ordering::Acquire) {
            break;
        }
        if !prefetch_reported && prefetch.is_empty() {
            prefetch_reported = true;
            log::info!(
                "UFFD prefetch: loaded {prefetched_chunks} of {prefetch_total} working-set chunks in {:?}",
                prefetch_started.elapsed()
            );
        }

        // Drain every currently queued event before issuing UFFDIO_COPY. Linux
        // returns EAGAIN from all UFFD ioctls while a REMOVE event is pending;
        // servicing a pagefault before draining the causally related REMOVE is
        // therefore both incorrect and capable of hanging the faulting thread.
        let mut fds = [
            libc::pollfd {
                fd: uffd_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `fds` holds two initialized `pollfd`s; the kernel only
        // writes within them during the call.
        let timeout_ms = if pending_faults.is_empty() && prefetch.is_empty() {
            500
        } else {
            0
        };
        let prc = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) };
        if fds[1].revents != 0 && shutdown.load(std::sync::atomic::Ordering::Acquire) {
            break;
        }
        let pfd = fds[0];
        if prc < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            log::error!("userfaultfd poll failed: {error}");
            break;
        }
        if prc == 0 && pending_faults.is_empty() && prefetch.is_empty() {
            continue; // timeout — loop back, check shutdown
        }
        if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            break; // fd closed — exit
        }
        if prc > 0 && pfd.revents & libc::POLLIN != 0 {
            loop {
                let mut msg_buf = [0u8; UFFD_MSG_SIZE];
                // SAFETY: the UFFD is nonblocking and `msg_buf` is exactly one
                // kernel `uffd_msg`; repeated reads drain the ready queue.
                let n = unsafe { libc::read(uffd_fd, msg_buf.as_mut_ptr().cast(), UFFD_MSG_SIZE) };
                if n < 0 {
                    let error = std::io::Error::last_os_error();
                    if error.raw_os_error() == Some(libc::EAGAIN) {
                        break;
                    }
                    if error.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    log::error!("userfaultfd read failed: {error}");
                    return;
                }
                if n == 0 {
                    return;
                }
                if n as usize != UFFD_MSG_SIZE {
                    log::error!("partial userfaultfd read: {n} of {UFFD_MSG_SIZE} bytes");
                    return;
                }

                match msg_buf[UFFD_MSG_EVENT_OFFSET] {
                    UFFD_EVENT_PAGEFAULT => {
                        let mut bytes = [0u8; 8];
                        bytes.copy_from_slice(
                            &msg_buf
                                [UFFD_PAGEFAULT_ADDRESS_OFFSET..UFFD_PAGEFAULT_ADDRESS_OFFSET + 8],
                        );
                        pending_faults.push_back(u64::from_ne_bytes(bytes));
                    }
                    UFFD_EVENT_REMOVE => {
                        // Drain REMOVE before retrying UFFDIO_COPY, but do not
                        // infer zero-on-refault from the kernel event alone.
                        // Tarit uses MADV_DONTNEED both for balloon discard
                        // (zero semantics, explicitly pre-marked by
                        // LazyPageDiscard) and for suspend eviction (rehydrate
                        // from the new image). Conflating them corrupts every
                        // suspended guest by restoring all-zero RAM.
                        let mut start_bytes = [0u8; 8];
                        let mut end_bytes = [0u8; 8];
                        start_bytes.copy_from_slice(
                            &msg_buf[UFFD_REMOVE_START_OFFSET..UFFD_REMOVE_START_OFFSET + 8],
                        );
                        end_bytes.copy_from_slice(
                            &msg_buf[UFFD_REMOVE_END_OFFSET..UFFD_REMOVE_END_OFFSET + 8],
                        );
                        let start = u64::from_ne_bytes(start_bytes) as usize;
                        let end = u64::from_ne_bytes(end_bytes) as usize;
                        let Some(guest_end) = guest_base.checked_add(snapshot_len) else {
                            log::error!("UFFD guest range overflow while handling REMOVE");
                            return;
                        };
                        if start >= end || start < guest_base || end > guest_end {
                            log::error!(
                                "UFFD REMOVE range 0x{start:x}..0x{end:x} outside guest memory"
                            );
                            return;
                        }
                    }
                    UFFD_EVENT_REMAP => {
                        let mut from_bytes = [0u8; 8];
                        let mut to_bytes = [0u8; 8];
                        let mut len_bytes = [0u8; 8];
                        from_bytes.copy_from_slice(&msg_buf[8..16]);
                        to_bytes.copy_from_slice(&msg_buf[16..24]);
                        len_bytes.copy_from_slice(&msg_buf[24..32]);
                        let from = u64::from_ne_bytes(from_bytes);
                        let to = u64::from_ne_bytes(to_bytes);
                        let len = u64::from_ne_bytes(len_bytes);
                        log::error!(
                            "UFFD registered guest memory remapped: 0x{from:x} -> 0x{to:x} ({len} bytes)"
                        );
                        return;
                    }
                    UFFD_EVENT_UNMAP => {
                        let mut start_bytes = [0u8; 8];
                        let mut end_bytes = [0u8; 8];
                        start_bytes.copy_from_slice(&msg_buf[8..16]);
                        end_bytes.copy_from_slice(&msg_buf[16..24]);
                        let start = u64::from_ne_bytes(start_bytes);
                        let end = u64::from_ne_bytes(end_bytes);
                        log::error!(
                            "UFFD registered guest memory unmapped: 0x{start:x}..0x{end:x}"
                        );
                        return;
                    }
                    event => {
                        log::error!("unexpected userfaultfd event 0x{event:02x}");
                        return;
                    }
                }
            }
        }

        #[cfg(feature = "test-failpoints")]
        if !pending_faults.is_empty()
            && std::env::var_os("TARIT_TEST_UFFD_HANDLER_FAILURE").as_deref()
                == Some(std::ffi::OsStr::new("after_event"))
        {
            log::error!("test failpoint: forcing userfaultfd handler exit");
            return;
        }

        let (fault_addr, prefetching) = match pending_faults.pop_front() {
            Some(fault_addr) => (fault_addr, false),
            None => match prefetch.pop_front() {
                Some(chunk_addr) => (chunk_addr as u64, true),
                None => continue,
            },
        };
        if prefetching {
            let chunk = chunk_integrity.as_ref().map_or(0, |integrity| {
                (fault_addr as usize - guest_base) / integrity.chunk_size
            });
            if served_chunks
                .get(chunk / 64)
                .is_some_and(|word| word & (1 << (chunk % 64)) != 0)
            {
                continue;
            }
        }

        // UFFDIO_COPY requires a page-aligned destination. Align the faulting
        // address down to its page, source the matching page from the snapshot
        // mapping, and resolve the whole page in one copy.
        let Ok(fault_addr_usize) = usize::try_from(fault_addr) else {
            log::error!("UFFD fault address 0x{fault_addr:x} overflows usize");
            break;
        };
        let Some(guest_end) = guest_base.checked_add(snapshot_len) else {
            log::warn!("UFFD guest range overflows: base=0x{guest_base:x} len={snapshot_len}");
            break;
        };
        if fault_addr_usize < guest_base || fault_addr_usize >= guest_end {
            log::error!("UFFD fault address 0x{fault_addr:x} outside registered guest range");
            break;
        }
        let guest_offset = fault_addr_usize - guest_base;
        let page_offset = guest_offset & !(PAGE_SIZE - 1);
        let copy_offset = chunk_integrity.as_ref().map_or(page_offset, |integrity| {
            page_offset & !(integrity.chunk_size - 1)
        });
        let copy_len = chunk_integrity.as_ref().map_or(PAGE_SIZE, |integrity| {
            integrity.chunk_size.min(snapshot_len - copy_offset)
        });
        let Some(copy_end) = copy_offset.checked_add(copy_len) else {
            log::error!("UFFD copy offset overflows: 0x{copy_offset:x}");
            break;
        };
        if copy_end > snapshot_len || !copy_len.is_multiple_of(PAGE_SIZE) {
            log::error!("UFFD copy range 0x{copy_offset:x}..0x{copy_end:x} is invalid");
            break;
        }
        let Some(dst_usize) = guest_base.checked_add(copy_offset) else {
            log::error!(
                "UFFD destination address overflows: base=0x{guest_base:x} offset=0x{copy_offset:x}"
            );
            break;
        };
        let Ok(dst) = u64::try_from(dst_usize) else {
            log::error!("UFFD destination address 0x{dst_usize:x} overflows u64");
            break;
        };
        // A discard racing a fault must either happen after this copy (and
        // madvise it away), or be reflected as zeroes in the bytes below.
        let discarded = match discarded_pages.lock() {
            Ok(discarded) => discarded,
            Err(_) => {
                log::error!("UFFD discard bitmap lock poisoned");
                break;
            }
        };

        // A copy can wake a writer before ioctl returns, or populate only
        // part of a chunk before an error. Publish the whole attempted range
        // under the discard lock before making any page accessible.
        if let (Some(touched), Some(integrity)) = (&touched, &chunk_integrity) {
            touched.mark(copy_offset / integrity.chunk_size);
        }

        // A chunk the manifest records as all zeros needs neither a read nor
        // a hash: zeros are exactly its authenticated content, which
        // UFFDIO_ZEROPAGE maps without copying. A discard inside it changes
        // nothing, since a discarded page reads as zero too.
        let zero_chunk = zeropage_supported
            && chunk_integrity.as_ref().is_some_and(|integrity| {
                copy_len == integrity.chunk_size
                    && zero_chunk_hash.as_ref()
                        == Some(&integrity.chunk_hashes[copy_offset / integrity.chunk_size])
            });
        let mut rc;
        let mut resolved_offset;
        let mut resolved_len;
        if zero_chunk {
            rc = uffd_zeropage(uffd_fd, dst, copy_len);
            resolved_offset = copy_offset;
            resolved_len = copy_len;
            if rc < 0
                && !prefetching
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST)
                && copy_len > PAGE_SIZE
            {
                // As below: part of the chunk is already resident, so resolve
                // only the faulting page.
                rc = uffd_zeropage(uffd_fd, (guest_base + page_offset) as u64, PAGE_SIZE);
                resolved_offset = page_offset;
                resolved_len = PAGE_SIZE;
            }
            if rc < 0
                && matches!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EINVAL | libc::ENOTTY | libc::EOPNOTSUPP)
                )
            {
                log::warn!("UFFDIO_ZEROPAGE unavailable; copying zero chunks instead");
                zeropage_supported = false;
                if prefetching {
                    prefetch.push_front(fault_addr as usize);
                } else {
                    pending_faults.push_back(fault_addr);
                }
                continue;
            }
        } else {
            // Authenticated restores copy the complete chunk into private memory,
            // hash those stable bytes, and only then hand that same buffer to the
            // kernel. This closes the mmap hash/copy TOCTOU and amortizes one
            // verification across every page prefetched by UFFDIO_COPY.
            if prefetching {
                // Loading a chunk the balloon gave back would take that memory
                // again; the guest gets it (as zeros) only if it asks.
                let first_page = copy_offset / PAGE_SIZE;
                if (first_page..first_page + copy_len / PAGE_SIZE)
                    .any(|page| discarded.get(page).copied().unwrap_or(false))
                {
                    continue;
                }
            }
            let mut owned_chunk = chunk_integrity.as_ref().map(|integrity| {
                // Not through the mapping: Linux takes page cache that a mapping
                // brought in for recently used and reclaims it last. A guest
                // that uses all of its RAM would then keep a second copy of it
                // in the VMM's memory cgroup.
                let mut bytes = vec![0; copy_len];
                if let Err(error) =
                    snapshot_file.read_exact_at(&mut bytes, snapshot_offset + copy_offset as u64)
                {
                    eprintln!(
                        "SECURITY: snapshot unreadable at offset 0x{copy_offset:x}: {error}; terminating VMM"
                    );
                    log::error!("snapshot unreadable at offset 0x{copy_offset:x}: {error}");
                    // The fault cannot be resolved, as below.
                    // SAFETY: `_exit` terminates the current VMM process without
                    // running destructors; the orchestrator reconciles the exit.
                    unsafe { libc::_exit(78) }
                }
                let chunk_index = copy_offset / integrity.chunk_size;
                if !chunk_sha256_matches(&bytes, &integrity.chunk_hashes[chunk_index]) {
                    eprintln!(
                        "SECURITY: snapshot integrity failure at chunk {chunk_index} (offset 0x{copy_offset:x}); terminating VMM"
                    );
                    log::error!(
                        "snapshot integrity failure at chunk {chunk_index} (offset 0x{copy_offset:x})"
                    );
                    // There is no safe byte sequence with which to resolve this
                    // fault. Terminate the compromised VMM rather than hang a vCPU
                    // or let unverified state execute.
                    // SAFETY: `_exit` terminates the current VMM process without
                    // running destructors; the orchestrator reconciles the exit.
                    unsafe { libc::_exit(78) }
                }
                bytes
            });
            let first_page = copy_offset / PAGE_SIZE;
            let page_count = copy_len / PAGE_SIZE;
            let has_discarded_page = (first_page..first_page + page_count)
                .any(|page| discarded.get(page).copied().unwrap_or(false));
            if has_discarded_page {
                let bytes = owned_chunk.get_or_insert_with(|| {
                    // SAFETY: the checked copy range is inside the read-only
                    // snapshot mapping and is copied before the mapping can drop.
                    unsafe { std::slice::from_raw_parts(snapshot_ptr.add(copy_offset), copy_len) }
                        .to_vec()
                });
                for relative_page in 0..page_count {
                    if discarded
                        .get(first_page + relative_page)
                        .copied()
                        .unwrap_or(false)
                    {
                        let start = relative_page * PAGE_SIZE;
                        bytes[start..start + PAGE_SIZE].fill(0);
                    }
                }
            }
            // SAFETY: the checked copy range is inside the read-only mapping. For
            // authenticated restores the owned Vec remains live through ioctl.
            let src = owned_chunk.as_ref().map_or_else(
                || unsafe { snapshot_ptr.add(copy_offset) },
                |bytes| bytes.as_ptr(),
            );

            let copy = UffdioCopy {
                dst,
                src: src as u64,
                len: copy_len as u64,
                mode: 0,
                copy: 0,
            };

            // SAFETY: `copy` references a page-aligned destination inside the
            // registered guest range and a page inside the read-only snapshot mmap.
            rc = unsafe { libc::ioctl(uffd_fd, UFFDIO_COPY as _, &copy) };
            resolved_offset = copy_offset;
            resolved_len = copy_len;
            if rc < 0
                && !prefetching
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST)
                && copy_len > PAGE_SIZE
            {
                // Chunk prefetch is an optimization, not an atomic replacement of
                // mixed-residency memory. If any page in the chunk already exists,
                // Linux rejects the whole UFFDIO_COPY with EEXIST and leaves the
                // actual missing page blocked. The full chunk has already been
                // authenticated above, so safely fall back to copying only the
                // faulting page from those same verified bytes.
                let fallback_src = unsafe { src.add(page_offset - copy_offset) };
                let fallback = UffdioCopy {
                    dst: (guest_base + page_offset) as u64,
                    src: fallback_src as u64,
                    len: PAGE_SIZE as u64,
                    mode: 0,
                    copy: 0,
                };
                // SAFETY: fallback covers exactly the page containing the checked
                // fault address, and its source is within the verified chunk.
                rc = unsafe { libc::ioctl(uffd_fd, UFFDIO_COPY as _, &fallback) };
                resolved_offset = page_offset;
                resolved_len = PAGE_SIZE;
            }
        }
        if rc < 0 && prefetching {
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                // Retry after the queued REMOVE is drained, as for a fault.
                Some(libc::EAGAIN) => prefetch.push_front(fault_addr as usize),
                // Already resident: the guest got there first.
                Some(libc::EEXIST) => {}
                // Nothing waits on a prefetch, so a failure only ends it.
                _ => {
                    log::warn!("UFFD prefetch stopped at 0x{fault_addr:x}: {error}");
                    prefetch.clear();
                }
            }
        } else if rc < 0 {
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                // A REMOVE event raced the queue drain. Preserve the fault and
                // retry only after the next iteration drains that event.
                Some(libc::EAGAIN) => pending_faults.push_back(fault_addr),
                // Another fault for the prefetched chunk may have populated
                // this page already; the blocked access is no longer pending.
                Some(libc::EEXIST) => {}
                // Dropping an unresolved fault would hang the vCPU/control
                // thread forever. Fail closed so the orchestrator can reap and
                // retry the VM instead of leaving an immortal half-VM.
                _ => {
                    eprintln!(
                        "SECURITY: unrecoverable UFFDIO_COPY failure at 0x{fault_addr:x}: {error}"
                    );
                    log::error!("UFFDIO_COPY failed at 0x{fault_addr:x}: {error}");
                    // SAFETY: unresolved UFFD faults cannot be recovered by
                    // this handler; immediate process exit avoids deadlock.
                    unsafe { libc::_exit(78) }
                }
            }
        } else {
            if let Some(dirty) = host_dirty.as_ref() {
                dirty.mark_range(resolved_offset as u64, resolved_len as u64);
            }
            if let Some(integrity) = chunk_integrity.as_ref() {
                let chunk = resolved_offset / integrity.chunk_size;
                if resolved_len == copy_len {
                    if let Some(word) = served_chunks.get_mut(chunk / 64) {
                        *word |= 1 << (chunk % 64);
                    }
                }
            }
            if prefetching {
                prefetched_chunks += 1;
            }
            pages_served.fetch_add(
                (resolved_len / PAGE_SIZE) as u64,
                std::sync::atomic::Ordering::Relaxed,
            );
        }
    }

    log::info!(
        "UFFD fault handler: served {} pages",
        pages_served.load(std::sync::atomic::Ordering::Relaxed)
    );
}

fn chunk_sha256_matches(bytes: &[u8], expected: &[u8; 32]) -> bool {
    let actual: [u8; 32] = Sha256::digest(bytes).into();
    actual == *expected
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::Write;

    /// `/dev/userfaultfd` is root-only by default and absent before Linux
    /// 6.1, so unprivileged test runs skip. The KVM suite runs as root.
    fn userfaultfd_unavailable(error: &std::io::Error) -> bool {
        matches!(
            error.raw_os_error(),
            Some(libc::EACCES | libc::EPERM | libc::ENOENT)
        )
    }

    #[test]
    #[ignore = "requires root, a restricted /dev/userfaultfd and vm.unprivileged_userfaultfd=0"]
    fn preopened_userfaultfd_survives_privilege_drop() {
        const CHILD: &str = "VMM_TEST_UFFD_PRIVILEGE_DROP";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "uffd_restore::tests::preopened_userfaultfd_survives_privilege_drop",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success(), "{status}");
            return;
        }
        preopen_userfaultfd_device().unwrap();
        // SAFETY: this dedicated subprocess permanently drops all groups and
        // switches to the unprivileged nobody UID before testing both paths.
        unsafe {
            assert_eq!(libc::setgroups(0, std::ptr::null()), 0);
            assert_eq!(libc::setgid(65534), 0);
            assert_eq!(libc::setuid(65534), 0);
        }
        assert_eq!(
            open_userfaultfd_device().unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        // SAFETY: userfaultfd takes a scalar flags argument.
        assert_eq!(
            unsafe { libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        new_userfaultfd().expect("create userfaultfd using the preopened factory");
    }

    /// How much of the mapping at `start` is in this process's page tables.
    fn mapped_kib(start: *const u8) -> u64 {
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mapping = format!("{:x}-", start as usize);
        smaps
            .lines()
            .skip_while(|line| !line.starts_with(&mapping))
            .find_map(|line| line.strip_prefix("Rss:"))
            .and_then(|rss| rss.trim().strip_suffix(" kB")?.parse().ok())
            .expect("the mapping is listed")
    }

    #[cfg(feature = "test-failpoints")]
    #[test]
    fn fatal_uffd_event_child() {
        use std::os::unix::fs::FileExt;
        if std::env::var_os("TARIT_TEST_UFFD_CHILD").as_deref() != Some(std::ffi::OsStr::new("1")) {
            return;
        }

        const LEN: usize = 4096;
        let file = tempfile::tempfile().expect("create snapshot file");
        let snapshot = [0x5a; LEN];
        file.write_all_at(&snapshot, 0).expect("write snapshot");
        let action = std::env::var("TARIT_TEST_UFFD_CHILD_ACTION").unwrap();
        let integrity = matches!(action.as_str(), "damage" | "truncate").then(|| ChunkIntegrity {
            chunk_size: LEN,
            chunk_hashes: vec![Sha256::digest(snapshot).into()],
            prefetch: Vec::new(),
        });
        // SAFETY: creates one private page-aligned mapping which the process
        // owns until the fail-closed child exits.
        let guest = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(guest, libc::MAP_FAILED);
        let mut lazy = match start_lazy_restore_with_integrity(
            guest.cast(),
            LEN,
            &file,
            0,
            LEN as u64,
            None,
            integrity,
        ) {
            Ok(lazy) => lazy,
            Err(UffdRestoreError::Userfaultfd(error)) if userfaultfd_unavailable(&error) => {
                // GitHub-hosted Linux runners run tests without root.
                // SAFETY: this dedicated subprocess has no cleanup to preserve.
                unsafe { libc::_exit(77) }
            }
            Err(error) => panic!("start lazy restore: {error}"),
        };
        match action.as_str() {
            "damage" | "truncate" => {
                // The snapshot changes after the restore began.
                if action == "damage" {
                    file.write_all_at(&[0], 7).expect("damage snapshot");
                } else {
                    file.set_len(0).expect("truncate snapshot");
                }
                // SAFETY: `guest` is the live UFFD-registered mapping above.
                let _ = unsafe { std::ptr::read_volatile(guest.cast::<u8>()) };
            }
            "after_event" => {
                std::env::set_var("TARIT_TEST_UFFD_HANDLER_FAILURE", "after_event");
                // The handler consumes this event and then takes the test-only
                // failure path. The parent requires fail-closed exit code 78.
                // SAFETY: `guest` is the live UFFD-registered mapping above.
                let _ = unsafe { std::ptr::read_volatile(guest.cast::<u8>()) };
            }
            "unmap" => {
                // SAFETY: unmaps the complete live registered mapping exactly
                // once, causing the negotiated UFFD_EVENT_UNMAP notification.
                assert_eq!(unsafe { libc::munmap(guest, LEN) }, 0);
            }
            "remap" => {
                // Reserve a distinct destination so MREMAP_FIXED must move the
                // complete registered VMA and emit UFFD_EVENT_REMAP.
                // SAFETY: creates one private page-aligned reservation.
                let destination = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        LEN,
                        libc::PROT_NONE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                };
                assert_ne!(destination, libc::MAP_FAILED);
                assert_ne!(destination, guest);
                // SAFETY: source and destination are distinct, page-aligned,
                // process-owned VMAs of the checked size.
                let moved = unsafe {
                    libc::mremap(
                        guest,
                        LEN,
                        LEN,
                        libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED,
                        destination,
                    )
                };
                assert_eq!(moved, destination);
            }
            "descriptor_close" => {
                lazy.close_uffd_for_test();
            }
            action => panic!("unknown UFFD child action: {action:?}"),
        }

        // Give the handler a bounded interval to consume the lifecycle event.
        std::thread::sleep(std::time::Duration::from_secs(2));
        drop(lazy);
        // SAFETY: this dedicated subprocess has no cleanup to preserve.
        unsafe { libc::_exit(75) }
    }

    #[cfg(feature = "test-failpoints")]
    fn assert_uffd_child_fails_closed(action: &str) {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "uffd_restore::tests::fatal_uffd_event_child",
                "--nocapture",
            ])
            .env("TARIT_TEST_UFFD_CHILD", "1")
            .env("TARIT_TEST_UFFD_CHILD_ACTION", action)
            .status()
            .expect("run UFFD lifecycle subprocess");
        if status.code() == Some(77) {
            return;
        }
        assert_eq!(status.code(), Some(78));
    }

    #[cfg(feature = "test-failpoints")]
    #[test]
    fn unexpected_handler_exit_terminates_the_vmm_process() {
        assert_uffd_child_fails_closed("after_event");
    }

    #[cfg(feature = "test-failpoints")]
    #[test]
    fn registered_memory_unmap_terminates_the_vmm_process() {
        assert_uffd_child_fails_closed("unmap");
    }

    #[cfg(feature = "test-failpoints")]
    #[test]
    fn registered_memory_remap_terminates_the_vmm_process() {
        assert_uffd_child_fails_closed("remap");
    }

    #[cfg(feature = "test-failpoints")]
    #[test]
    fn unexpected_uffd_descriptor_loss_terminates_the_vmm_process() {
        assert_uffd_child_fails_closed("descriptor_close");
    }

    #[cfg(feature = "test-failpoints")]
    #[test]
    fn a_snapshot_damaged_after_the_restore_began_terminates_the_vmm_process() {
        assert_uffd_child_fails_closed("damage");
        assert_uffd_child_fails_closed("truncate");
    }

    #[test]
    fn authenticated_chunk_rejects_single_byte_corruption() {
        let original = vec![0x5a; 64 * 1024];
        let expected: [u8; 32] = Sha256::digest(&original).into();
        assert!(chunk_sha256_matches(&original, &expected));
        let mut corrupted = original;
        corrupted[32 * 1024] ^= 1;
        assert!(!chunk_sha256_matches(&corrupted, &expected));
    }

    #[test]
    fn untouched_reads_match_what_a_fault_would_serve() {
        const PAGE: usize = 4096;
        const CHUNK: usize = PAGE * 2;
        const LEN: usize = CHUNK * 2;
        let path = std::env::temp_dir().join(format!(
            "tarit-uffd-untouched-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let snapshot: Vec<u8> = (0..LEN).map(|i| (i / PAGE + 1) as u8).collect();
        file.write_all(&snapshot).unwrap();
        file.sync_all().unwrap();
        // SAFETY: one private anonymous mapping, unmapped exactly once below.
        let guest = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(guest, libc::MAP_FAILED);
        let hashes = snapshot
            .chunks(CHUNK)
            .map(|chunk| Sha256::digest(chunk).into())
            .collect();
        let lazy = match start_lazy_restore_with_integrity(
            guest.cast(),
            LEN,
            &file,
            0,
            LEN as u64,
            None,
            Some(ChunkIntegrity {
                chunk_size: CHUNK,
                chunk_hashes: hashes,
                prefetch: Vec::new(),
            }),
        ) {
            Ok(lazy) => lazy,
            Err(UffdRestoreError::Userfaultfd(error)) if userfaultfd_unavailable(&error) => {
                // SAFETY: `guest` is the live mapping created above.
                assert_eq!(unsafe { libc::munmap(guest, LEN) }, 0);
                std::fs::remove_file(path).unwrap();
                return;
            }
            Err(error) => panic!("start lazy restore: {error}"),
        };
        let source = lazy.page_discard();
        assert!(source.possibly_populated_pages().is_none());
        let fresh = lazy.page_discard_for_fresh_mapping();
        assert_eq!(fresh.possibly_populated_pages().unwrap(), [false; 4]);
        assert_eq!(source.untouched_chunk(), CHUNK);
        // Page 1 is returned by the balloon before anything faults it in.
        source.discard(PAGE, PAGE).unwrap();
        let mut out = vec![0xffu8; LEN];
        source.read_untouched(0, &mut out).unwrap();
        let mut expected = snapshot.clone();
        expected[PAGE..2 * PAGE].fill(0);
        assert!(out == expected, "snapshot bytes, discarded page zero");
        // Reading never faulted guest memory in.
        let mut residency = [0u8; LEN / PAGE];
        // SAFETY: `guest` is mapped for LEN bytes; one byte per page.
        assert_eq!(
            unsafe { libc::mincore(guest, LEN, residency.as_mut_ptr()) },
            0
        );
        assert!(residency.iter().all(|page| page & 1 == 0));
        // Partial chunks are refused; a corrupted chunk is an error.
        assert!(source.read_untouched(PAGE, &mut out[..PAGE]).is_err());
        std::os::unix::fs::FileExt::write_all_at(&file, &[0], (CHUNK + 5) as u64).unwrap();
        assert!(source.read_untouched(CHUNK, &mut out[..CHUNK]).is_err());
        assert!(source.read_untouched(0, &mut out[..CHUNK]).is_ok());

        // SAFETY: the registered mapping holds LEN live bytes.
        assert_eq!(unsafe { std::ptr::read_volatile(guest.cast::<u8>()) }, 1);
        assert_eq!(
            fresh.possibly_populated_pages().unwrap(),
            [true, true, false, false]
        );

        drop(lazy);
        // SAFETY: `guest` is still mapped.
        assert_eq!(unsafe { libc::munmap(guest, LEN) }, 0);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn untouched_ram_clones_verified_and_refuses_damage_or_discards() {
        const PAGE: usize = 4096;
        const CHUNK: usize = PAGE * 4;
        const LEN: usize = CHUNK * 4;
        let dir = std::env::temp_dir();
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = dir.join(format!(
            "tarit-uffd-clone-src-{}-{unique}",
            std::process::id()
        ));
        let dest_path = dir.join(format!(
            "tarit-uffd-clone-dst-{}-{unique}",
            std::process::id()
        ));
        let file = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        // Chunk 0 is a hole; the rest hold data.
        let mut snapshot = vec![0u8; LEN];
        for (index, byte) in snapshot[CHUNK..].iter_mut().enumerate() {
            *byte = (index / PAGE + 3) as u8;
        }
        file.set_len(LEN as u64).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&file, &snapshot[CHUNK..], CHUNK as u64).unwrap();
        file.sync_all().unwrap();
        let hashes = snapshot
            .chunks(CHUNK)
            .map(|c| Sha256::digest(c).into())
            .collect();
        // SAFETY: one private anonymous mapping, unmapped exactly once below.
        let guest = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(guest, libc::MAP_FAILED);
        let cleanup = || {
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(&dest_path);
        };
        let lazy = match start_lazy_restore_with_integrity(
            guest.cast(),
            LEN,
            &file,
            0,
            LEN as u64,
            None,
            Some(ChunkIntegrity {
                chunk_size: CHUNK,
                chunk_hashes: hashes,
                prefetch: Vec::new(),
            }),
        ) {
            Ok(lazy) => lazy,
            Err(UffdRestoreError::Userfaultfd(error)) if userfaultfd_unavailable(&error) => {
                // SAFETY: `guest` is the live mapping created above.
                assert_eq!(unsafe { libc::munmap(guest, LEN) }, 0);
                cleanup();
                return;
            }
            Err(error) => panic!("start lazy restore: {error}"),
        };
        let source = lazy.page_discard();
        let dest = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&dest_path)
            .unwrap();
        dest.set_len(LEN as u64).unwrap();
        // Damage the raw bytes of chunk 0, which the manifest records as all
        // zeros: they must not reach the clone, which serves zeros there.
        std::os::unix::fs::FileExt::write_all_at(&file, &[0x99; 16], 100).unwrap();

        match source.clone_untouched(0, 2 * CHUNK, &dest, 0).unwrap() {
            CloneOutcome::Unsupported => {
                // This filesystem cannot share blocks; callers write instead.
                drop(lazy);
                // SAFETY: `guest` is still mapped.
                assert_eq!(unsafe { libc::munmap(guest, LEN) }, 0);
                cleanup();
                return;
            }
            outcome => assert_eq!(outcome, CloneOutcome::Cloned),
        }
        let mut cloned = vec![0xffu8; 2 * CHUNK];
        std::os::unix::fs::FileExt::read_exact_at(&dest, &mut cloned, 0).unwrap();
        assert!(
            cloned == snapshot[..2 * CHUNK],
            "verified data is cloned and a zero chunk stays zero"
        );

        // A discarded page keeps its range from being cloned.
        source.discard(2 * CHUNK + PAGE, PAGE).unwrap();
        assert_eq!(
            source
                .clone_untouched(2 * CHUNK, CHUNK, &dest, 2 * CHUNK as u64)
                .unwrap(),
            CloneOutcome::NotThisRange
        );
        // Damage in the snapshot is caught before anything is shared.
        std::os::unix::fs::FileExt::write_all_at(&file, &[0], (3 * CHUNK + 9) as u64).unwrap();
        assert!(source
            .clone_untouched(3 * CHUNK, CHUNK, &dest, 3 * CHUNK as u64)
            .is_err());

        drop(lazy);
        // SAFETY: `guest` is still mapped.
        assert_eq!(unsafe { libc::munmap(guest, LEN) }, 0);
        cleanup();
    }

    #[test]
    fn dropping_a_lazy_restore_does_not_wait_out_the_handler_poll() {
        const LEN: usize = 4096 * 4;
        let file = tempfile::tempfile().expect("create snapshot file");
        file.set_len(LEN as u64).expect("size snapshot file");
        // SAFETY: one private anonymous mapping, unmapped exactly once below.
        let guest = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(guest, libc::MAP_FAILED);
        let lazy = match start_lazy_restore(guest.cast(), LEN, &file, 0, LEN as u64, None) {
            Ok(lazy) => lazy,
            Err(UffdRestoreError::Userfaultfd(error)) if userfaultfd_unavailable(&error) => {
                // SAFETY: `guest` is the live mapping created above.
                assert_eq!(unsafe { libc::munmap(guest, LEN) }, 0);
                return;
            }
            Err(error) => panic!("start lazy restore: {error}"),
        };
        // Let the handler settle into its 500 ms poll.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let started = std::time::Instant::now();
        drop(lazy);
        assert!(
            started.elapsed() < std::time::Duration::from_millis(200),
            "stopping a lazily restored VM waited {:?} for its fault handler",
            started.elapsed()
        );
        // SAFETY: `guest` is still mapped.
        assert_eq!(unsafe { libc::munmap(guest, LEN) }, 0);
    }

    #[test]
    fn authenticated_zero_chunks_are_served_as_zero_pages_beside_data_chunks() {
        const PAGE: usize = 4096;
        const CHUNK: usize = PAGE * 4;
        const LEN: usize = CHUNK * 3;
        let path = std::env::temp_dir().join(format!(
            "tarit-uffd-zero-chunks-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let file = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        // Chunks 0 and 2 are holes, as a sparse snapshot of untouched guest
        // memory stores them; chunk 1 holds data.
        file.set_len(LEN as u64).unwrap();
        let data: Vec<u8> = (0..CHUNK).map(|i| (i / PAGE + 7) as u8).collect();
        std::os::unix::fs::FileExt::write_all_at(&file, &data, CHUNK as u64).unwrap();
        let mut snapshot = vec![0u8; LEN];
        snapshot[CHUNK..2 * CHUNK].copy_from_slice(&data);
        let hashes = snapshot
            .chunks(CHUNK)
            .map(|chunk| Sha256::digest(chunk).into())
            .collect();
        // SAFETY: one private anonymous mapping, unmapped exactly once below.
        let guest = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(guest, libc::MAP_FAILED);
        let lazy = match start_lazy_restore_with_integrity(
            guest.cast(),
            LEN,
            &file,
            0,
            LEN as u64,
            None,
            Some(ChunkIntegrity {
                chunk_size: CHUNK,
                chunk_hashes: hashes,
                prefetch: Vec::new(),
            }),
        ) {
            Ok(lazy) => lazy,
            Err(UffdRestoreError::Userfaultfd(error)) if userfaultfd_unavailable(&error) => {
                // SAFETY: `guest` is the live mapping created above.
                assert_eq!(unsafe { libc::munmap(guest, LEN) }, 0);
                std::fs::remove_file(path).unwrap();
                return;
            }
            Err(error) => panic!("start lazy restore: {error}"),
        };
        let memory = guest.cast::<u8>();
        // Fault every chunk in from its middle, then read all of guest RAM.
        for chunk in 0..3 {
            // SAFETY: inside the registered mapping; the handler resolves it.
            let _ = unsafe { std::ptr::read_volatile(memory.add(chunk * CHUNK + PAGE)) };
        }
        // SAFETY: the whole mapping is now resident and LEN bytes long.
        let restored = unsafe { std::slice::from_raw_parts(memory, LEN) }.to_vec();
        assert!(
            restored == snapshot,
            "zero chunks read as zero, data chunk intact"
        );
        assert_eq!(
            mapped_kib(lazy.snapshot_mmap),
            0,
            "the snapshot's page cache must stay easy to reclaim"
        );
        // A write into a zero-page chunk gets a private page of its own.
        // SAFETY: inside the mapping, which is writable.
        unsafe { std::ptr::write_volatile(memory.add(2 * CHUNK + 3), 0xab) };
        // SAFETY: as above.
        assert_eq!(
            unsafe { std::ptr::read_volatile(memory.add(2 * CHUNK + 3)) },
            0xab
        );
        assert_eq!(unsafe { std::ptr::read_volatile(memory.add(2)) }, 0);

        drop(lazy);
        // SAFETY: `guest` is still mapped.
        assert_eq!(unsafe { libc::munmap(guest, LEN) }, 0);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn working_set_chunks_load_before_the_guest_asks_and_touches_are_recorded() {
        const PAGE: usize = 4096;
        const CHUNK: usize = PAGE * 4;
        const CHUNKS: usize = 5;
        const LEN: usize = CHUNK * CHUNKS;
        let path = std::env::temp_dir().join(format!(
            "tarit-uffd-prefetch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let file = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let snapshot: Vec<u8> = (0..LEN).map(|i| (i / PAGE % 251 + 1) as u8).collect();
        std::os::unix::fs::FileExt::write_all_at(&file, &snapshot, 0).unwrap();
        let hashes = snapshot
            .chunks(CHUNK)
            .map(|chunk| Sha256::digest(chunk).into())
            .collect();
        // SAFETY: one private anonymous mapping, unmapped exactly once below.
        let guest = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(guest, libc::MAP_FAILED);
        let lazy = match start_lazy_restore_with_integrity(
            guest.cast(),
            LEN,
            &file,
            0,
            LEN as u64,
            None,
            Some(ChunkIntegrity {
                chunk_size: CHUNK,
                chunk_hashes: hashes,
                prefetch: vec![1, 3],
            }),
        ) {
            Ok(lazy) => lazy,
            Err(UffdRestoreError::Userfaultfd(error)) if userfaultfd_unavailable(&error) => {
                // SAFETY: `guest` is the live mapping created above.
                assert_eq!(unsafe { libc::munmap(guest, LEN) }, 0);
                std::fs::remove_file(path).unwrap();
                return;
            }
            Err(error) => panic!("start lazy restore: {error}"),
        };
        let resident = |chunk: usize| {
            let mut vec = [0u8; CHUNK / PAGE];
            // SAFETY: queries residency of pages inside the live mapping.
            let rc = unsafe {
                libc::mincore(
                    guest.cast::<u8>().add(chunk * CHUNK).cast(),
                    CHUNK,
                    vec.as_mut_ptr(),
                )
            };
            assert_eq!(rc, 0);
            vec.iter().all(|page| page & 1 == 1)
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while lazy.pages_served.load(std::sync::atomic::Ordering::Relaxed)
            < (2 * CHUNK / PAGE) as u64
        {
            assert!(
                std::time::Instant::now() < deadline,
                "working set never loaded"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(resident(1) && resident(3), "working-set chunks are loaded");
        assert!(
            !resident(0) && !resident(2) && !resident(4),
            "nothing else is"
        );
        let memory = guest.cast::<u8>();
        // SAFETY: chunk 1 is resident and inside the mapping.
        let loaded = unsafe { std::slice::from_raw_parts(memory.add(CHUNK), CHUNK) };
        assert!(
            loaded == &snapshot[CHUNK..2 * CHUNK],
            "prefetched bytes are the snapshot's"
        );

        // The guest then touches chunk 4; the recorded set grows by it.
        // SAFETY: inside the registered mapping; the handler resolves it.
        let _ = unsafe { std::ptr::read_volatile(memory.add(4 * CHUNK + PAGE)) };
        assert_eq!(lazy.page_discard().working_set(), vec![1, 3, 4]);

        drop(lazy);
        // SAFETY: `guest` is still mapped.
        assert_eq!(unsafe { libc::munmap(guest, LEN) }, 0);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn discarded_lazy_page_is_zero_and_never_resurrected_by_chunk_prefetch() {
        const PAGE: usize = 4096;
        const LEN: usize = PAGE * 2;
        let path = std::env::temp_dir().join(format!(
            "tarit-uffd-discard-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let snapshot = vec![0x5a; LEN];
        file.write_all(&snapshot).unwrap();
        file.sync_all().unwrap();

        // SAFETY: this creates one private, page-aligned anonymous mapping,
        // checked against MAP_FAILED and unmapped exactly once below.
        let guest = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(guest, libc::MAP_FAILED);
        let hash: [u8; 32] = Sha256::digest(&snapshot).into();
        let lazy = match start_lazy_restore_with_integrity(
            guest.cast(),
            LEN,
            &file,
            0,
            LEN as u64,
            None,
            Some(ChunkIntegrity {
                chunk_size: LEN,
                chunk_hashes: vec![hash],
                prefetch: Vec::new(),
            }),
        ) {
            Ok(lazy) => lazy,
            Err(UffdRestoreError::Userfaultfd(error)) if userfaultfd_unavailable(&error) => {
                // Unprivileged CI cannot open /dev/userfaultfd. The real
                // UFFD path remains mandatory on the c8i promotion runner.
                // SAFETY: `guest` is the live mapping created above.
                assert_eq!(unsafe { libc::munmap(guest, LEN) }, 0);
                drop(file);
                std::fs::remove_file(path).unwrap();
                return;
            }
            Err(error) => panic!("start lazy restore: {error}"),
        };
        // Faulting page zero prefetches the authenticated two-page chunk, then
        // discard a now-resident page. MADV_DONTNEED queues UFFD_EVENT_REMOVE;
        // the following refault proves that the handler drains REMOVE, retries
        // any EAGAIN-deferred PAGEFAULT, and returns zero rather than hanging or
        // resurrecting snapshot bytes.
        // SAFETY: `guest` remains mapped and UFFD-registered for both reads.
        let first = unsafe { std::ptr::read_volatile(guest.cast::<u8>()) };
        lazy.page_discard().discard(PAGE, PAGE).unwrap();
        let second = unsafe { std::ptr::read_volatile(guest.cast::<u8>().add(PAGE)) };
        assert_eq!(first, 0x5a);
        assert_eq!(second, 0);

        drop(lazy);
        // SAFETY: `guest` is the live mapping returned above and has not yet
        // been unmapped.
        assert_eq!(unsafe { libc::munmap(guest, LEN) }, 0);
        drop(file);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn uffdio_api_constant_matches_kernel() {
        // UFFDIO_API = _IOWR(0xAA, 0x3F, struct uffdio_api)
        // struct uffdio_api is { u64 api; u64 features; u64 ioctls; } = 24 bytes.
        // Expected: 0xC018AA3F
        assert_eq!(
            UFFDIO_API, 0xC018AA3F,
            "UFFDIO_API must match kernel _IOWR(0xAA, 0x3F, uffdio_api)"
        );
    }

    #[test]
    fn uffdio_register_constant_matches_kernel() {
        // UFFDIO_REGISTER = _IOWR(0xAA, 0x00, struct uffdio_register)
        // struct uffdio_register is
        //   { struct uffdio_range range; u64 mode; u64 ioctls; } = 32 bytes
        // (the trailing `ioctls` is an output field, part of the ABI struct).
        // Expected: 0xC020AA00. Verified against kernel headers on c8i
        // (sizeof(struct uffdio_register)=32).
        assert_eq!(
            UFFDIO_REGISTER, 0xC020AA00,
            "UFFDIO_REGISTER must match kernel _IOWR(0xAA, 0x00, uffdio_register)"
        );
    }

    #[test]
    fn uffdio_copy_constant_matches_kernel() {
        // UFFDIO_COPY = _IOWR(0xAA, 0x03, struct uffdio_copy)
        // struct uffdio_copy is { u64 dst; u64 src; u64 len; u64 mode; i64 copy; } = 40 bytes.
        // Expected: 0xC028AA03
        assert_eq!(
            UFFDIO_COPY, 0xC028AA03,
            "UFFDIO_COPY must match kernel _IOWR(0xAA, 0x03, uffdio_copy)"
        );
    }

    #[test]
    fn uffdio_copy_size() {
        let size = std::mem::size_of::<UffdioCopy>();
        assert!(size == 40, "UffdioCopy size = {size}, expected 40");
    }

    #[test]
    fn uffdio_register_size() {
        let size = std::mem::size_of::<UffdioRegister>();
        assert!(size == 32, "UffdioRegister size = {size}, expected 32");
    }

    #[test]
    fn uffdio_api_size() {
        let size = std::mem::size_of::<UffdioApi>();
        assert!(size == 24, "UffdioApi size = {size}, expected 24");
    }

    #[test]
    fn iowr_macro_correctness() {
        // Verify our iowr() against known kernel values.
        // _IOWR(type, nr, struct) = (1|2)<<30 | sizeof(struct)<<16 | type<<8 | nr
        assert_eq!(iowr(0xAA, 0x3F, 24), 0xC018AA3F);
        assert_eq!(iowr(0xAA, 0x00, 32), 0xC020AA00);
        assert_eq!(iowr(0xAA, 0x03, 40), 0xC028AA03);
    }

    #[test]
    fn fault_handler_offset_math() {
        // Simulate the offset computation from fault_handler_loop.
        // If guest_base = 0x7f0000000000 and fault_addr = 0x7f0000001000,
        // the guest_offset should be 0x1000, and page_offset should be 0x1000.
        let guest_base: usize = 0x7f0000000000;
        let snapshot_len: usize = 64 * 1024 * 1024; // 64 MB snapshot
        const PAGE_SIZE: usize = 4096;

        // Fault at guest_base + 0x1000 (page 1 of guest memory)
        let fault_addr: usize = guest_base + 0x1000;
        let guest_end = guest_base + snapshot_len;
        assert!(fault_addr >= guest_base && fault_addr < guest_end);
        let guest_offset = fault_addr - guest_base;
        let page_offset = guest_offset & !(PAGE_SIZE - 1);
        assert!(page_offset + PAGE_SIZE <= snapshot_len);
        let src_offset = page_offset;
        assert_eq!(guest_offset, 0x1000);
        assert_eq!(page_offset, 0x1000);
        assert_eq!(src_offset, 0x1000);

        // Fault at guest_base + 0x5000 (page 5)
        let fault_addr2: usize = guest_base + 0x5000;
        assert!(fault_addr2 >= guest_base && fault_addr2 < guest_end);
        let guest_offset2 = fault_addr2 - guest_base;
        let page_offset2 = guest_offset2 & !(PAGE_SIZE - 1);
        assert!(page_offset2 + PAGE_SIZE <= snapshot_len);
        let src_offset2 = page_offset2;
        assert_eq!(src_offset2, 0x5000);

        // Fault beyond snapshot — reject instead of clamping to the last page.
        let fault_addr3: usize = guest_base + snapshot_len + 0x10000;
        assert!(fault_addr3 >= guest_end);
    }
}
