//! Snapshot reads that preserve missing UFFD/balloon pages.
use crate::error::{Result, VmmError};
use std::borrow::Cow;
use vmm_memory_backend::{uffd_restore::LazyPageDiscard, GuestMemory};

pub(crate) struct LazySnapshotReader {
    lazy: LazyPageDiscard,
    populated: Vec<bool>,
}

impl LazySnapshotReader {
    /// Caller excludes balloon discard while this population map is used.
    ///
    /// `None` when RAM is not lazily restored, and also when the page map
    /// cannot be read (a jail without /proc): the snapshot then reads RAM
    /// through the mapping, as it did before this reader existed. That faults
    /// the missing pages in, which costs host memory but never correctness,
    /// so it must not fail the snapshot.
    pub(crate) fn new(memory: &GuestMemory) -> Option<Self> {
        let lazy = memory.lazy_page_discard()?;
        let Some(populated) = memory.populated_pages() else {
            log::warn!("snapshot: guest page map unreadable; reading lazily restored RAM in full");
            return None;
        };
        Some(Self { lazy, populated })
    }
}

pub(crate) fn read_snapshot_bytes<'a>(
    memory: &'a [u8],
    reader: Option<&LazySnapshotReader>,
    start: usize,
    end: usize,
) -> Result<Cow<'a, [u8]>> {
    if start > end || end > memory.len() {
        return Err(VmmError::Snapshot(
            "snapshot memory range exceeds RAM".into(),
        ));
    }
    match reader {
        None => Ok(Cow::Borrowed(&memory[start..end])),
        Some(reader) => {
            let mut bytes = vec![0; end - start];
            reader
                .lazy
                .read_snapshot_range(memory, start, &mut bytes, &reader.populated)
                .map_err(|error| {
                    VmmError::Snapshot(format!("read lazy snapshot range: {error}"))
                })?;
            Ok(Cow::Owned(bytes))
        }
    }
}
