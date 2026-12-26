//! Snapshot reads that preserve missing UFFD/balloon pages.
use crate::error::{Result, VmmError};
use std::borrow::Cow;
use std::ops::Range;
use vmm_memory_backend::{uffd_restore::LazyPageDiscard, GuestMemory};

/// The page map of lazily restored RAM for one pass over it, in ascending
/// order, that lets discards in between two of its reads. Reading a page the
/// guest has returned since the map was read would fault it back in.
pub(crate) struct PopulatedPages {
    pages: Vec<bool>,
    /// The discards the map knows of, from its start up to `current_to`.
    discards: u64,
    current_to: usize,
}

impl PopulatedPages {
    /// Pages read again at a time, beyond those asked for.
    const READ_AHEAD: usize = 8192;

    /// `pages` was read while discards were excluded, and they still are.
    pub(crate) fn new(pages: Vec<bool>, lazy: &LazyPageDiscard) -> Self {
        Self {
            discards: lazy.discards(),
            current_to: pages.len(),
            pages,
        }
    }

    /// The map, brought up to date for `range` if the guest has returned
    /// memory since it was read. Caller excludes discards until it has read
    /// those pages. A map that cannot be read again stays as it is: that costs
    /// host memory, never correctness.
    pub(crate) fn current(
        &mut self,
        memory: &GuestMemory,
        lazy: &LazyPageDiscard,
        range: Range<usize>,
    ) -> &[bool] {
        let discards = lazy.discards();
        if discards != self.discards {
            self.discards = discards;
            self.current_to = range.start;
        }
        if self.current_to < range.end {
            let start = self.current_to.max(range.start);
            let end = (range.end + Self::READ_AHEAD).min(self.pages.len());
            self.current_to = match memory.populated_pages_in(start..end) {
                Some(pages) => {
                    self.pages[start..end].copy_from_slice(&pages);
                    end
                }
                None => self.pages.len(),
            };
        }
        &self.pages
    }
}

pub(crate) struct LazySnapshotReader {
    lazy: LazyPageDiscard,
    populated: PopulatedPages,
}

impl LazySnapshotReader {
    /// Caller excludes balloon discard while this population map is used, or
    /// calls [`Self::allow_for_discards`] after letting them in.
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
        let populated = PopulatedPages::new(populated, &lazy);
        Some(Self { lazy, populated })
    }

    /// See [`PopulatedPages::current`].
    pub(crate) fn allow_for_discards(&mut self, memory: &GuestMemory, range: Range<usize>) {
        self.populated.current(memory, &self.lazy, range);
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
                .read_snapshot_range(memory, start, &mut bytes, &reader.populated.pages)
                .map_err(|error| {
                    VmmError::Snapshot(format!("read lazy snapshot range: {error}"))
                })?;
            Ok(Cow::Owned(bytes))
        }
    }
}
