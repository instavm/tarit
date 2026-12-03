//! Virtqueue processing — walks the guest's descriptor ring and dispatches
//! requests to the device backend (blk, net, etc.).

// Not gated to Linux — the queue walker is pure memory operations that work
// on any platform (for unit testing). The actual I/O backends are Linux-only.

use serde::{Deserialize, Serialize};
use vm_memory::{
    Address, ByteValued, Bytes as _, GuestAddress, GuestMemoryBackend, GuestMemoryMmap,
};
use vmm_memory_backend::dirty::SoftwareDirtyBitmap;

/// Maximum virtio-mmio queue size this VMM offers to guests.
pub const MAX_QUEUE_SIZE: u16 = 256;

/// Largest queue any device offers (virtio-net's, see `NET_QUEUE_SIZE_MAX`);
/// the processor accepts up to this, each device enforces its own offer.
pub const MAX_SUPPORTED_QUEUE_SIZE: u16 = 1024;

/// Maximum per-descriptor length (1 MiB) for payload-copying queue APIs.
/// Block devices can stream larger validated buffers for legacy drivers.
pub const MAX_DESC_LEN: u32 = 1024 * 1024;

/// Maximum total bytes across all descriptors in a single chain (4 MiB).
const MAX_CHAIN_BYTES: usize = 4 * 1024 * 1024;

/// Cooperative limits for one block-worker pass. A started request completes
/// even if storage latency or its payload exceeds the time/byte quantum.
#[derive(Clone, Copy)]
pub(crate) struct QueueWorkBudget {
    pub max_chains: usize,
    pub max_bytes: u64,
    pub max_duration: std::time::Duration,
}

#[derive(Default)]
pub(crate) struct QueueProcessResult {
    pub processed: usize,
    /// Work remains because this pass used its budget (without one, its
    /// one-ring bound), not because the device deferred a request (for
    /// example, for rate limiting).
    pub budget_exhausted: bool,
}

/// Whether two (address, length) ranges share a byte. Empty ranges share none.
fn ranges_overlap(a: (u64, u64), b: (u64, u64)) -> bool {
    let end = |(addr, len): (u64, u64)| addr.saturating_add(len);
    a.1 > 0 && b.1 > 0 && a.0 < end(b) && b.0 < end(a)
}

/// Validate a guest-selected QUEUE_NUM against the device-advertised cap.
pub fn is_valid_queue_size(size: u16, max_size: u16) -> bool {
    size != 0 && size <= max_size && size.is_power_of_two()
}

/// Read a ByteValued type from guest memory via bounds-checked vm-memory API.
fn read_obj_mem<T: ByteValued>(mem: &GuestMemoryMmap, addr: GuestAddress) -> Option<T> {
    mem.read_obj(addr).ok()
}

/// Write a ByteValued type to guest memory via bounds-checked vm-memory API.
fn write_obj_mem<T: ByteValued>(
    mem: &GuestMemoryMmap,
    dirty: Option<&SoftwareDirtyBitmap>,
    val: T,
    addr: GuestAddress,
) -> bool {
    if mem.write_obj(val, addr).is_ok() {
        if let Some(dirty) = dirty {
            dirty.mark_guest_range(addr.raw_value(), std::mem::size_of::<T>() as u64);
        }
        true
    } else {
        false
    }
}

/// Read a slice from guest memory via bounds-checked vm-memory API.
fn read_slice_mem(mem: &GuestMemoryMmap, buf: &mut [u8], addr: GuestAddress) -> bool {
    mem.read_slice(buf, addr).is_ok()
}

/// Write a slice to guest memory via bounds-checked vm-memory API.
fn write_slice_mem(
    mem: &GuestMemoryMmap,
    dirty: Option<&SoftwareDirtyBitmap>,
    buf: &[u8],
    addr: GuestAddress,
) -> bool {
    if mem.write_slice(buf, addr).is_ok() {
        if let Some(dirty) = dirty {
            dirty.mark_guest_range(addr.raw_value(), buf.len() as u64);
        }
        true
    } else {
        false
    }
}

fn checked_add_u64(lhs: u64, rhs: u64, what: &str) -> Option<u64> {
    match lhs.checked_add(rhs) {
        Some(v) => Some(v),
        None => {
            log::warn!("vqueue: {what} overflow — rejecting");
            None
        }
    }
}

fn checked_mul_u64(lhs: u64, rhs: u64, what: &str) -> Option<u64> {
    match lhs.checked_mul(rhs) {
        Some(v) => Some(v),
        None => {
            log::warn!("vqueue: {what} overflow — rejecting");
            None
        }
    }
}

fn checked_guest_addr(base: u64, offset: u64, what: &str) -> Option<GuestAddress> {
    checked_add_u64(base, offset, what).map(GuestAddress)
}

fn guest_range_is_valid(mem: &GuestMemoryMmap, addr: u64, len: u64, what: &str) -> bool {
    if len == 0 {
        return true;
    }

    let Ok(len_usize) = usize::try_from(len) else {
        log::warn!("vqueue: {what} length {len} does not fit usize — rejecting");
        return false;
    };
    let Some(last_offset) = len.checked_sub(1) else {
        return true;
    };
    if checked_add_u64(addr, last_offset, what).is_none() {
        return false;
    }
    if !GuestMemoryBackend::check_range(mem, GuestAddress(addr), len_usize) {
        log::warn!("vqueue: {what} at 0x{addr:x} len={len} is outside guest memory");
        return false;
    }
    true
}

/// The virtio descriptor (16 bytes, from virtio 1.x §2.6.5).
#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct Descriptor {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

// SAFETY: `Descriptor` is a `repr(C)` plain-data virtio layout made only of
// integer fields, with no invalid bit patterns.
unsafe impl ByteValued for Descriptor {}

/// virtio descriptor flags.
pub mod desc_flags {
    pub const NEXT: u16 = 1 << 0;
    pub const WRITE: u16 = 1 << 1;
    pub const INDIRECT: u16 = 1 << 2;
}

/// The avail ring header (virtio 1.x §2.7.6).
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct AvailRing {
    pub flags: u16,
    pub idx: u16,
}

// SAFETY: `AvailRing` is a `repr(C)` pair of integer fields with no invalid bit
// patterns, matching the virtio avail ring header layout.
unsafe impl ByteValued for AvailRing {}

/// The used ring header (virtio 1.x §2.7.8).
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct UsedRing {
    pub flags: u16,
    pub idx: u16,
}

// SAFETY: `UsedRing` is a `repr(C)` pair of integer fields with no invalid bit
// patterns, matching the virtio used ring header layout.
unsafe impl ByteValued for UsedRing {}

/// A used ring entry.
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct UsedElem {
    pub id: u32,
    pub len: u32,
}

// SAFETY: `UsedElem` is a `repr(C)` pair of integer fields with no invalid bit
// patterns, matching the virtio used ring entry layout.
unsafe impl ByteValued for UsedElem {}

/// The configuration the guest writes to set up a virtqueue.
#[derive(Debug, Clone, Default)]
pub struct QueueConfig {
    /// Size of the queue (power of 2, max 256 for virtio-mmio).
    pub size: u16,
    /// Guest physical address of the descriptor table.
    pub desc_table_addr: u64,
    /// Guest physical address of the avail ring.
    pub avail_ring_addr: u64,
    /// Guest physical address of the used ring.
    pub used_ring_addr: u64,
    /// Whether the guest has enabled the queue (DRIVER_OK + queue_ready).
    pub ready: bool,
}

impl QueueConfig {
    fn has_valid_size(&self) -> bool {
        is_valid_queue_size(self.size, MAX_SUPPORTED_QUEUE_SIZE)
    }
}

struct DescriptorChain {
    readable: Vec<(u64, u32)>,
    writable: Vec<(u64, u32)>,
    len: u32,
    over_limit: bool,
}

/// A validated descriptor list, without reading its payloads.
pub(crate) struct Chain<'a> {
    /// The avail-ring position this chain was read from. It stays the same
    /// on every pass until the chain is used, so a device that leaves a
    /// chain in flight can recognise it on a later pass.
    pub avail_idx: u16,
    pub readable: &'a [(u64, u32)],
    pub writable: &'a [(u64, u32)],
    /// Payload sizes exceed the allocation limits. The device must stream
    /// these buffers with bounded metadata or complete with an error; it
    /// must never allocate a payload-sized buffer.
    pub over_limit: bool,
}

/// A device-writable chain seen on the avail ring but not yet used.
#[derive(Debug, Clone)]
pub struct PeekedChain {
    pub head: u16,
    pub buffers: Vec<(u64, u32)>,
    pub capacity: usize,
}

/// A virtqueue processor. Walks the avail ring, processes descriptor chains,
/// and updates the used ring.
pub struct VirtQueueProcessor {
    config: QueueConfig,
    last_avail_idx: u16,
    last_used_idx: u16,
    /// VIRTIO_RING_F_EVENT_IDX negotiated: the driver says (`used_event`)
    /// when it needs an interrupt and the device says (`avail_event`) when
    /// it needs a kick, instead of one of each per buffer.
    event_idx: bool,
    /// Chains at avail positions `last_avail_idx..` already walked by
    /// [`Self::peek_writable`]. Still the driver's until used, so nothing
    /// here is device state: snapshots carry only the two indices and a
    /// processor rebuilt from them walks the ring again.
    peeked: std::collections::VecDeque<PeekedChain>,
    /// The avail index [`Self::peek_writable`] last read. Entries published
    /// up to it were already looked at; only an index past it is new.
    peek_read_avail: Option<u16>,
    /// Runs where the EVENT_IDX recheck reads the avail index again, so a
    /// test can publish exactly in the window a concurrent driver would.
    #[cfg(test)]
    pub(crate) on_recheck: Option<Box<dyn FnMut() + Send>>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VirtQueueProcessorState {
    pub last_avail_idx: u16,
    pub last_used_idx: u16,
}

impl VirtQueueProcessor {
    pub fn new(config: QueueConfig) -> Self {
        Self::new_with_indices(config, 0, 0)
    }

    pub fn new_with_indices(config: QueueConfig, last_avail_idx: u16, last_used_idx: u16) -> Self {
        Self {
            config,
            last_avail_idx,
            last_used_idx,
            event_idx: false,
            peeked: Default::default(),
            peek_read_avail: None,
            #[cfg(test)]
            on_recheck: None,
        }
    }

    pub fn from_state(config: QueueConfig, state: VirtQueueProcessorState) -> Self {
        Self {
            config,
            last_avail_idx: state.last_avail_idx,
            last_used_idx: state.last_used_idx,
            event_idx: false,
            peeked: Default::default(),
            peek_read_avail: None,
            #[cfg(test)]
            on_recheck: None,
        }
    }

    pub fn save_state(&self) -> VirtQueueProcessorState {
        VirtQueueProcessorState {
            last_avail_idx: self.last_avail_idx,
            last_used_idx: self.last_used_idx,
        }
    }

    /// Update the queue config (called when the guest writes to the
    /// queue config registers). Does NOT reset indices — the processor
    /// tracks its position across calls.
    pub fn update_config(&mut self, config: QueueConfig) {
        let c = &self.config;
        if c.size != config.size
            || c.desc_table_addr != config.desc_table_addr
            || c.avail_ring_addr != config.avail_ring_addr
            || c.used_ring_addr != config.used_ring_addr
            || c.ready != config.ready
        {
            self.peeked.clear();
            self.peek_read_avail = None;
        }
        self.config = config;
    }

    /// Use the driver's and device's event indexes (VIRTIO_RING_F_EVENT_IDX).
    pub fn set_event_idx(&mut self, on: bool) {
        self.event_idx = on;
    }

    pub fn last_used_idx(&self) -> u16 {
        self.last_used_idx
    }

    /// Whether the driver wants an interrupt for the used entries added since
    /// the used index was `old_used` (always, without EVENT_IDX). Call after
    /// the used index is published.
    pub fn needs_notification(&self, mem: &GuestMemoryMmap, old_used: u16) -> bool {
        if !self.event_idx {
            return true;
        }
        // Order the used-index store before reading the driver's used_event.
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        let Some(used_event) = self
            .used_event_addr()
            .and_then(|addr| read_obj_mem::<u16>(mem, addr))
        else {
            return true;
        };
        let new = self.last_used_idx;
        // vring_need_event(): did `used_event` fall in (old_used, new]?
        new.wrapping_sub(used_event).wrapping_sub(1) < new.wrapping_sub(old_used)
    }

    /// `used_event`, after the avail ring's entries.
    fn used_event_addr(&self) -> Option<GuestAddress> {
        let ring = checked_mul_u64(self.config.size as u64, 2, "used_event offset")?;
        let off = checked_add_u64(4, ring, "used_event offset")?;
        checked_guest_addr(self.config.avail_ring_addr, off, "used_event address")
    }

    /// `avail_event`, after the used ring's entries.
    fn avail_event_addr(&self) -> Option<GuestAddress> {
        let ring = checked_mul_u64(
            self.config.size as u64,
            std::mem::size_of::<UsedElem>() as u64,
            "avail_event offset",
        )?;
        let off = checked_add_u64(4, ring, "avail_event offset")?;
        checked_guest_addr(self.config.used_ring_addr, off, "avail_event address")
    }

    fn queue_is_usable(&self, mem: &GuestMemoryMmap, caller: &str) -> bool {
        if !self.config.ready || self.config.size == 0 {
            log::debug!(
                "{caller}: not ready or size=0 (ready={}, size={})",
                self.config.ready,
                self.config.size
            );
            return false;
        }
        if !self.config.has_valid_size() {
            log::warn!(
                "{caller}: invalid queue size {} (must be power-of-two <= {MAX_QUEUE_SIZE})",
                self.config.size
            );
            return false;
        }

        let desc_bytes = match checked_mul_u64(
            self.config.size as u64,
            std::mem::size_of::<Descriptor>() as u64,
            "descriptor table size",
        ) {
            Some(v) => v,
            None => return false,
        };
        let avail_bytes = match checked_add_u64(
            4,
            match checked_mul_u64(self.config.size as u64, 2, "avail ring size") {
                Some(v) => v,
                None => return false,
            },
            "avail ring size",
        ) {
            Some(v) => v,
            None => return false,
        };
        let used_bytes = match checked_add_u64(
            4,
            match checked_mul_u64(
                self.config.size as u64,
                std::mem::size_of::<UsedElem>() as u64,
                "used ring size",
            ) {
                Some(v) => v,
                None => return false,
            },
            "used ring size",
        ) {
            Some(v) => v,
            None => return false,
        };

        if !(guest_range_is_valid(
            mem,
            self.config.desc_table_addr,
            desc_bytes,
            "descriptor table",
        ) && guest_range_is_valid(mem, self.config.avail_ring_addr, avail_bytes, "avail ring")
            && guest_range_is_valid(mem, self.config.used_ring_addr, used_bytes, "used ring"))
        {
            return false;
        }
        let Some(areas) = self.ring_areas() else {
            return false;
        };
        for (i, a) in areas.iter().enumerate() {
            for b in &areas[i + 1..] {
                if ranges_overlap(*a, *b) {
                    log::warn!(
                        "{caller}: virtqueue areas overlap ({:#x}+{:#x} and {:#x}+{:#x})",
                        a.0,
                        a.1,
                        b.0,
                        b.1
                    );
                    return false;
                }
            }
        }
        true
    }

    /// The three parts of the split virtqueue as (address, bytes the device
    /// reads or writes): the descriptor table, the available ring and the
    /// used ring, each with its event field when EVENT_IDX is on. Virtio 1.2
    /// 2.7: "The split virtqueue format separates the virtqueue into several
    /// parts, where each part is write-able by either the driver or the
    /// device, but not both." The device writes only the used ring, so a used
    /// ring over the other parts (or a driver part over another) is not a
    /// queue a driver can run; publishing completions there rewrites the
    /// driver's indices and makes work appear that no driver published.
    fn ring_areas(&self) -> Option<[(u64, u64); 3]> {
        let size = u64::from(self.config.size);
        let event = if self.event_idx { 2 } else { 0 };
        let desc = checked_mul_u64(size, std::mem::size_of::<Descriptor>() as u64, "desc")?;
        let avail = checked_add_u64(4 + event, checked_mul_u64(size, 2, "avail")?, "avail")?;
        let used = checked_add_u64(
            4 + event,
            checked_mul_u64(size, std::mem::size_of::<UsedElem>() as u64, "used")?,
            "used",
        )?;
        Some([
            (self.config.desc_table_addr, desc),
            (self.config.avail_ring_addr, avail),
            (self.config.used_ring_addr, used),
        ])
    }

    fn avail_entry_addr(&self) -> Option<GuestAddress> {
        let ring_slot = (self.last_avail_idx % self.config.size) as u64;
        let ring_off = checked_mul_u64(ring_slot, 2, "avail ring entry offset")?;
        let off = checked_add_u64(4, ring_off, "avail ring entry offset")?;
        checked_guest_addr(self.config.avail_ring_addr, off, "avail ring entry address")
    }

    fn desc_addr(&self, desc_idx: u16) -> Option<GuestAddress> {
        let off = checked_mul_u64(
            desc_idx as u64,
            std::mem::size_of::<Descriptor>() as u64,
            "descriptor table offset",
        )?;
        checked_guest_addr(self.config.desc_table_addr, off, "descriptor address")
    }

    fn used_entry_addr(&self) -> Option<GuestAddress> {
        let ring_slot = (self.last_used_idx % self.config.size) as u64;
        let ring_off = checked_mul_u64(
            ring_slot,
            std::mem::size_of::<UsedElem>() as u64,
            "used ring entry offset",
        )?;
        let off = checked_add_u64(4, ring_off, "used ring entry offset")?;
        checked_guest_addr(self.config.used_ring_addr, off, "used ring entry address")
    }

    fn used_idx_addr(&self) -> Option<GuestAddress> {
        checked_guest_addr(self.config.used_ring_addr, 2, "used ring idx address")
    }

    fn walk_descriptor_chain(
        &self,
        mem: &GuestMemoryMmap,
        head_desc_idx: u16,
    ) -> Option<DescriptorChain> {
        self.walk_descriptor_chain_with_limits(mem, head_desc_idx, false)
    }

    fn walk_descriptor_chain_with_limits(
        &self,
        mem: &GuestMemoryMmap,
        head_desc_idx: u16,
        allow_over_limit: bool,
    ) -> Option<DescriptorChain> {
        if head_desc_idx >= self.config.size {
            log::warn!(
                "vqueue: head descriptor {head_desc_idx} >= queue size {} — rejecting chain",
                self.config.size
            );
            return None;
        }

        let mut desc_idx = head_desc_idx;
        let mut readable = Vec::new();
        let mut writable = Vec::new();
        let mut chain_bytes = 0usize;
        let mut chain_len = 0usize;
        let mut over_limit = false;

        loop {
            if desc_idx >= self.config.size {
                log::warn!(
                    "vqueue: desc_idx {desc_idx} >= queue size {} — rejecting chain",
                    self.config.size
                );
                return None;
            }
            // A chain longer than the table revisits a descriptor: this
            // bound rejects every loop without tracking visited entries.
            if chain_len >= self.config.size as usize {
                log::warn!(
                    "vqueue: descriptor chain exceeds queue size {} (or loops) — rejecting chain",
                    self.config.size
                );
                return None;
            }

            let desc_addr = self.desc_addr(desc_idx)?;
            let desc: Descriptor = match read_obj_mem::<Descriptor>(mem, desc_addr) {
                Some(d) => d,
                None => {
                    log::warn!("vqueue: descriptor read failed at index {desc_idx}");
                    return None;
                }
            };

            if desc.flags & desc_flags::INDIRECT != 0 {
                log::warn!("vqueue: indirect descriptors are not negotiated — rejecting chain");
                return None;
            }
            if desc.len > MAX_DESC_LEN {
                if !allow_over_limit {
                    log::warn!(
                        "vqueue: desc.len {} exceeds max {} — rejecting chain",
                        desc.len,
                        MAX_DESC_LEN
                    );
                    return None;
                }
                over_limit = true;
            }

            let next_chain_bytes = match chain_bytes.checked_add(desc.len as usize) {
                Some(v) => v,
                None => {
                    log::warn!("vqueue: descriptor chain byte count overflow — rejecting chain");
                    return None;
                }
            };
            if next_chain_bytes > MAX_CHAIN_BYTES {
                if !allow_over_limit {
                    log::warn!(
                        "vqueue: chain total {next_chain_bytes} exceeds max {MAX_CHAIN_BYTES} — rejecting"
                    );
                    return None;
                }
                over_limit = true;
            }
            chain_bytes = next_chain_bytes;

            if !guest_range_is_valid(mem, desc.addr, desc.len as u64, "descriptor buffer") {
                return None;
            }
            // A buffer the device writes must not be part of the queue
            // itself (see `ring_areas`): filling it would rewrite the rings.
            if desc.flags & desc_flags::WRITE != 0
                && self.ring_areas().is_some_and(|areas| {
                    areas
                        .iter()
                        .any(|&area| ranges_overlap(area, (desc.addr, u64::from(desc.len))))
                })
            {
                log::warn!(
                    "vqueue: device-writable buffer {:#x}+{:#x} overlaps the queue — rejecting chain",
                    desc.addr,
                    desc.len
                );
                return None;
            }

            if desc.flags & desc_flags::WRITE != 0 {
                writable.push((desc.addr, desc.len));
            } else {
                readable.push((desc.addr, desc.len));
            }
            chain_len += 1;

            if desc.flags & desc_flags::NEXT == 0 {
                break;
            }
            desc_idx = desc.next;
        }

        Some(DescriptorChain {
            readable,
            writable,
            len: chain_len as u32,
            over_limit,
        })
    }

    fn reject_available_chain(&mut self) {
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
    }

    /// Whether a driver could have written `avail_idx`, given the chains the
    /// device has already consumed (`last_avail_idx`).
    ///
    /// Virtio 1.2, 2.7: "Queue Size corresponds to the maximum number of
    /// buffers in the virtqueue". A buffer occupies at least one of the
    /// `size` descriptors until the device returns it, and 2.7.13 notes the
    /// avail ring "is the same size as the descriptor table" so it cannot
    /// wrap. The index is therefore at most `size` ahead of the device. An
    /// index further ahead, or behind (which wraps to a large distance), is
    /// a malformed ring: nothing is consumed from it, and the next kick
    /// looks again.
    fn avail_idx_is_plausible(&self, avail_idx: u16, caller: &str) -> bool {
        let pending = avail_idx.wrapping_sub(self.last_avail_idx);
        if pending > self.config.size {
            log::warn!(
                "{caller}: avail index {avail_idx} is {pending} past the device's {} \
                 but the ring holds {} — ignoring the ring",
                self.last_avail_idx,
                self.config.size
            );
            return false;
        }
        true
    }

    /// Process all available requests on the queue. Returns the number
    /// of requests processed.
    ///
    /// For each descriptor chain:
    /// 1. Read the descriptor at the avail ring index
    /// 2. Walk the chain (following NEXT flags)
    /// 3. Classify descriptors: readable (request header + data) vs writable (status + data)
    /// 4. Call `handler` with the readable data and writable buffers
    /// 5. Write the status to the writable status descriptor
    /// 6. Update the used ring
    pub fn process_queue<F>(&mut self, mem: &GuestMemoryMmap, handler: F) -> usize
    where
        F: FnMut(&[u8], &mut [u8]) -> u8,
    {
        self.process_queue_dirty(mem, None, handler)
    }

    pub fn process_queue_dirty<F>(
        &mut self,
        mem: &GuestMemoryMmap,
        dirty: Option<&SoftwareDirtyBitmap>,
        mut handler: F,
    ) -> usize
    where
        F: FnMut(&[u8], &mut [u8]) -> u8,
    {
        if !self.queue_is_usable(mem, "process_queue") {
            return 0;
        }

        let mut processed = 0;

        // Read the avail ring header.
        let avail_addr = GuestAddress(self.config.avail_ring_addr);
        let avail: AvailRing = match read_obj_mem::<AvailRing>(mem, avail_addr) {
            Some(a) => a,
            None => {
                log::warn!(
                    "process_queue: failed to read avail ring at 0x{:x}",
                    self.config.avail_ring_addr
                );
                return 0;
            }
        };
        if !self.avail_idx_is_plausible(avail.idx, "process_queue") {
            return 0;
        }

        // Process all new available entries (at most one ring's worth).
        while self.last_avail_idx != avail.idx {
            // Get the descriptor index from the avail ring.
            // avail ring layout: [flags: u16][idx: u16][ring: u16 * size]
            let avail_entry_addr = match self.avail_entry_addr() {
                Some(addr) => addr,
                None => break,
            };
            let head_desc_idx: u16 = match read_obj_mem::<u16>(mem, avail_entry_addr) {
                Some(v) => v,
                None => break,
            };

            // Walk the descriptor chain starting at head_desc_idx.
            let chain = match self.walk_descriptor_chain(mem, head_desc_idx) {
                Some(chain) => chain,
                None => {
                    self.reject_available_chain();
                    continue;
                }
            };

            // For virtio-blk: readable[0] = request header, readable[1..] = data (for write)
            //                  writable[0..-1] = data (for read), writable[-1] = status byte.
            // The handler receives: (readable_data, writable_data) and returns a status byte.

            // Collect readable data.
            let mut readable_data: Vec<u8> = Vec::new();
            for (addr, len) in &chain.readable {
                let mut buf = vec![0u8; *len as usize];
                if !read_slice_mem(mem, &mut buf, GuestAddress(*addr)) {
                    log::warn!("vqueue: read_slice OOB at 0x{addr:x} len={len} — dropping");
                    readable_data.clear();
                    break;
                }
                readable_data.extend_from_slice(&buf);
            }

            // Collect writable data (all but the last descriptor, which is the status byte).
            let mut writable_data: Vec<u8> = Vec::new();
            let status_addr: u64 = if !chain.writable.is_empty() {
                chain.writable.last().map(|(a, _)| *a).unwrap_or(0)
            } else {
                0
            };

            for (addr, len) in chain
                .writable
                .iter()
                .take(chain.writable.len().saturating_sub(1))
            {
                let mut buf = vec![0u8; *len as usize];
                if !read_slice_mem(mem, &mut buf, GuestAddress(*addr)) {
                    log::warn!(
                        "vqueue: read_slice OOB (writable) at 0x{addr:x} len={len} — dropping"
                    );
                    writable_data.clear();
                    break;
                }
                writable_data.extend_from_slice(&buf);
            }

            // Call the handler.
            let status_byte = handler(&readable_data, &mut writable_data);

            // Write the writable data back to guest memory.
            let mut offset = 0u64;
            for (addr, len) in chain
                .writable
                .iter()
                .take(chain.writable.len().saturating_sub(1))
            {
                let Some(desc_end) = checked_add_u64(offset, *len as u64, "writable data offset")
                else {
                    break;
                };
                let end = desc_end.min(writable_data.len() as u64);
                if offset < end
                    && !write_slice_mem(
                        mem,
                        dirty,
                        &writable_data[offset as usize..end as usize],
                        GuestAddress(*addr),
                    )
                {
                    log::warn!("vqueue: write_slice OOB at 0x{addr:x} — dropping");
                }
                offset = end;
            }

            // Write the status byte.
            if status_addr != 0
                && !write_obj_mem(mem, dirty, status_byte, GuestAddress(status_addr))
            {
                log::warn!("vqueue: write status OOB at 0x{status_addr:x}");
            }

            // Update the used ring. Layout: `{ flags: u16, idx: u16, ring[] }`,
            // so the ring entries start at base + 4 (after flags + idx).
            let used_elem = UsedElem {
                id: head_desc_idx as u32,
                len: chain.len,
            };
            let used_entry_addr = match self.used_entry_addr() {
                Some(addr) => addr,
                None => break,
            };
            let _ = write_obj_mem(mem, dirty, used_elem, used_entry_addr);
            self.last_used_idx = self.last_used_idx.wrapping_add(1);

            self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
            processed += 1;
        }

        // Publish the used ring index. The UsedRing struct lays out as
        // `{ flags: u16, idx: u16, ring[] }` so the idx field is at +2 from
        // the base. Writing to +0 (flags) was a long-standing bug that no
        // existing test caught because the in-VMM tests only count handler
        // invocations, not the published idx. A real Linux driver reads
        // used.idx and would never see new entries.
        if let Some(used_idx_addr) = self.used_idx_addr() {
            let _ = write_obj_mem(mem, dirty, self.last_used_idx, used_idx_addr);
        }

        processed
    }

    /// Get the last used index (for interrupt injection).
    pub fn used_idx(&self) -> u16 {
        self.last_used_idx
    }

    pub fn avail_idx(&self) -> u16 {
        self.last_avail_idx
    }

    /// Process all available chains, exposing raw descriptor lists to the
    /// handler instead of collecting them into a status-terminated byte
    /// buffer. Suited to virtio-net where:
    /// - TX queue: all-readable chains, the handler should drain them into
    ///   the host tap and return 0 as `used_len`.
    /// - RX queue: all-writable chains, the handler should write incoming
    ///   packet bytes into the chain and return the byte count.
    ///
    /// The handler receives `(readable_descs, writable_descs)` as guest-
    /// physical `(addr, len)` pairs and returns the number of bytes written
    /// into the chain (RX) or 0 (TX). This becomes `UsedElem.len`.
    ///
    /// If `handler` returns `None`, the chain is skipped: the avail-ring
    /// cursor does NOT advance, the used ring is NOT updated, and the next
    /// call retries the same chain. Use this on RX when no packet is
    /// available yet — the descriptor must stay in-flight for the next
    /// inbound frame.
    ///
    /// One call attempts at most one ring's worth (queue size) of chains.
    /// Only EVENT_IDX can leave work behind at that bound; a device that
    /// negotiates it uses [`Self::process_queue_descriptors_pass`] to learn
    /// that and come back.
    pub fn process_queue_descriptors<F>(&mut self, mem: &GuestMemoryMmap, handler: F) -> usize
    where
        F: FnMut(&[(u64, u32)], &[(u64, u32)]) -> Option<u32>,
    {
        self.process_queue_descriptors_dirty(mem, None, handler)
    }

    pub fn process_queue_descriptors_dirty<F>(
        &mut self,
        mem: &GuestMemoryMmap,
        dirty: Option<&SoftwareDirtyBitmap>,
        handler: F,
    ) -> usize
    where
        F: FnMut(&[(u64, u32)], &[(u64, u32)]) -> Option<u32>,
    {
        self.process_queue_descriptors_pass(mem, dirty, handler)
            .processed
    }

    /// [`Self::process_queue_descriptors_dirty`], also reporting whether the
    /// call stopped at its one-ring bound with chains still published
    /// (`budget_exhausted`). With EVENT_IDX the driver will not kick for
    /// those, so the caller must run the queue again.
    pub(crate) fn process_queue_descriptors_pass<F>(
        &mut self,
        mem: &GuestMemoryMmap,
        dirty: Option<&SoftwareDirtyBitmap>,
        mut handler: F,
    ) -> QueueProcessResult
    where
        F: FnMut(&[(u64, u32)], &[(u64, u32)]) -> Option<u32>,
    {
        self.process_queue_chains_inner(mem, dirty, false, None, |chain| {
            handler(chain.readable, chain.writable).map(|used| (used, 0))
        })
    }

    /// Let a device stream an oversized but otherwise valid request, or
    /// complete it with its own error status. Descriptor count, addresses and
    /// links are still validated, and payloads are never read by this method. Other queue
    /// entry points retain their strict size rejection. The handler returns
    /// (used bytes, serviced payload bytes); only block workers supply a budget.
    /// Without one, a call attempts at most one ring's worth of chains.
    pub(crate) fn process_queue_chains_dirty<F>(
        &mut self,
        mem: &GuestMemoryMmap,
        dirty: Option<&SoftwareDirtyBitmap>,
        budget: Option<QueueWorkBudget>,
        handler: F,
    ) -> QueueProcessResult
    where
        F: FnMut(Chain<'_>) -> Option<(u32, u64)>,
    {
        self.process_queue_chains_inner(mem, dirty, true, budget, handler)
    }

    fn process_queue_chains_inner<F>(
        &mut self,
        mem: &GuestMemoryMmap,
        dirty: Option<&SoftwareDirtyBitmap>,
        allow_over_limit: bool,
        budget: Option<QueueWorkBudget>,
        mut handler: F,
    ) -> QueueProcessResult
    where
        F: FnMut(Chain<'_>) -> Option<(u32, u64)>,
    {
        if !self.queue_is_usable(mem, "process_queue_descriptors") {
            return QueueProcessResult::default();
        }

        let avail_addr = GuestAddress(self.config.avail_ring_addr);
        let mut result = QueueProcessResult::default();
        let started = budget.map(|_| std::time::Instant::now());
        // Without a budget, one call attempts at most one ring's worth of
        // chains. Each pass is already at most a ring
        // (`avail_idx_is_plausible`), but the EVENT_IDX recheck below starts
        // another pass whenever the avail index moved: a guest refilling
        // from another vCPU, or the device's
        // own used-ring writes landing on a misplaced avail index, can keep
        // that going forever. A caller told `budget_exhausted` comes back
        // without waiting for a kick (avail_event no longer asks for one).
        let max_chains = budget.map_or(usize::from(self.config.size), |b| b.max_chains);
        let mut attempted = 0usize;
        let mut serviced_bytes = 0u64;
        loop {
            let avail: AvailRing = match read_obj_mem::<AvailRing>(mem, avail_addr) {
                Some(a) => a,
                None => return result,
            };
            if !self.avail_idx_is_plausible(avail.idx, "process_queue_descriptors") {
                return result;
            }
            let mut stopped = false;
            while self.last_avail_idx != avail.idx {
                if attempted > 0
                    && (attempted >= max_chains
                        || budget.is_some_and(|budget| {
                            serviced_bytes >= budget.max_bytes
                                || started.unwrap().elapsed() >= budget.max_duration
                        }))
                {
                    // Without a budget, report work left only if this call
                    // completed a chain: a run of nothing but malformed
                    // chains is not worth coming back for without a kick.
                    result.budget_exhausted = budget.is_some() || result.processed > 0;
                    stopped = true;
                    break;
                }
                // Malformed chains consume the same attempt budget as valid
                // ones, including across EVENT_IDX's outer recheck loop.
                attempted += 1;
                let avail_entry_addr = match self.avail_entry_addr() {
                    Some(addr) => addr,
                    None => {
                        stopped = true;
                        break;
                    }
                };
                let head_desc_idx: u16 = match read_obj_mem::<u16>(mem, avail_entry_addr) {
                    Some(v) => v,
                    None => {
                        stopped = true;
                        break;
                    }
                };

                let chain = match self.walk_descriptor_chain_with_limits(
                    mem,
                    head_desc_idx,
                    allow_over_limit,
                ) {
                    Some(chain) => chain,
                    None => {
                        self.reject_available_chain();
                        continue;
                    }
                };

                let (used_len, request_bytes) = match handler(Chain {
                    avail_idx: self.last_avail_idx,
                    readable: &chain.readable,
                    writable: &chain.writable,
                    over_limit: chain.over_limit,
                }) {
                    Some(n) => n,
                    None => {
                        // Leave the chain in flight; try again next call.
                        stopped = true;
                        break;
                    }
                };

                let used_elem = UsedElem {
                    id: head_desc_idx as u32,
                    len: used_len,
                };
                let used_entry_addr = match self.used_entry_addr() {
                    Some(addr) => addr,
                    None => {
                        stopped = true;
                        break;
                    }
                };
                let _ = write_obj_mem(mem, dirty, used_elem, used_entry_addr);
                self.last_used_idx = self.last_used_idx.wrapping_add(1);
                self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
                result.processed += 1;
                serviced_bytes = serviced_bytes.saturating_add(request_bytes);
            }

            // Publish the used ring index at +2 (after the flags field).
            if let Some(used_idx_addr) = self.used_idx_addr() {
                let _ = write_obj_mem(mem, dirty, self.last_used_idx, used_idx_addr);
            }
            if !self.event_idx {
                return result;
            }
            // Ask for a kick when the driver publishes past what we consumed.
            if let Some(addr) = self.avail_event_addr() {
                let _ = write_obj_mem(mem, dirty, self.last_avail_idx, addr);
            }
            if stopped {
                return result;
            }
            // A buffer published between reading the avail index and writing
            // avail_event did not kick us; look again after a full barrier.
            std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
            #[cfg(test)]
            if let Some(hook) = self.on_recheck.as_mut() {
                hook();
            }
            let avail_idx = checked_guest_addr(self.config.avail_ring_addr, 2, "avail idx address")
                .and_then(|addr| read_obj_mem::<u16>(mem, addr));
            match avail_idx {
                Some(idx) if idx != self.last_avail_idx => continue,
                _ => return result,
            }
        }
    }

    /// The device-writable chains at the front of the avail ring, without
    /// using them, walking newly published entries until they hold `want`
    /// bytes or the ring has no more. Used for receive buffers a frame may
    /// span (VIRTIO_NET_F_MRG_RXBUF). A malformed chain at the front is
    /// skipped as [`Self::process_queue_descriptors`] skips it; one behind
    /// a good chain ends the walk until it reaches the front.
    pub fn peek_writable(&mut self, mem: &GuestMemoryMmap, want: usize) -> &[PeekedChain] {
        if !self.queue_is_usable(mem, "peek_writable") {
            self.peeked.clear();
            return self.peeked.make_contiguous();
        }
        let mut have: usize = self.peeked.iter().map(|chain| chain.capacity).sum();
        let avail_idx = checked_guest_addr(self.config.avail_ring_addr, 2, "avail idx address")
            .and_then(|addr| read_obj_mem::<u16>(mem, addr));
        self.peek_read_avail = avail_idx;
        if let Some(avail_idx) = avail_idx {
            // A driver never has more than a ring's worth outstanding.
            while have < want
                && (self.peeked.len() as u16)
                    < avail_idx
                        .wrapping_sub(self.last_avail_idx)
                        .min(self.config.size)
            {
                let position = self.last_avail_idx.wrapping_add(self.peeked.len() as u16);
                let slot = (position % self.config.size) as u64;
                let Some(head) = checked_add_u64(4, slot * 2, "avail ring entry offset")
                    .and_then(|off| {
                        checked_guest_addr(self.config.avail_ring_addr, off, "avail entry")
                    })
                    .and_then(|addr| read_obj_mem::<u16>(mem, addr))
                else {
                    break;
                };
                let chain = self
                    .walk_descriptor_chain(mem, head)
                    .filter(|chain| chain.readable.is_empty() && !chain.writable.is_empty());
                match chain {
                    Some(chain) => {
                        let capacity = chain.writable.iter().map(|&(_, len)| len as usize).sum();
                        have += capacity;
                        self.peeked.push_back(PeekedChain {
                            head,
                            buffers: chain.writable,
                            capacity,
                        });
                    }
                    None if self.peeked.is_empty() => {
                        log::warn!("vqueue: skipping a malformed receive chain");
                        self.reject_available_chain();
                    }
                    None => break,
                }
            }
        }
        self.peeked.make_contiguous()
    }

    /// Use the first `lens.len()` peeked chains, in order, the i-th with
    /// `lens[i]` bytes written. The used index is published by
    /// [`Self::publish_used`].
    pub fn use_peeked(
        &mut self,
        mem: &GuestMemoryMmap,
        dirty: Option<&SoftwareDirtyBitmap>,
        lens: &[u32],
    ) {
        for &len in lens {
            let Some(chain) = self.peeked.pop_front() else {
                return;
            };
            if let Some(addr) = self.used_entry_addr() {
                let used = UsedElem {
                    id: chain.head as u32,
                    len,
                };
                let _ = write_obj_mem(mem, dirty, used, addr);
            }
            self.last_used_idx = self.last_used_idx.wrapping_add(1);
            self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
        }
    }

    /// Publish the used index after [`Self::use_peeked`]. With EVENT_IDX,
    /// ask the driver to kick only for buffers beyond those already seen,
    /// and return whether some were published before that request landed
    /// (the driver will not kick for those, so look again).
    pub fn publish_used(
        &mut self,
        mem: &GuestMemoryMmap,
        dirty: Option<&SoftwareDirtyBitmap>,
    ) -> bool {
        // Nothing is written to a queue that is not usable (overlapping
        // areas, rings outside RAM): peeking found nothing there either.
        if !self.queue_is_usable(mem, "publish_used") {
            return false;
        }
        if let Some(addr) = self.used_idx_addr() {
            let _ = write_obj_mem(mem, dirty, self.last_used_idx, addr);
        }
        if !self.event_idx {
            return false;
        }
        let seen = self.last_avail_idx.wrapping_add(self.peeked.len() as u16);
        if let Some(addr) = self.avail_event_addr() {
            let _ = write_obj_mem(mem, dirty, seen, addr);
        }
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        checked_guest_addr(self.config.avail_ring_addr, 2, "avail idx address")
            .and_then(|addr| read_obj_mem::<u16>(mem, addr))
            // Look again only for entries published after the last peek read
            // the index. Entries it already walked and could not use (a
            // malformed chain, or a ring holding too little) are not news, and
            // retrying them would spin until the driver publishes again.
            .is_some_and(|idx| idx != seen && Some(idx) != self.peek_read_avail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_config_default() {
        let c = QueueConfig::default();
        assert!(!c.ready);
        assert_eq!(c.size, 0);
    }

    /// A queue of `size` single-descriptor chains at fixed addresses, with
    /// `published` of them in the avail ring.
    fn event_idx_queue(size: u16, published: u16) -> (GuestMemoryMmap, VirtQueueProcessor) {
        const DESC: u64 = 0x1_0000;
        const AVAIL: u64 = 0x2_0000;
        const USED: u64 = 0x3_0000;
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1024 * 1024)]).unwrap();
        for i in 0..size {
            mem.write_obj(
                Descriptor {
                    addr: 0x4_0000 + i as u64 * 0x100,
                    len: 16,
                    flags: 0,
                    next: 0,
                },
                GuestAddress(DESC + i as u64 * 16),
            )
            .unwrap();
            mem.write_obj(i, GuestAddress(AVAIL + 4 + i as u64 * 2))
                .unwrap();
        }
        mem.write_obj(
            AvailRing {
                flags: 0,
                idx: published,
            },
            GuestAddress(AVAIL),
        )
        .unwrap();
        let mut processor = VirtQueueProcessor::new(QueueConfig {
            size,
            desc_table_addr: DESC,
            avail_ring_addr: AVAIL,
            used_ring_addr: USED,
            ready: true,
        });
        processor.set_event_idx(true);
        (mem, processor)
    }

    #[test]
    fn block_budget_yields_under_continuous_event_idx_refill() {
        let (mem, mut processor) = event_idx_queue(8, 1);
        let dirty = SoftwareDirtyBitmap::new();
        let budget = QueueWorkBudget {
            max_chains: 32,
            max_bytes: u64::MAX,
            max_duration: std::time::Duration::from_secs(60),
        };
        let mut published = 1u16;
        // Each completion publishes another chain before the EVENT_IDX
        // recheck; the queue can never become empty and no new kick is sent.
        let progress =
            processor.process_queue_chains_dirty(&mem, Some(&dirty), Some(budget), |_| {
                published += 1;
                mem.write_obj(published, GuestAddress(0x2_0000 + 2))
                    .unwrap();
                Some((7, 512))
            });
        assert_eq!(progress.processed, 32);
        assert!(progress.budget_exhausted);
        assert_eq!(processor.avail_idx(), 32);
        assert_eq!(processor.used_idx(), 32);
        assert_eq!(mem.read_obj::<u16>(GuestAddress(0x3_0000 + 2)).unwrap(), 32);
        assert_eq!(
            mem.read_obj::<u16>(GuestAddress(0x3_0000 + 4 + 8 * 8))
                .unwrap(),
            32
        );
        assert!(dirty.snapshot().dirty_pfns().contains(&(0x3_0000 / 4096)));
        assert!(processor.needs_notification(&mem, 0));
        // Retry without any guest publication/kick consumes the last request.
        let last =
            processor.process_queue_chains_dirty(&mem, None, Some(budget), |_| Some((7, 512)));
        assert_eq!(last.processed, 1);
        assert!(!last.budget_exhausted);
        assert_eq!(processor.used_idx(), 33);
    }

    #[test]
    fn block_budget_counts_malformed_chains_across_event_idx_refills() {
        let (mem, mut processor) = event_idx_queue(8, 2);
        for slot in 0..8u64 {
            // Alternate one valid head with one out-of-range head.
            mem.write_obj(
                if slot % 2 == 0 { 0u16 } else { u16::MAX },
                GuestAddress(0x2_0000 + 4 + slot * 2),
            )
            .unwrap();
        }
        let mut published = 2u16;
        let progress = processor.process_queue_chains_dirty(
            &mem,
            None,
            Some(QueueWorkBudget {
                max_chains: 8,
                max_bytes: u64::MAX,
                max_duration: std::time::Duration::from_secs(60),
            }),
            |_| {
                published += 2;
                mem.write_obj(published, GuestAddress(0x2_0000 + 2))
                    .unwrap();
                Some((0, 0))
            },
        );
        assert!(progress.budget_exhausted);
        assert_eq!(progress.processed, 4);
        assert_eq!(processor.avail_idx(), 8);
        assert_eq!(processor.used_idx(), 4);
        assert_eq!(
            mem.read_obj::<u16>(GuestAddress(0x3_0000 + 4 + 8 * 8))
                .unwrap(),
            8
        );
    }

    #[test]
    fn block_byte_and_time_budgets_allow_one_request_but_not_a_second() {
        for event_idx in [false, true] {
            for max_duration in [
                std::time::Duration::ZERO,
                std::time::Duration::from_secs(60),
            ] {
                let (mem, mut processor) = event_idx_queue(8, 3);
                processor.set_event_idx(event_idx);
                let progress = processor.process_queue_chains_dirty(
                    &mem,
                    None,
                    Some(QueueWorkBudget {
                        max_chains: 32,
                        max_bytes: if max_duration.is_zero() {
                            u64::MAX
                        } else {
                            512
                        },
                        max_duration,
                    }),
                    |_| Some((0, 1024)),
                );
                assert_eq!(progress.processed, 1);
                assert!(progress.budget_exhausted);
                assert_eq!(processor.avail_idx(), 1);
                assert_eq!(mem.read_obj::<u16>(GuestAddress(0x3_0000 + 2)).unwrap(), 1);
            }
        }
    }

    #[test]
    fn block_handler_deferral_does_not_request_immediate_rescheduling() {
        let (mem, mut processor) = event_idx_queue(8, 2);
        let progress = processor.process_queue_chains_dirty(
            &mem,
            None,
            Some(QueueWorkBudget {
                max_chains: 32,
                max_bytes: 512,
                max_duration: std::time::Duration::from_secs(60),
            }),
            |_| None,
        );
        assert_eq!(progress.processed, 0);
        assert!(!progress.budget_exhausted);
        assert_eq!(processor.avail_idx(), 0);
        assert_eq!(processor.used_idx(), 0);
    }

    /// Handler calls allowed before a test stops a runaway call itself, so a
    /// regression fails instead of hanging. More than the whole u16 index
    /// space: reaching it means the call walked the ring without bound.
    const RUNAWAY: usize = 1 << 17;

    /// Run both unbudgeted entry points (net, vsock, rng, balloon and mem use
    /// the first; blk's direct MMIO fallback the second) on a fresh copy of
    /// the queue `setup` builds. Returns (handler calls, processed, result).
    fn unbudgeted_runs(
        setup: impl Fn() -> (GuestMemoryMmap, VirtQueueProcessor),
    ) -> Vec<(usize, usize, VirtQueueProcessor)> {
        let mut runs = Vec::new();
        {
            let (mem, mut processor) = setup();
            let mut calls = 0usize;
            let processed = processor.process_queue_descriptors(&mem, |_, _| {
                calls += 1;
                (calls <= RUNAWAY).then_some(0)
            });
            runs.push((calls, processed, processor));
        }
        {
            let (mem, mut processor) = setup();
            let mut calls = 0usize;
            let progress = processor.process_queue_chains_dirty(&mem, None, None, |_| {
                calls += 1;
                (calls <= RUNAWAY).then_some((0, 0))
            });
            runs.push((calls, progress.processed, processor));
        }
        runs
    }

    /// Queue areas that overlap are rejected before any chain is touched.
    /// The first layout is the loop of the kind the robustness properties
    /// reported (#212): the used ring over the avail ring, EVENT_IDX on and
    /// one rejected chain, so publishing the used index rewrote the avail
    /// index one behind the device (65,535 "new" chains) after every pass.
    /// The second is restored indices whose completions re-publish the same
    /// chains forever. Either kept a call, or a worker kicking itself, busy
    /// with no driver publishing anything.
    #[test]
    fn overlapping_queue_areas_are_rejected() {
        const DESC: u64 = 0x1_0000;
        const AVAIL: u64 = 0x2_0000;
        type Layout = fn(&GuestMemoryMmap, &mut VirtQueueProcessor);
        let layouts: [(&str, Layout); 5] = [
            ("used ring on the avail ring", |mem, p| {
                mem.write_obj(u16::MAX, GuestAddress(AVAIL + 4)).unwrap();
                mem.write_obj(1u16, GuestAddress(AVAIL + 6)).unwrap();
                p.config.used_ring_addr = AVAIL;
            }),
            ("restored indices, used ring on the avail ring", |_, p| {
                p.config.used_ring_addr = AVAIL;
                p.last_used_idx = 4;
            }),
            ("used ring inside the descriptor table", |_, p| {
                p.config.used_ring_addr = DESC + 8;
            }),
            ("avail ring over the last descriptor byte", |_, p| {
                p.config.avail_ring_addr = DESC + 16 * 8 - 1;
            }),
            ("used ring on avail's used_event", |_, p| {
                p.config.used_ring_addr = AVAIL + 4 + 2 * 8 + 1;
            }),
        ];
        for (name, layout) in layouts {
            let setup = || {
                let (mem, mut processor) = event_idx_queue(8, 2);
                layout(&mem, &mut processor);
                (mem, processor)
            };
            for (calls, processed, processor) in unbudgeted_runs(setup) {
                assert_eq!(calls, 0, "{name}");
                assert_eq!(processed, 0, "{name}");
                assert_eq!(processor.avail_idx(), 0, "{name}");
            }
            let (mem, mut processor) = setup();
            let progress = processor.process_queue_chains_dirty(&mem, None, None, |_| Some((0, 0)));
            assert!(
                !progress.budget_exhausted,
                "{name}: no work to come back for"
            );
            assert!(
                processor.peek_writable(&mem, usize::MAX).is_empty(),
                "{name}"
            );
        }
    }

    /// Drivers place the three areas back to back; touching is not
    /// overlapping, with or without the EVENT_IDX fields, at every size.
    #[test]
    fn back_to_back_queue_areas_are_accepted() {
        const DESC: u64 = 0x1_0000;
        const BUF: u64 = 0x8_0000;
        for size in [1u16, 8, 256, 1024] {
            for event_idx in [false, true] {
                let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1024 * 1024)]).unwrap();
                let n = u64::from(size);
                let avail = DESC + 16 * n;
                let used = avail + 4 + 2 * n + if event_idx { 2 } else { 0 };
                mem.write_obj(
                    Descriptor {
                        addr: BUF,
                        len: 16,
                        flags: 0,
                        next: 0,
                    },
                    GuestAddress(DESC),
                )
                .unwrap();
                mem.write_obj(0u16, GuestAddress(avail + 4)).unwrap();
                mem.write_obj(AvailRing { flags: 0, idx: 1 }, GuestAddress(avail))
                    .unwrap();
                let mut processor = VirtQueueProcessor::new(QueueConfig {
                    size,
                    desc_table_addr: DESC,
                    avail_ring_addr: avail,
                    used_ring_addr: used,
                    ready: true,
                });
                processor.set_event_idx(event_idx);
                let processed = processor.process_queue_descriptors(&mem, |_, _| Some(0));
                assert_eq!(processed, 1, "size {size}, event_idx {event_idx}");
                assert_eq!(mem.read_obj::<u16>(GuestAddress(used + 2)).unwrap(), 1);
            }
        }
    }

    /// A chain whose device-writable buffer lies on any queue area is
    /// rejected (filling it would rewrite the rings); the next chain is
    /// served. Buffers the device only reads may lie anywhere in RAM.
    #[test]
    fn device_writable_buffers_on_the_queue_are_rejected() {
        const DESC: u64 = 0x1_0000;
        const AVAIL: u64 = 0x2_0000;
        const USED: u64 = 0x3_0000;
        let cases = [
            // (buffer, len, flags, EVENT_IDX, chains served)
            (AVAIL, 4, desc_flags::WRITE, true, 1),
            (USED + 4, 8, desc_flags::WRITE, true, 1),
            (DESC + 16 * 7, 16, desc_flags::WRITE, true, 1),
            (DESC + 16 * 8 - 1, 1, desc_flags::WRITE, true, 1),
            // avail_event belongs to the used ring only with EVENT_IDX.
            (USED + 4 + 8 * 8, 2, desc_flags::WRITE, true, 1),
            (USED + 4 + 8 * 8, 2, desc_flags::WRITE, false, 2),
            (AVAIL, 4, 0, true, 2),
            (AVAIL - 4, 4, desc_flags::WRITE, true, 2),
        ];
        for (addr, len, flags, event_idx, served) in cases {
            let (mem, mut processor) = event_idx_queue(8, 2);
            processor.set_event_idx(event_idx);
            mem.write_obj(
                Descriptor {
                    addr,
                    len,
                    flags,
                    next: 0,
                },
                GuestAddress(DESC),
            )
            .unwrap();
            let mut calls = 0;
            processor.process_queue_descriptors(&mem, |_, _| {
                calls += 1;
                Some(0)
            });
            assert_eq!(calls, served, "buffer {addr:#x}+{len} flags {flags}");
            assert_eq!(processor.avail_idx(), 2);
        }
    }

    /// A call that reaches its one-ring bound having completed nothing
    /// (only malformed chains, here with the driver publishing another in
    /// the EVENT_IDX recheck window) does not report work left, so a worker
    /// does not reschedule itself for it; the next kick looks again.
    #[test]
    fn a_bound_reached_with_no_completed_chain_reports_no_work_left() {
        let (mem, mut processor) = event_idx_queue(8, 8);
        for slot in 0..8u64 {
            mem.write_obj(u16::MAX, GuestAddress(0x2_0000 + 4 + slot * 2))
                .unwrap();
        }
        let guest = mem.clone();
        let mut published = false;
        processor.on_recheck = Some(Box::new(move || {
            if !std::mem::replace(&mut published, true) {
                guest.write_obj(9u16, GuestAddress(0x2_0000 + 2)).unwrap();
            }
        }));
        let progress = processor.process_queue_chains_dirty(&mem, None, None, |_| Some((0, 0)));
        assert_eq!(progress.processed, 0);
        assert!(!progress.budget_exhausted);
        assert_eq!(processor.avail_idx(), 8);
    }

    /// A guest that keeps publishing while the device works (another vCPU
    /// refilling under EVENT_IDX) gets one ring's worth per unbudgeted call,
    /// is told work remains, and the next call continues with no new kick.
    #[test]
    fn continuous_refill_yields_after_one_ring_and_resumes() {
        let (mem, mut processor) = event_idx_queue(8, 1);
        let mut published = 1u16;
        let progress = processor.process_queue_chains_dirty(&mem, None, None, |_| {
            // The guest stops after 32 more, so an unbounded call ends too.
            if published < 33 {
                published += 1;
                mem.write_obj(published, GuestAddress(0x2_0000 + 2))
                    .unwrap();
            }
            Some((0, 0))
        });
        assert_eq!(progress.processed, 8);
        assert!(progress.budget_exhausted);
        assert_eq!(mem.read_obj::<u16>(GuestAddress(0x3_0000 + 2)).unwrap(), 8);
        let rest = processor.process_queue_chains_dirty(&mem, None, None, |_| Some((0, 0)));
        assert_eq!(rest.processed, 1);
        assert!(!rest.budget_exhausted);
        assert_eq!(processor.avail_idx(), 9);
    }

    /// A ring holds at most `size` entries, so an avail index more than
    /// `size` past the device's position (or behind it) cannot come from a
    /// driver: no chain is consumed. Exactly `size` ahead is a full ring.
    #[test]
    fn avail_index_more_than_a_ring_ahead_is_rejected() {
        for event_idx in [false, true] {
            for (published, expected) in [(8u16, 8usize), (9, 0), (u16::MAX, 0), (0x8000, 0)] {
                let setup = || {
                    let (mem, mut processor) = event_idx_queue(8, published);
                    processor.set_event_idx(event_idx);
                    (mem, processor)
                };
                for (calls, processed, processor) in unbudgeted_runs(setup) {
                    assert_eq!(calls, expected, "avail idx {published}");
                    assert_eq!(processed, expected);
                    assert_eq!(processor.avail_idx(), expected as u16);
                }
                let (mem, mut processor) = setup();
                let mut calls = 0usize;
                processor.process_queue(&mem, |_, _| {
                    calls += 1;
                    0
                });
                assert_eq!(
                    calls, expected,
                    "copying entry point, avail idx {published}"
                );
                assert_eq!(processor.avail_idx(), expected as u16);
            }
        }
    }

    /// [`event_idx_queue`] with device-writable 16-byte buffers, as a
    /// receive queue posts them.
    fn receive_queue(size: u16, published: u16) -> (GuestMemoryMmap, VirtQueueProcessor) {
        let (mem, processor) = event_idx_queue(size, published);
        for i in 0..size as u64 {
            mem.write_obj(desc_flags::WRITE, GuestAddress(0x1_0000 + i * 16 + 12))
                .unwrap();
        }
        (mem, processor)
    }

    fn used_entry(mem: &GuestMemoryMmap, slot: u64) -> UsedElem {
        mem.read_obj(GuestAddress(0x3_0000 + 4 + slot * 8)).unwrap()
    }

    #[test]
    fn peeking_leaves_chains_available_until_they_are_used() {
        let (mem, mut processor) = receive_queue(8, 3);
        let first = processor.peek_writable(&mem, 1).to_vec();
        assert_eq!(first.len(), 1, "one 16-byte chain covers 1 byte");
        assert_eq!((first[0].head, first[0].capacity), (0, 16));
        assert_eq!(
            processor.peek_writable(&mem, 40).len(),
            3,
            "all three cover 40"
        );
        assert_eq!(
            processor.peek_writable(&mem, 1000).len(),
            3,
            "no more published"
        );
        assert_eq!(processor.avail_idx(), 0, "nothing consumed by peeking");

        processor.use_peeked(&mem, None, &[16, 4]);
        assert!(!processor.publish_used(&mem, None));
        let used_idx: u16 = mem.read_obj(GuestAddress(0x3_0000 + 2)).unwrap();
        assert_eq!(used_idx, 2);
        assert_eq!((used_entry(&mem, 0).id, used_entry(&mem, 0).len), (0, 16));
        assert_eq!((used_entry(&mem, 1).id, used_entry(&mem, 1).len), (1, 4));
        assert_eq!(processor.avail_idx(), 2);
        // The third stays peeked: the driver is asked to kick only past it.
        assert_eq!(processor.peek_writable(&mem, 1)[0].head, 2);
        let avail_event: u16 = mem.read_obj(GuestAddress(0x3_0000 + 4 + 8 * 8)).unwrap();
        assert_eq!(avail_event, 3);
    }

    #[test]
    fn publishing_reports_buffers_posted_before_the_kick_request() {
        let (mem, mut processor) = receive_queue(8, 2);
        assert_eq!(processor.peek_writable(&mem, 1000).len(), 2);
        assert!(!processor.publish_used(&mem, None), "nothing new");
        // Published after the device looked but before avail_event = 2 was
        // visible: the driver will not kick for it.
        mem.write_obj(AvailRing { flags: 0, idx: 3 }, GuestAddress(0x2_0000))
            .unwrap();
        assert!(processor.publish_used(&mem, None), "look again");
        assert_eq!(processor.peek_writable(&mem, 1000).len(), 3);
    }

    #[test]
    fn a_malformed_receive_chain_is_skipped_only_at_the_front() {
        let (mem, mut processor) = receive_queue(8, 3);
        // Chain 1 is device-readable: not a receive buffer.
        mem.write_obj(0u16, GuestAddress(0x1_0000 + 16 + 12))
            .unwrap();
        let heads: Vec<u16> = processor
            .peek_writable(&mem, 1000)
            .iter()
            .map(|chain| chain.head)
            .collect();
        assert_eq!(heads, [0], "the walk stops behind a good chain");
        processor.use_peeked(&mem, None, &[16]);
        let heads: Vec<u16> = processor
            .peek_writable(&mem, 1000)
            .iter()
            .map(|chain| chain.head)
            .collect();
        assert_eq!(heads, [2], "at the front it is skipped");
        assert_eq!(processor.avail_idx(), 2);
    }

    #[test]
    fn moving_the_rings_forgets_peeked_chains() {
        let (mem, mut processor) = receive_queue(8, 2);
        assert_eq!(processor.peek_writable(&mem, 1000).len(), 2);
        processor.update_config(QueueConfig {
            size: 8,
            desc_table_addr: 0x1_0000,
            avail_ring_addr: 0x2_0000,
            used_ring_addr: 0x3_0000,
            ready: true,
        });
        assert_eq!(processor.peeked.len(), 2, "same rings keep the walk");
        processor.update_config(QueueConfig {
            size: 8,
            desc_table_addr: 0x1_0000,
            avail_ring_addr: 0x2_0000,
            used_ring_addr: 0x3_8000,
            ready: true,
        });
        assert!(processor.peeked.is_empty());
    }

    #[test]
    fn event_idx_publishes_avail_event_and_catches_late_buffers() {
        let (mem, mut processor) = event_idx_queue(8, 2);
        // While the first chain is handled the driver publishes a third one;
        // the pass must not end without it, since the driver will not kick.
        let mut handled = 0;
        let processed = processor.process_queue_descriptors_dirty(&mem, None, |_, _| {
            handled += 1;
            if handled == 1 {
                mem.write_obj(AvailRing { flags: 0, idx: 3 }, GuestAddress(0x2_0000))
                    .unwrap();
            }
            Some(0)
        });
        assert_eq!(processed, 3);
        let avail_event: u16 = mem.read_obj(GuestAddress(0x3_0000 + 4 + 8 * 8)).unwrap();
        assert_eq!(avail_event, 3, "kick me when you publish past 3");
        let used_idx: u16 = mem.read_obj(GuestAddress(0x3_0000 + 2)).unwrap();
        assert_eq!(used_idx, 3);
    }

    #[test]
    fn event_idx_notifies_only_when_used_event_is_passed() {
        let (mem, mut processor) = event_idx_queue(8, 4);
        // used_event sits after the avail ring entries.
        mem.write_obj(1u16, GuestAddress(0x2_0000 + 4 + 8 * 2))
            .unwrap();
        let old = processor.last_used_idx();
        processor.process_queue_descriptors_dirty(&mem, None, |_, _| Some(0));
        assert!(
            processor.needs_notification(&mem, old),
            "used 0..4 passed used_event 1"
        );
        let old = processor.last_used_idx();
        assert!(!processor.needs_notification(&mem, old), "nothing new");
        // Without EVENT_IDX every new used entry notifies.
        processor.set_event_idx(false);
        assert!(processor.needs_notification(&mem, old));
        // A driver asking for an interrupt further ahead gets none yet.
        let (mem, mut processor) = event_idx_queue(8, 2);
        mem.write_obj(5u16, GuestAddress(0x2_0000 + 4 + 8 * 2))
            .unwrap();
        processor.process_queue_descriptors_dirty(&mem, None, |_, _| Some(0));
        assert!(!processor.needs_notification(&mem, 0));
    }

    #[test]
    fn without_event_idx_nothing_is_written_after_the_used_ring() {
        let (mem, mut processor) = event_idx_queue(8, 2);
        processor.set_event_idx(false);
        mem.write_obj(0xbeefu16, GuestAddress(0x3_0000 + 4 + 8 * 8))
            .unwrap();
        processor.process_queue_descriptors_dirty(&mem, None, |_, _| Some(0));
        let after: u16 = mem.read_obj(GuestAddress(0x3_0000 + 4 + 8 * 8)).unwrap();
        assert_eq!(after, 0xbeef);
    }

    #[test]
    fn processor_starts_with_zero_indices() {
        let p = VirtQueueProcessor::new(QueueConfig {
            size: 64,
            desc_table_addr: 0x100000,
            avail_ring_addr: 0x200000,
            used_ring_addr: 0x300000,
            ready: true,
        });
        assert_eq!(p.last_avail_idx, 0);
        assert_eq!(p.last_used_idx, 0);
    }

    #[test]
    fn process_queue_returns_zero_when_not_ready() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1024 * 1024)]).unwrap();
        let mut p = VirtQueueProcessor::new(QueueConfig::default());
        let count = p.process_queue(&mem, |_, _| 0);
        assert_eq!(count, 0);
    }

    #[test]
    fn invalid_queue_size_is_rejected_before_use() {
        let (mem, desc_table, avail, used) = setup_queue_env();
        let desc = Descriptor {
            addr: 0x1000,
            len: 1,
            flags: 0,
            next: 0,
        };
        let _ = mem.write_obj(desc, GuestAddress(desc_table));

        let mut p = VirtQueueProcessor::new(QueueConfig {
            size: 3,
            desc_table_addr: desc_table,
            avail_ring_addr: avail,
            used_ring_addr: used,
            ready: true,
        });

        let count = p.process_queue(&mem, |_, _| {
            panic!("non-power-of-two queue size must be rejected");
        });
        assert_eq!(count, 0);
        assert_eq!(p.avail_idx(), 0);
        assert_eq!(p.used_idx(), 0);
    }

    #[test]
    fn used_idx_tracks_processed() {
        let p = VirtQueueProcessor::new(QueueConfig {
            size: 64,
            desc_table_addr: 0,
            avail_ring_addr: 0,
            used_ring_addr: 0,
            ready: true,
        });
        assert_eq!(p.used_idx(), 0);
    }

    // --- Security tests for descriptor bounds and length caps ---

    /// Helper: set up a 1 MiB guest memory region with a valid avail ring
    /// pointing at a descriptor table. Returns (mem, desc_table_addr, avail_addr, used_addr).
    fn setup_queue_env() -> (GuestMemoryMmap, u64, u64, u64) {
        let mem_size = 1024 * 1024;
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), mem_size)]).unwrap();
        let desc_table_addr: u64 = 0x10000;
        let avail_ring_addr: u64 = 0x20000;
        let used_ring_addr: u64 = 0x30000;

        // Write avail ring header: flags=0, idx=1 (one entry available).
        let avail = AvailRing { flags: 0, idx: 1 };
        let _ = mem.write_obj(avail, GuestAddress(avail_ring_addr));
        // Write avail ring entry [0] = descriptor index 0.
        let _ = mem.write_obj(0u16, GuestAddress(avail_ring_addr + 4));

        (mem, desc_table_addr, avail_ring_addr, used_ring_addr)
    }

    #[test]
    fn process_queue_dirty_marks_host_written_pages() {
        let (mem, desc_table, avail, used) = setup_queue_env();
        let data_addr = 0x0ff0;
        let status_addr = 0x4000;
        let desc0 = Descriptor {
            addr: data_addr,
            len: 32,
            flags: desc_flags::WRITE | desc_flags::NEXT,
            next: 1,
        };
        let desc1 = Descriptor {
            addr: status_addr,
            len: 1,
            flags: desc_flags::WRITE,
            next: 0,
        };
        let _ = mem.write_obj(desc0, GuestAddress(desc_table));
        let _ = mem.write_obj(desc1, GuestAddress(desc_table + 16));

        let dirty = SoftwareDirtyBitmap::new();
        let mut p = VirtQueueProcessor::new(QueueConfig {
            size: 8,
            desc_table_addr: desc_table,
            avail_ring_addr: avail,
            used_ring_addr: used,
            ready: true,
        });
        let count = p.process_queue_dirty(&mem, Some(&dirty), |_readable, writable| {
            writable.fill(0x5a);
            0
        });

        assert_eq!(count, 1);
        let dirty = dirty.drain();
        assert!(dirty.contains(data_addr));
        assert!(dirty.contains(data_addr + 31));
        assert!(dirty.contains(status_addr));
        assert!(dirty.contains(used + 4));
        assert!(dirty.contains(used + 2));
    }

    #[test]
    fn process_queue_dirty_records_high_ram_by_packed_offset() {
        use vmm_memory_backend::backend::{GuestMemory, MMIO_GAP_END, MMIO_GAP_START};

        let guest = GuestMemory::new(MMIO_GAP_START + 2 * 4096).unwrap();
        let mem = &*guest.inner;
        let (desc_table, avail, used) = (0x10000, 0x20000, 0x30000);
        let _ = mem.write_obj(AvailRing { flags: 0, idx: 1 }, GuestAddress(avail));
        let _ = mem.write_obj(0u16, GuestAddress(avail + 4));
        let desc0 = Descriptor {
            addr: MMIO_GAP_END,
            len: 32,
            flags: desc_flags::WRITE | desc_flags::NEXT,
            next: 1,
        };
        let desc1 = Descriptor {
            addr: 0x4000,
            len: 1,
            flags: desc_flags::WRITE,
            next: 0,
        };
        let _ = mem.write_obj(desc0, GuestAddress(desc_table));
        let _ = mem.write_obj(desc1, GuestAddress(desc_table + 16));

        let dirty = guest.host_dirty_tracker();
        let mut p = VirtQueueProcessor::new(QueueConfig {
            size: 8,
            desc_table_addr: desc_table,
            avail_ring_addr: avail,
            used_ring_addr: used,
            ready: true,
        });
        let count = p.process_queue_dirty(mem, Some(&dirty), |_readable, writable| {
            writable.fill(0x5a);
            0
        });

        assert_eq!(count, 1);
        let dirty = guest.drain_host_dirty();
        assert!(dirty.contains(MMIO_GAP_START));
        assert!(!dirty.contains(MMIO_GAP_END));
        assert!(dirty.contains(0x4000));
    }

    #[test]
    fn oob_desc_addr_is_rejected() {
        // A descriptor with addr pointing outside guest memory must not cause a
        // host OOB access. The bounds-checked helpers should return false/None
        // and the request is dropped.
        let (mem, desc_table, avail, used) = setup_queue_env();

        // Descriptor: addr = 0xDEAD_BEEF (way past the 1 MiB region), len=512, WRITE flag.
        let desc = Descriptor {
            addr: 0xDEAD_BEEF,
            len: 512,
            flags: desc_flags::WRITE,
            next: 0,
        };
        let _ = mem.write_obj(desc, GuestAddress(desc_table));

        let mut p = VirtQueueProcessor::new(QueueConfig {
            size: 8,
            desc_table_addr: desc_table,
            avail_ring_addr: avail,
            used_ring_addr: used,
            ready: true,
        });

        let count = p.process_queue(&mem, |_readable, _writable| {
            panic!("malformed descriptor must be rejected before handler");
        });
        assert_eq!(count, 0);
        assert_eq!(p.avail_idx(), 1);
        assert_eq!(p.used_idx(), 0);
    }

    #[test]
    fn oversized_desc_len_is_rejected() {
        // A descriptor with len > MAX_DESC_LEN must be rejected.
        let (mem, desc_table, avail, used) = setup_queue_env();

        let desc = Descriptor {
            addr: 0x1000,
            len: MAX_DESC_LEN + 1, // just over the cap
            flags: 0,              // readable
            next: 0,
        };
        let _ = mem.write_obj(desc, GuestAddress(desc_table));

        let mut p = VirtQueueProcessor::new(QueueConfig {
            size: 8,
            desc_table_addr: desc_table,
            avail_ring_addr: avail,
            used_ring_addr: used,
            ready: true,
        });

        let count = p.process_queue(&mem, |_, _| {
            panic!("oversized descriptor must be rejected before handler");
        });
        assert_eq!(count, 0);
        assert_eq!(p.avail_idx(), 1);
        assert_eq!(p.used_idx(), 0);
    }

    #[test]
    fn oversized_error_completion_still_rejects_invalid_chains() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 4 * 1024 * 1024)]).unwrap();
        let config = QueueConfig {
            size: 8,
            desc_table_addr: 0x1000,
            avail_ring_addr: 0x2000,
            used_ring_addr: 0x3000,
            ready: true,
        };
        mem.write_obj(AvailRing { flags: 0, idx: 1 }, GuestAddress(0x2000))
            .unwrap();
        mem.write_obj(0u16, GuestAddress(0x2004)).unwrap();
        let valid = Descriptor {
            addr: 0x10_0000,
            len: MAX_DESC_LEN + 1,
            flags: 0,
            next: 0,
        };
        for descriptor in [
            Descriptor {
                addr: u64::MAX,
                ..valid
            },
            Descriptor {
                addr: 0x3f_0000,
                ..valid
            },
            Descriptor {
                flags: desc_flags::NEXT,
                next: 8,
                ..valid
            },
            Descriptor {
                flags: desc_flags::NEXT,
                next: 0,
                ..valid
            },
            Descriptor {
                flags: desc_flags::INDIRECT,
                ..valid
            },
        ] {
            mem.write_obj(descriptor, GuestAddress(0x1000)).unwrap();
            let mut processor = VirtQueueProcessor::new(config.clone());
            assert_eq!(
                processor
                    .process_queue_chains_dirty(&mem, None, None, |_| {
                        panic!("malformed chain must not reach the block error handler");
                    })
                    .processed,
                0
            );
            assert_eq!(processor.avail_idx(), 1);
            assert_eq!(processor.used_idx(), 0);
        }
    }

    #[test]
    fn desc_idx_out_of_bounds_is_rejected() {
        // desc.next pointing past queue size must be rejected.
        let (mem, desc_table, avail, used) = setup_queue_env();

        // First descriptor: NEXT flag, next = 0xFFFF (way past size=8).
        let desc0 = Descriptor {
            addr: 0x1000,
            len: 64,
            flags: desc_flags::NEXT,
            next: 0xFFFF,
        };
        let _ = mem.write_obj(desc0, GuestAddress(desc_table));

        let mut p = VirtQueueProcessor::new(QueueConfig {
            size: 8,
            desc_table_addr: desc_table,
            avail_ring_addr: avail,
            used_ring_addr: used,
            ready: true,
        });

        // Should not crash, should not read OOB, and should not call handler.
        let count = p.process_queue(&mem, |_, _| {
            panic!("out-of-range next descriptor must be rejected");
        });
        assert_eq!(count, 0);
        assert_eq!(p.avail_idx(), 1);
        assert_eq!(p.used_idx(), 0);
    }

    #[test]
    fn descriptor_loop_is_rejected() {
        let (mem, desc_table, avail, used) = setup_queue_env();

        let desc0 = Descriptor {
            addr: 0x1000,
            len: 1,
            flags: desc_flags::NEXT,
            next: 1,
        };
        let desc1 = Descriptor {
            addr: 0x1001,
            len: 1,
            flags: desc_flags::NEXT,
            next: 0,
        };
        let _ = mem.write_obj(desc0, GuestAddress(desc_table));
        let _ = mem.write_obj(desc1, GuestAddress(desc_table + 16));

        let mut p = VirtQueueProcessor::new(QueueConfig {
            size: 8,
            desc_table_addr: desc_table,
            avail_ring_addr: avail,
            used_ring_addr: used,
            ready: true,
        });

        let count = p.process_queue(&mem, |_, _| {
            panic!("looping descriptor chain must be rejected");
        });
        assert_eq!(count, 0);
        assert_eq!(p.avail_idx(), 1);
        assert_eq!(p.used_idx(), 0);
    }

    #[test]
    fn descriptor_address_overflow_is_rejected() {
        let (mem, desc_table, avail, used) = setup_queue_env();

        let desc = Descriptor {
            addr: u64::MAX,
            len: 2,
            flags: 0,
            next: 0,
        };
        let _ = mem.write_obj(desc, GuestAddress(desc_table));

        let mut p = VirtQueueProcessor::new(QueueConfig {
            size: 8,
            desc_table_addr: desc_table,
            avail_ring_addr: avail,
            used_ring_addr: used,
            ready: true,
        });

        let count = p.process_queue(&mem, |_, _| {
            panic!("overflowing descriptor address must be rejected");
        });
        assert_eq!(count, 0);
        assert_eq!(p.avail_idx(), 1);
        assert_eq!(p.used_idx(), 0);
    }

    #[test]
    fn descriptor_api_rejects_loop_before_handler() {
        let (mem, desc_table, avail, used) = setup_queue_env();
        let desc = Descriptor {
            addr: 0x1000,
            len: 1,
            flags: desc_flags::NEXT | desc_flags::WRITE,
            next: 0,
        };
        let _ = mem.write_obj(desc, GuestAddress(desc_table));

        let mut p = VirtQueueProcessor::new(QueueConfig {
            size: 8,
            desc_table_addr: desc_table,
            avail_ring_addr: avail,
            used_ring_addr: used,
            ready: true,
        });

        let count = p.process_queue_descriptors(&mem, |_, _| {
            panic!("looping descriptor chain must be rejected before handler");
        });
        assert_eq!(count, 0);
        assert_eq!(p.avail_idx(), 1);
        assert_eq!(p.used_idx(), 0);
    }

    #[test]
    fn valid_descriptor_chain_succeeds() {
        // Positive test: a well-formed descriptor chain must work correctly.
        let (mem, desc_table, avail, used) = setup_queue_env();

        // Write "HELLO" at 0x1000 for the readable descriptor.
        let data = b"HELLO";
        let _ = mem.write_slice(data, GuestAddress(0x1000));

        // Descriptor: addr=0x1000, len=5, readable (no flags).
        let desc = Descriptor {
            addr: 0x1000,
            len: 5,
            flags: 0,
            next: 0,
        };
        let _ = mem.write_obj(desc, GuestAddress(desc_table));

        let mut p = VirtQueueProcessor::new(QueueConfig {
            size: 8,
            desc_table_addr: desc_table,
            avail_ring_addr: avail,
            used_ring_addr: used,
            ready: true,
        });

        let count = p.process_queue(&mem, |readable, _| {
            assert_eq!(readable, b"HELLO");
            0
        });
        assert_eq!(count, 1);
    }

    #[test]
    fn chain_total_bytes_cap_enforced() {
        // A chain of descriptors whose total bytes exceed MAX_CHAIN_BYTES must
        // be rejected.
        let (mem, desc_table, avail, used) = setup_queue_env();

        // Chain of 5 descriptors, each MAX_DESC_LEN (1 MiB) = 5 MiB total > 4 MiB cap.
        for i in 0..5u16 {
            let desc = Descriptor {
                addr: 0x1000,
                len: MAX_DESC_LEN,
                flags: if i < 4 { desc_flags::NEXT } else { 0 },
                next: if i < 4 { i + 1 } else { 0 },
            };
            let _ = mem.write_obj(desc, GuestAddress(desc_table + i as u64 * 16));
        }

        let mut p = VirtQueueProcessor::new(QueueConfig {
            size: 8,
            desc_table_addr: desc_table,
            avail_ring_addr: avail,
            used_ring_addr: used,
            ready: true,
        });

        let count = p.process_queue(&mem, |_, _| {
            panic!("over-large descriptor chain must be rejected before handler");
        });
        assert_eq!(count, 0);
        assert_eq!(p.avail_idx(), 1);
        assert_eq!(p.used_idx(), 0);
    }

    #[test]
    fn oob_write_to_guest_is_rejected() {
        // A writable descriptor with OOB addr must not cause a host OOB write.
        let (mem, desc_table, avail, used) = setup_queue_env();

        // Writable descriptor with OOB addr.
        let desc = Descriptor {
            addr: 0xF000_0000, // way past 1 MiB
            len: 512,
            flags: desc_flags::WRITE,
            next: 0,
        };
        let _ = mem.write_obj(desc, GuestAddress(desc_table));

        let mut p = VirtQueueProcessor::new(QueueConfig {
            size: 8,
            desc_table_addr: desc_table,
            avail_ring_addr: avail,
            used_ring_addr: used,
            ready: true,
        });

        // Should not crash or invoke the handler.
        let count = p.process_queue(&mem, |_, _| {
            panic!("OOB writable descriptor must be rejected before handler");
        });
        assert_eq!(count, 0);
        assert_eq!(p.avail_idx(), 1);
        assert_eq!(p.used_idx(), 0);
    }

    #[test]
    fn property_test_random_chains_never_panic() {
        // Fuzz the virtqueue walker with random descriptor chains.
        // The walker must never panic or access OOB, regardless of input.
        let (mem, desc_table, avail, used) = setup_queue_env();

        // Simple LCG for reproducible randomness.
        let mut state: u32 = 12345;
        let lcg = |s: &mut u32| -> u32 {
            *s = s.wrapping_mul(1103515245).wrapping_add(12345);
            *s
        };

        for iter in 0..1000 {
            // Reset avail ring to point at one new descriptor chain.
            let avail_hdr = AvailRing { flags: 0, idx: 1 };
            let _ = mem.write_obj(avail_hdr, GuestAddress(avail));
            let _ = mem.write_obj(0u16, GuestAddress(avail + 4)); // entry[0] = desc 0

            // Write a random chain of descriptors starting at index 0.
            let chain_len = (lcg(&mut state) % 8) as u16;
            for i in 0..chain_len {
                let addr = (lcg(&mut state) % 0x200000) as u64; // some in-range, some OOB
                let len = lcg(&mut state) % (MAX_DESC_LEN + 100); // some over the cap
                let has_next = i < chain_len - 1;
                let next = if has_next { i + 1 } else { 0 };
                let flags = if has_next { desc_flags::NEXT } else { 0 };
                let desc = Descriptor {
                    addr,
                    len,
                    flags,
                    next,
                };
                let _ = mem.write_obj(desc, GuestAddress(desc_table + i as u64 * 16));
            }

            let mut p = VirtQueueProcessor::new(QueueConfig {
                size: 8,
                desc_table_addr: desc_table,
                avail_ring_addr: avail,
                used_ring_addr: used,
                ready: true,
            });

            // Must not panic.
            let _ = p.process_queue(&mem, |_, _| 0);

            // Reset the queue for the next iteration.
            if iter % 100 == 0 {
                log::debug!("property test iter {iter}");
            }
        }
    }
}
