//! Virtio 1.x memory balloon with free page reporting over virtio-mmio.
//!
//! The guest supplies 4 KiB PFNs on inflate/deflate queues. Inflate validates
//! every PFN before releasing any host pages, then coalesces ranges and asks the
//! memory backend for zero-on-refault discard semantics. This matters for
//! UFFD-backed lazy restores, where a plain MADV_DONTNEED would resurrect old
//! snapshot bytes. When negotiated, the reporting queue gives us the free
//! ranges directly. Returning the chain lets Linux reuse them immediately.

use crate::bus::{MmioDevice, MmioReadResult, MmioWriteResult};
use crate::persist::Persist;
use crate::virtio::blk_transport::status_bits;
use crate::virtio::regs::{reg, MAGIC};
use crate::virtio::vqueue::{
    is_valid_queue_size, QueueConfig, VirtQueueProcessor, VirtQueueProcessorState, MAX_QUEUE_SIZE,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;
use vm_memory::{Bytes, GuestAddress};
use vmm_memory_backend::GuestMemory;

pub const DEVICE_ID_BALLOON: u32 = 5;
const PAGE_SIZE: u64 = 4096;
// Linux's virtio-balloon driver submits at most one page of 32-bit PFNs in a
// request. Keep the device event's allocation and CPU cost independently
// bounded even when a malicious guest supplies a much larger descriptor chain.
const MAX_PFNS_PER_REQUEST: usize = 256;
const QUEUE_INFLATE: usize = 0;
const QUEUE_DEFLATE: usize = 1;
// Linux virtio-mmio skips unoffered stats and hinting queues.
const QUEUE_REPORTING: usize = 2;
const QUEUE_COUNT: usize = 3;
const VIRTIO_BALLOON_F_REPORTING: u32 = 1 << 5;
const FEATURES_LOW: u32 = VIRTIO_BALLOON_F_REPORTING;
// Linux batches up to PAGE_REPORTING_CAPACITY ranges and waits for each
// completion. Allow 32 x 4 MiB per notification, including large buddy blocks.
const MAX_REPORT_RANGES: usize = 32;
const MAX_REPORT_BYTES: u64 = 128 * 1024 * 1024;
const FEATURES_HIGH: u32 = 1; // VIRTIO_F_VERSION_1 (bit 32)
const INT_VRING: u32 = 0x1;
const INT_CONFIG: u32 = 0x2;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct QueueState {
    size: u16,
    desc_table_addr: u64,
    avail_ring_addr: u64,
    used_ring_addr: u64,
    ready: bool,
}

impl QueueState {
    fn valid_size(&self) -> bool {
        is_valid_queue_size(self.size, MAX_QUEUE_SIZE)
    }

    fn set_size(&mut self, raw: u32) {
        let Ok(size) = u16::try_from(raw) else {
            self.size = 0;
            self.ready = false;
            return;
        };
        if is_valid_queue_size(size, MAX_QUEUE_SIZE) {
            self.size = size;
        } else {
            self.size = 0;
            self.ready = false;
        }
    }

    fn set_ready(&mut self, ready: bool) {
        self.ready = ready && self.valid_size();
    }

    /// The queue's registers as they are, ready or not.
    fn registers(&self) -> QueueConfig {
        QueueConfig {
            size: self.size,
            desc_table_addr: self.desc_table_addr,
            avail_ring_addr: self.avail_ring_addr,
            used_ring_addr: self.used_ring_addr,
            ready: self.ready,
        }
    }

    fn config(&self) -> Option<QueueConfig> {
        (self.ready && self.valid_size()).then_some(QueueConfig {
            size: self.size,
            desc_table_addr: self.desc_table_addr,
            avail_ring_addr: self.avail_ring_addr,
            used_ring_addr: self.used_ring_addr,
            ready: true,
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VirtioBalloonMmioState {
    status: u32,
    queue_sel: u32,
    host_features_sel: u32,
    guest_features_sel: u32,
    guest_features_low: u32,
    guest_features_high: u32,
    queues: Vec<QueueState>,
    processors: Vec<Option<VirtQueueProcessorState>>,
    activated: bool,
    interrupt_status: u32,
    config_generation: u32,
    target_pages: u32,
    actual_pages: u32,
}

pub struct VirtioBalloonMmio {
    pub irq: u32,
    status: AtomicU32,
    queue_sel: AtomicU32,
    host_features_sel: AtomicU32,
    guest_features_sel: AtomicU32,
    guest_features_low: AtomicU32,
    guest_features_high: AtomicU32,
    queues: Mutex<Vec<QueueState>>,
    processors: Mutex<Vec<Option<VirtQueueProcessor>>>,
    memory: GuestMemory,
    activated: AtomicBool,
    interrupt_status: AtomicU32,
    config_generation: AtomicU32,
    target_pages: AtomicU32,
    actual_pages: AtomicU32,
    #[cfg(target_os = "linux")]
    irq_evt: Mutex<Option<vmm_sys_util::eventfd::EventFd>>,
    pub inflate_pages: AtomicU64,
    pub deflate_pages: AtomicU64,
    pub rejected_pfns: AtomicU64,
    pub reported_pages: AtomicU64,
    pub rejected_reports: AtomicU64,
}

impl VirtioBalloonMmio {
    pub fn new(irq: u32, memory: GuestMemory, target_pages: u32) -> Result<Self, String> {
        if u64::from(target_pages) > memory.size_bytes / PAGE_SIZE {
            return Err("balloon target exceeds guest memory".into());
        }
        Ok(Self {
            irq,
            status: AtomicU32::new(0),
            queue_sel: AtomicU32::new(0),
            host_features_sel: AtomicU32::new(0),
            guest_features_sel: AtomicU32::new(0),
            guest_features_low: AtomicU32::new(0),
            guest_features_high: AtomicU32::new(0),
            queues: Mutex::new(vec![QueueState::default(); QUEUE_COUNT]),
            processors: Mutex::new((0..QUEUE_COUNT).map(|_| None).collect()),
            memory,
            activated: AtomicBool::new(false),
            interrupt_status: AtomicU32::new(0),
            config_generation: AtomicU32::new(0),
            target_pages: AtomicU32::new(target_pages),
            actual_pages: AtomicU32::new(0),
            #[cfg(target_os = "linux")]
            irq_evt: Mutex::new(None),
            inflate_pages: AtomicU64::new(0),
            deflate_pages: AtomicU64::new(0),
            rejected_pfns: AtomicU64::new(0),
            reported_pages: AtomicU64::new(0),
            rejected_reports: AtomicU64::new(0),
        })
    }

    #[cfg(target_os = "linux")]
    pub fn set_irq_evt(&self, event: vmm_sys_util::eventfd::EventFd) {
        *self.irq_evt.lock().unwrap_or_else(|p| p.into_inner()) = Some(event);
    }

    pub fn target_pages(&self) -> u32 {
        self.target_pages.load(Ordering::Acquire)
    }

    pub fn actual_pages(&self) -> u32 {
        self.actual_pages.load(Ordering::Acquire)
    }

    pub fn has_pending_interrupt(&self) -> bool {
        self.interrupt_status.load(Ordering::SeqCst) != 0
    }

    pub fn set_target_pages(&self, pages: u32) -> Result<(), String> {
        if u64::from(pages) > self.memory.size_bytes / PAGE_SIZE {
            return Err("balloon target exceeds guest memory".into());
        }
        self.target_pages.store(pages, Ordering::Release);
        self.config_generation.fetch_add(1, Ordering::AcqRel);
        self.trigger_interrupt(INT_CONFIG)
            .map_err(|error| error.to_string())
    }

    /// Fire the interrupt again if one is still unacknowledged. A restore
    /// brings back this status register but not the interrupt itself: one
    /// raised just before the snapshot captured the vCPUs exists nowhere
    /// else, and the guest would wait for it forever. The guest reads the
    /// status before acting, so a repeated interrupt is harmless.
    pub fn reassert_pending_interrupt(&self) -> MmioWriteResult {
        #[cfg(target_os = "linux")]
        if self.interrupt_status.load(Ordering::SeqCst) != 0 {
            if let Some(evt) = self
                .irq_evt
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
            {
                super::signal_irq(evt).map_err(crate::bus::MmioError::Interrupt)?;
            }
        }
        Ok(())
    }

    fn trigger_interrupt(&self, kind: u32) -> MmioWriteResult {
        self.interrupt_status.fetch_or(kind, Ordering::SeqCst);
        self.reassert_pending_interrupt()
    }

    fn queue_available(&self, index: usize) -> bool {
        index < QUEUE_REPORTING
            || (index == QUEUE_REPORTING
                && self.guest_features_low.load(Ordering::Relaxed) & VIRTIO_BALLOON_F_REPORTING
                    != 0)
    }

    fn selected_queue(&self) -> Option<QueueState> {
        let index = self.queue_sel.load(Ordering::Relaxed) as usize;
        if !self.queue_available(index) {
            return None;
        }
        self.queues
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(index)
            .cloned()
    }

    fn update_selected_queue(&self, update: impl FnOnce(&mut QueueState)) {
        let index = self.queue_sel.load(Ordering::Relaxed) as usize;
        if !self.queue_available(index) {
            return;
        }
        if let Some(queue) = self
            .queues
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(index)
        {
            update(queue);
        }
    }

    fn parse_pfns(&self, readable: &[(u64, u32)], writable: &[(u64, u32)]) -> Option<Vec<u32>> {
        if !writable.is_empty() {
            return None;
        }
        let total_pfns = readable.iter().try_fold(0usize, |total, &(_, length)| {
            if length == 0 || length % 4 != 0 {
                return None;
            }
            total.checked_add(length as usize / 4)
        })?;
        if total_pfns == 0 || total_pfns > MAX_PFNS_PER_REQUEST {
            return None;
        }

        let mut pfns = Vec::with_capacity(total_pfns);
        for &(address, length) in readable {
            for offset in (0..u64::from(length)).step_by(4) {
                let mut raw = [0u8; 4];
                let pfn_address = address.checked_add(offset)?;
                self.memory
                    .inner
                    .read_slice(&mut raw, GuestAddress(pfn_address))
                    .ok()?;
                let pfn = u32::from_le_bytes(raw);
                let gpa = u64::from(pfn).checked_mul(PAGE_SIZE)?;
                self.memory.gpa_range_to_offset(gpa, PAGE_SIZE)?;
                pfns.push(pfn);
            }
        }
        Some(pfns)
    }

    fn inflate(&self, mut pfns: Vec<u32>) -> bool {
        pfns.sort_unstable();
        pfns.dedup();
        let count = pfns.len() as u64;
        let mut cursor = 0;
        while cursor < pfns.len() {
            let start = pfns[cursor];
            let mut end = start;
            cursor += 1;
            while cursor < pfns.len() && pfns[cursor] == end.saturating_add(1) {
                end = pfns[cursor];
                cursor += 1;
            }
            let gpa = u64::from(start) * PAGE_SIZE;
            let length = (u64::from(end) - u64::from(start) + 1) * PAGE_SIZE;
            if self.memory.discard_range(gpa, length).is_err() {
                return false;
            }
        }
        self.inflate_pages.fetch_add(count, Ordering::Relaxed);
        true
    }

    fn process_reports(&self, processor: &mut VirtQueueProcessor) -> usize {
        let mut ranges_left = MAX_REPORT_RANGES;
        let mut bytes_left = MAX_REPORT_BYTES;
        // Reports describe pages, not payloads to copy. A single 2 MiB range
        // exceeds the normal copy limit. Keep ring validation and bound both
        // the discard calls and the aggregate work per MMIO notification.
        processor
            .process_queue_chains_dirty(
                &self.memory.inner,
                Some(&self.memory.host_dirty_tracker()),
                None,
                |chain| {
                    let ranges = chain.writable;
                    if !chain.readable.is_empty() || ranges.is_empty() || ranges.len() > ranges_left
                    {
                        self.rejected_reports.fetch_add(1, Ordering::Relaxed);
                        return Some((0, 0));
                    }
                    // Check the entire report before discarding any of it.
                    let bytes: u64 = ranges.iter().map(|&(_, len)| u64::from(len)).sum();
                    if bytes > bytes_left
                        || ranges.iter().any(|&(addr, len)| {
                            let len = u64::from(len);
                            len == 0
                                || !addr.is_multiple_of(PAGE_SIZE)
                                || !len.is_multiple_of(PAGE_SIZE)
                                || self.memory.gpa_range_to_offset(addr, len).is_none()
                        })
                    {
                        self.rejected_reports.fetch_add(1, Ordering::Relaxed);
                        return Some((0, 0));
                    }
                    ranges_left -= ranges.len();
                    bytes_left -= bytes;
                    for &(addr, len) in ranges {
                        if self.memory.discard_range(addr, u64::from(len)).is_err() {
                            self.rejected_reports.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        self.reported_pages
                            .fetch_add(u64::from(len) / PAGE_SIZE, Ordering::Relaxed);
                    }
                    // Even a skipped hint needs a completion. Linux waits for it
                    // before placing the pages back on its free lists.
                    Some((0, 0))
                },
            )
            .processed
    }

    fn process_queue(&self, queue_index: usize) -> Result<usize, crate::bus::MmioError> {
        if !self.queue_available(queue_index) {
            return Ok(0);
        }
        let Some(config) = self
            .queues
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(queue_index)
            .and_then(QueueState::config)
        else {
            return Ok(0);
        };
        let mut processors = self.processors.lock().unwrap_or_else(|p| p.into_inner());
        let processor =
            processors[queue_index].get_or_insert_with(|| VirtQueueProcessor::new(config.clone()));
        processor.update_config(config);
        let processed = if queue_index == QUEUE_REPORTING {
            self.process_reports(processor)
        } else {
            processor.process_queue_descriptors_dirty(
                &self.memory.inner,
                Some(&self.memory.host_dirty_tracker()),
                |readable, writable| {
                    let Some(pfns) = self.parse_pfns(readable, writable) else {
                        self.rejected_pfns.fetch_add(1, Ordering::Relaxed);
                        return Some(0);
                    };
                    if queue_index == QUEUE_INFLATE {
                        if !self.inflate(pfns) {
                            self.rejected_pfns.fetch_add(1, Ordering::Relaxed);
                        }
                    } else if queue_index == QUEUE_DEFLATE {
                        self.deflate_pages
                            .fetch_add(pfns.len() as u64, Ordering::Relaxed);
                    }
                    Some(0)
                },
            )
        };
        if processed > 0 {
            self.trigger_interrupt(INT_VRING)?;
        }
        Ok(processed)
    }

    fn reset(&self) {
        self.status.store(0, Ordering::SeqCst);
        self.activated.store(false, Ordering::SeqCst);
        self.queue_sel.store(0, Ordering::SeqCst);
        self.host_features_sel.store(0, Ordering::SeqCst);
        self.guest_features_sel.store(0, Ordering::SeqCst);
        self.guest_features_low.store(0, Ordering::SeqCst);
        self.guest_features_high.store(0, Ordering::SeqCst);
        self.interrupt_status.store(0, Ordering::SeqCst);
        for queue in self
            .queues
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter_mut()
        {
            *queue = QueueState::default();
        }
        *self.processors.lock().unwrap_or_else(|p| p.into_inner()) =
            (0..QUEUE_COUNT).map(|_| None).collect();
    }

    fn apply_state(&self, mut state: VirtioBalloonMmioState) {
        // Two-queue snapshots predate reporting. Preserve their cursors and
        // leave the extra queue dormant until the driver negotiates it.
        state.queues.resize_with(QUEUE_COUNT, QueueState::default);
        state.processors.resize_with(QUEUE_COUNT, || None);
        self.status.store(state.status, Ordering::Relaxed);
        self.queue_sel.store(state.queue_sel, Ordering::Relaxed);
        self.host_features_sel
            .store(state.host_features_sel, Ordering::Relaxed);
        self.guest_features_sel
            .store(state.guest_features_sel, Ordering::Relaxed);
        self.guest_features_low
            .store(state.guest_features_low, Ordering::Relaxed);
        self.guest_features_high
            .store(state.guest_features_high, Ordering::Relaxed);
        *self.queues.lock().unwrap_or_else(|p| p.into_inner()) = state.queues;
        let queues = self
            .queues
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        *self.processors.lock().unwrap_or_else(|p| p.into_inner()) = state
            .processors
            .into_iter()
            .enumerate()
            .map(|(index, saved)| {
                // Keep the cursor of a queue the driver had stopped, so
                // re-enabling the same ring continues where it was; the live
                // config replaces this one before every pass, and a device
                // reset still starts from zero.
                saved.and_then(|saved| {
                    let config = queues.get(index)?.registers();
                    Some(VirtQueueProcessor::from_state(config, saved))
                })
            })
            .collect();
        self.activated.store(state.activated, Ordering::Relaxed);
        self.interrupt_status
            .store(state.interrupt_status, Ordering::Relaxed);
        self.config_generation
            .store(state.config_generation, Ordering::Relaxed);
        self.target_pages
            .store(state.target_pages, Ordering::Relaxed);
        self.actual_pages
            .store(state.actual_pages, Ordering::Relaxed);
    }
}

impl Persist for VirtioBalloonMmio {
    type State = VirtioBalloonMmioState;

    fn save(&self) -> Self::State {
        let processor_states = self
            .processors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|processor| processor.as_ref().map(VirtQueueProcessor::save_state))
            .collect();
        VirtioBalloonMmioState {
            status: self.status.load(Ordering::Relaxed),
            queue_sel: self.queue_sel.load(Ordering::Relaxed),
            host_features_sel: self.host_features_sel.load(Ordering::Relaxed),
            guest_features_sel: self.guest_features_sel.load(Ordering::Relaxed),
            guest_features_low: self.guest_features_low.load(Ordering::Relaxed),
            guest_features_high: self.guest_features_high.load(Ordering::Relaxed),
            queues: self
                .queues
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
            processors: processor_states,
            activated: self.activated.load(Ordering::Relaxed),
            interrupt_status: self.interrupt_status.load(Ordering::Relaxed),
            config_generation: self.config_generation.load(Ordering::Relaxed),
            target_pages: self.target_pages(),
            actual_pages: self.actual_pages(),
        }
    }

    fn restore(&mut self, state: Self::State) {
        self.apply_state(state);
    }
}

impl Persist for std::sync::Arc<VirtioBalloonMmio> {
    type State = VirtioBalloonMmioState;

    fn save(&self) -> Self::State {
        self.as_ref().save()
    }

    fn restore(&mut self, state: Self::State) {
        self.apply_state(state);
    }
}

impl MmioDevice for VirtioBalloonMmio {
    fn mmio_read(&self, offset: u64, _len: u8) -> MmioReadResult {
        let value = match offset {
            reg::MAGIC_VALUE => MAGIC,
            reg::VERSION => 2,
            reg::DEVICE_ID => DEVICE_ID_BALLOON,
            reg::VENDOR_ID => 0,
            reg::HOST_FEATURES => match self.host_features_sel.load(Ordering::Relaxed) {
                0 => FEATURES_LOW,
                1 => FEATURES_HIGH,
                _ => 0,
            },
            reg::QUEUE_NUM_MAX
                if self.queue_available(self.queue_sel.load(Ordering::Relaxed) as usize) =>
            {
                MAX_QUEUE_SIZE as u32
            }
            reg::QUEUE_NUM => self.selected_queue().map_or(0, |q| u32::from(q.size)),
            reg::QUEUE_READY => self
                .selected_queue()
                .map_or(0, |q| u32::from(q.ready && q.valid_size())),
            reg::STATUS => self.status.load(Ordering::Relaxed),
            reg::INTERRUPT_STATUS => self.interrupt_status.load(Ordering::SeqCst),
            reg::CONFIG_GENERATION => self.config_generation.load(Ordering::Acquire),
            reg::QUEUE_DESC_LOW => self
                .selected_queue()
                .map_or(0, |q| q.desc_table_addr as u32),
            reg::QUEUE_DESC_HIGH => self
                .selected_queue()
                .map_or(0, |q| (q.desc_table_addr >> 32) as u32),
            reg::QUEUE_DRIVER_LOW => self
                .selected_queue()
                .map_or(0, |q| q.avail_ring_addr as u32),
            reg::QUEUE_DRIVER_HIGH => self
                .selected_queue()
                .map_or(0, |q| (q.avail_ring_addr >> 32) as u32),
            reg::QUEUE_DEVICE_LOW => self.selected_queue().map_or(0, |q| q.used_ring_addr as u32),
            reg::QUEUE_DEVICE_HIGH => self
                .selected_queue()
                .map_or(0, |q| (q.used_ring_addr >> 32) as u32),
            reg::CONFIG => self.target_pages(),
            off if off == reg::CONFIG + 4 => self.actual_pages(),
            _ => 0,
        };
        Ok(u64::from(value))
    }

    fn mmio_write(&self, offset: u64, value: u64, _len: u8) -> MmioWriteResult {
        let value = value as u32;
        match offset {
            reg::STATUS if value == 0 => self.reset(),
            reg::STATUS => {
                self.status.store(value, Ordering::Relaxed);
                self.activated
                    .store(value & status_bits::DRIVER_OK != 0, Ordering::Relaxed);
            }
            reg::HOST_FEATURES_SEL => self.host_features_sel.store(value, Ordering::Relaxed),
            reg::GUEST_FEATURES_SEL => self.guest_features_sel.store(value, Ordering::Relaxed),
            reg::GUEST_FEATURES => match self.guest_features_sel.load(Ordering::Relaxed) {
                0 => self
                    .guest_features_low
                    .store(value & FEATURES_LOW, Ordering::Relaxed),
                1 => self
                    .guest_features_high
                    .store(value & FEATURES_HIGH, Ordering::Relaxed),
                _ => {}
            },
            reg::QUEUE_SEL => self.queue_sel.store(value, Ordering::Relaxed),
            reg::QUEUE_NUM => self.update_selected_queue(|q| q.set_size(value)),
            reg::QUEUE_READY => self.update_selected_queue(|q| q.set_ready(value != 0)),
            reg::QUEUE_DESC_LOW => self.update_selected_queue(|q| {
                q.desc_table_addr = (q.desc_table_addr & !0xffff_ffff) | u64::from(value)
            }),
            reg::QUEUE_DESC_HIGH => self.update_selected_queue(|q| {
                q.desc_table_addr = (q.desc_table_addr & 0xffff_ffff) | (u64::from(value) << 32)
            }),
            reg::QUEUE_DRIVER_LOW => self.update_selected_queue(|q| {
                q.avail_ring_addr = (q.avail_ring_addr & !0xffff_ffff) | u64::from(value)
            }),
            reg::QUEUE_DRIVER_HIGH => self.update_selected_queue(|q| {
                q.avail_ring_addr = (q.avail_ring_addr & 0xffff_ffff) | (u64::from(value) << 32)
            }),
            reg::QUEUE_DEVICE_LOW => self.update_selected_queue(|q| {
                q.used_ring_addr = (q.used_ring_addr & !0xffff_ffff) | u64::from(value)
            }),
            reg::QUEUE_DEVICE_HIGH => self.update_selected_queue(|q| {
                q.used_ring_addr = (q.used_ring_addr & 0xffff_ffff) | (u64::from(value) << 32)
            }),
            reg::QUEUE_NOTIFY => {
                self.process_queue(value as usize)?;
            }
            reg::INTERRUPT_ACK => {
                self.interrupt_status.fetch_and(!value, Ordering::SeqCst);
            }
            off if off == reg::CONFIG + 4 => {
                if u64::from(value) <= self.memory.size_bytes / PAGE_SIZE {
                    self.actual_pages.store(value, Ordering::Release);
                } else {
                    self.rejected_pfns.fetch_add(1, Ordering::Relaxed);
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::vqueue::{desc_flags, AvailRing, Descriptor, UsedElem};

    fn memory() -> GuestMemory {
        GuestMemory::new(8 * 1024 * 1024).unwrap()
    }

    fn configure(dev: &VirtioBalloonMmio, queue: u32, base: u64) {
        dev.mmio_write(reg::QUEUE_SEL, u64::from(queue), 4).unwrap();
        dev.mmio_write(reg::QUEUE_NUM, 16, 4).unwrap();
        dev.mmio_write(reg::QUEUE_DESC_LOW, base, 4).unwrap();
        dev.mmio_write(reg::QUEUE_DRIVER_LOW, base + 0x1000, 4)
            .unwrap();
        dev.mmio_write(reg::QUEUE_DEVICE_LOW, base + 0x2000, 4)
            .unwrap();
        dev.mmio_write(reg::QUEUE_READY, 1, 4).unwrap();
    }

    const REPORT_RING: u64 = 0x100000;

    fn negotiate_reporting(dev: &VirtioBalloonMmio) {
        assert_eq!(
            dev.mmio_read(reg::HOST_FEATURES, 4).unwrap() & (1 << 5),
            1 << 5
        );
        dev.mmio_write(reg::GUEST_FEATURES, 1 << 5, 4).unwrap();
        configure(dev, 2, REPORT_RING);
        assert!(dev.mmio_read(reg::QUEUE_NUM_MAX, 4).unwrap() >= 32);
    }

    fn publish_report(memory: &GuestMemory, descriptors: &[(u64, u32, u16)]) {
        for (i, &(addr, len, flags)) in descriptors.iter().enumerate() {
            let next = i + 1;
            let more = if next < descriptors.len() {
                desc_flags::NEXT
            } else {
                0
            };
            memory
                .inner
                .write_obj(
                    Descriptor {
                        addr,
                        len,
                        flags: flags | more,
                        next: next as u16,
                    },
                    GuestAddress(REPORT_RING + 16 * i as u64),
                )
                .unwrap();
        }
        memory
            .inner
            .write_obj(0u16, GuestAddress(REPORT_RING + 0x1004))
            .unwrap();
        memory
            .inner
            .write_obj(
                AvailRing { flags: 0, idx: 1 },
                GuestAddress(REPORT_RING + 0x1000),
            )
            .unwrap();
    }

    #[test]
    fn reports_large_ranges_without_inflation_and_never_replays_on_restore() {
        let ram = memory();
        let dev = VirtioBalloonMmio::new(9, ram.clone(), 0).unwrap();
        let mib = 1 << 20;
        // Two Linux buddy blocks. The range sizes exceed the copying API's limits.
        let ranges = [
            (2 * mib, 2 << 20, desc_flags::WRITE),
            (4 * mib, 4 << 20, desc_flags::WRITE),
        ];
        for addr in [2 * mib - 1, 2 * mib, 8 * mib - 1] {
            ram.write_phys(addr, &[42]).unwrap();
        }
        publish_report(&ram, &ranges);
        configure(&dev, 2, REPORT_RING);
        dev.mmio_write(reg::QUEUE_NOTIFY, 2, 4).unwrap();
        assert_eq!(dev.reported_pages.load(Ordering::Relaxed), 0);
        negotiate_reporting(&dev);
        dev.mmio_write(reg::QUEUE_NOTIFY, 2, 4).unwrap();
        assert_eq!(dev.reported_pages.load(Ordering::Relaxed), 1536);
        assert_eq!((dev.target_pages(), dev.actual_pages()), (0, 0));
        assert_eq!(dev.mmio_read(reg::INTERRUPT_STATUS, 4).unwrap(), 1);
        let used: UsedElem = ram
            .inner
            .read_obj(GuestAddress(REPORT_RING + 0x2004))
            .unwrap();
        assert_eq!((used.id, used.len), (0, 0));
        let mut data = [0; 2];
        ram.read_phys(2 * mib - 1, &mut data).unwrap();
        assert_eq!(data, [42, 0]);
        ram.read_phys(8 * mib - 2, &mut data).unwrap();
        assert_eq!(data, [0, 0]);

        // Linux is free to reuse the pages as soon as it sees the completion.
        ram.write_phys(2 * mib, &[77]).unwrap();
        let mut restored = VirtioBalloonMmio::new(9, ram.clone(), 0).unwrap();
        Persist::restore(&mut restored, Persist::save(&dev));
        restored.mmio_write(reg::QUEUE_NOTIFY, 2, 4).unwrap();
        ram.read_phys(2 * mib, &mut data).unwrap();
        assert_eq!(data, [77, 0]);
        ram.inner
            .write_obj(0u16, GuestAddress(REPORT_RING + 0x1006))
            .unwrap();
        ram.inner
            .write_obj(2u16, GuestAddress(REPORT_RING + 0x1002))
            .unwrap();
        restored.mmio_write(reg::QUEUE_NOTIFY, 2, 4).unwrap();
        ram.read_phys(2 * mib, &mut data).unwrap();
        assert_eq!(data, [0, 0]);
        restored.mmio_write(reg::STATUS, 0, 4).unwrap();
        restored.mmio_write(reg::QUEUE_SEL, 2, 4).unwrap();
        assert_eq!(restored.mmio_read(reg::QUEUE_NUM_MAX, 4).unwrap(), 0);
    }

    #[test]
    fn invalid_report_leaves_the_whole_batch_intact_and_completes() {
        for last in [
            (0x8001, 4096, desc_flags::WRITE),
            (0x8000, 4095, desc_flags::WRITE),
            (0x8000, 0, desc_flags::WRITE),
            (0x8000, 4096, 0),
        ] {
            let ram = memory();
            let dev = VirtioBalloonMmio::new(9, ram.clone(), 0).unwrap();
            negotiate_reporting(&dev);
            ram.write_phys(0x4000, &[91]).unwrap();
            publish_report(&ram, &[(0x4000, 4096, desc_flags::WRITE), last]);
            dev.mmio_write(reg::QUEUE_NOTIFY, 2, 4).unwrap();
            let mut data = [0];
            ram.read_phys(0x4000, &mut data).unwrap();
            assert_eq!(data, [91]);
            assert_eq!(dev.rejected_reports.load(Ordering::Relaxed), 1);
            assert_eq!(
                ram.inner
                    .read_obj::<u16>(GuestAddress(REPORT_RING + 0x2002))
                    .unwrap(),
                1
            );
        }
    }

    #[test]
    fn legacy_snapshot_keeps_reporting_disabled_until_negotiation() {
        let ram = memory();
        let mut dev = VirtioBalloonMmio::new(9, ram.clone(), 64).unwrap();
        let mut old = Persist::save(&dev);
        old.queues.truncate(2);
        old.processors.truncate(2);
        let bytes = postcard::to_allocvec(&old).unwrap();
        Persist::restore(&mut dev, postcard::from_bytes(&bytes).unwrap());
        dev.mmio_write(reg::QUEUE_SEL, 2, 4).unwrap();
        assert_eq!(dev.mmio_read(reg::QUEUE_NUM_MAX, 4).unwrap(), 0);
        negotiate_reporting(&dev);
        publish_report(&ram, &[(0x4000, 4096, desc_flags::WRITE)]);
        dev.mmio_write(reg::QUEUE_NOTIFY, 2, 4).unwrap();
        assert_eq!(dev.reported_pages.load(Ordering::Relaxed), 1);
        assert_eq!(dev.target_pages(), 64);
    }

    #[test]
    fn config_target_is_bounded_and_interrupting() {
        let dev = VirtioBalloonMmio::new(9, memory(), 0).unwrap();
        assert_eq!(dev.mmio_read(reg::DEVICE_ID, 4).unwrap(), 5);
        dev.mmio_write(reg::QUEUE_SEL, 2, 4).unwrap();
        assert_eq!(dev.mmio_read(reg::QUEUE_NUM_MAX, 4).unwrap(), 0);
        dev.set_target_pages(128).unwrap();
        assert_eq!(dev.mmio_read(reg::CONFIG, 4).unwrap(), 128);
        assert_eq!(dev.mmio_read(reg::INTERRUPT_STATUS, 4).unwrap(), 2);
        assert!(dev.set_target_pages(4096).is_err());
        dev.mmio_write(reg::CONFIG + 4, 64, 4).unwrap();
        assert_eq!(dev.actual_pages(), 64);
        dev.mmio_write(reg::CONFIG + 4, 4096, 4).unwrap();
        assert_eq!(dev.actual_pages(), 64);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inflate_discards_valid_pages_and_rejects_out_of_range_pfns() {
        let memory = memory();
        memory.write_phys(0x4000, &[0x5a; 4096]).unwrap();
        let dev = VirtioBalloonMmio::new(9, memory.clone(), 0).unwrap();
        const DESC: u64 = 0x100000;
        const AVAIL: u64 = DESC + 0x1000;
        const USED: u64 = DESC + 0x2000;
        const PFNS: u64 = DESC + 0x3000;
        memory.write_phys(PFNS, &4u32.to_le_bytes()).unwrap();
        memory
            .inner
            .write_obj(
                Descriptor {
                    addr: PFNS,
                    len: 4,
                    flags: 0,
                    next: 0,
                },
                GuestAddress(DESC),
            )
            .unwrap();
        memory
            .inner
            .write_obj(AvailRing { flags: 0, idx: 1 }, GuestAddress(AVAIL))
            .unwrap();
        memory
            .inner
            .write_obj(0u16, GuestAddress(AVAIL + 4))
            .unwrap();
        configure(&dev, 0, DESC);
        dev.mmio_write(reg::QUEUE_NOTIFY, 0, 4).unwrap();
        assert_eq!(dev.inflate_pages.load(Ordering::Relaxed), 1);
        let mut page = [1u8; 4096];
        memory.read_phys(0x4000, &mut page).unwrap();
        assert!(page.iter().all(|byte| *byte == 0));
        assert_eq!(
            memory
                .inner
                .read_obj::<UsedElem>(GuestAddress(USED + 4))
                .unwrap()
                .id,
            0
        );
    }

    #[test]
    fn pfn_validation_accepts_split_and_hotplug_ram_but_rejects_holes_atomically() {
        use vmm_memory_backend::backend::{MMIO_GAP_END, MMIO_GAP_START};
        for memory in [
            GuestMemory::new(MMIO_GAP_START + 2 * PAGE_SIZE).unwrap(),
            GuestMemory::new_hotplug(256 * 1024 * 1024, 128 * 1024 * 1024).unwrap(),
        ] {
            let high_last = MMIO_GAP_END + memory.size_bytes - memory.low_size_bytes - PAGE_SIZE;
            let valid = [
                0,
                memory.low_size_bytes - PAGE_SIZE,
                MMIO_GAP_END,
                high_last,
            ];
            let dev = VirtioBalloonMmio::new(9, memory.clone(), 0).unwrap();
            let submit = |gpas: &[u64]| {
                let bytes = gpas
                    .iter()
                    .flat_map(|gpa| ((*gpa / PAGE_SIZE) as u32).to_le_bytes())
                    .collect::<Vec<_>>();
                memory.write_phys(0x10000, &bytes).unwrap();
                dev.parse_pfns(&[(0x10000, bytes.len() as u32)], &[])
            };
            let parsed = submit(&valid).expect("low and high RAM PFNs");
            memory.write_phys(MMIO_GAP_END, &[0x5a; 4096]).unwrap();
            for bad in [
                memory.low_size_bytes,
                MMIO_GAP_END - PAGE_SIZE,
                high_last + PAGE_SIZE,
                u64::from(u32::MAX) * PAGE_SIZE,
            ] {
                assert!(submit(&[MMIO_GAP_END, bad]).is_none());
                let mut page = [0; 4096];
                memory.read_phys(MMIO_GAP_END, &mut page).unwrap();
                assert_eq!(page, [0x5a; 4096], "no partial discard of rejected batch");
            }
            assert!(dev.inflate(parsed));
            let mut page = [1; 4096];
            memory.read_phys(MMIO_GAP_END, &mut page).unwrap();
            assert_eq!(page, [0; 4096]);
            assert_eq!(dev.inflate_pages.load(Ordering::Relaxed), 4);
        }
    }

    #[test]
    fn snapshot_preserves_queue_cursors_and_balloon_config() {
        let mut restored = VirtioBalloonMmio::new(9, memory(), 0).unwrap();
        restored.set_target_pages(64).unwrap();
        restored.actual_pages.store(32, Ordering::Relaxed);
        let state = Persist::save(&restored);
        Persist::restore(&mut restored, state);
        assert_eq!(restored.target_pages(), 64);
        assert_eq!(restored.actual_pages(), 32);
    }

    /// The cursor of a queue the driver had stopped (QueueReady 0) survives
    /// save and restore, so re-enabling the same ring continues from it.
    #[test]
    fn snapshot_keeps_the_cursor_of_a_stopped_queue() {
        let dev = VirtioBalloonMmio::new(9, memory(), 0).unwrap();
        configure(&dev, 0, 0x10_0000);
        let config = dev.queues.lock().unwrap()[0].config().unwrap();
        dev.processors.lock().unwrap()[0] =
            Some(VirtQueueProcessor::new_with_indices(config, 2, 2));
        dev.mmio_write(reg::QUEUE_READY, 0, 4).unwrap();
        let state = Persist::save(&dev);
        let mut restored = VirtioBalloonMmio::new(9, memory(), 0).unwrap();
        Persist::restore(&mut restored, state);
        let cursor = restored.processors.lock().unwrap()[0]
            .as_ref()
            .map(VirtQueueProcessor::save_state);
        assert_eq!(
            cursor,
            Some(VirtQueueProcessorState {
                last_avail_idx: 2,
                last_used_idx: 2
            })
        );
    }

    #[test]
    fn pfn_payload_is_bounded_before_guest_memory_allocation_or_read() {
        let dev = VirtioBalloonMmio::new(9, memory(), 0).unwrap();
        assert!(dev
            .parse_pfns(
                &[(u64::MAX - 3, ((MAX_PFNS_PER_REQUEST + 1) * 4) as u32)],
                &[]
            )
            .is_none());
        assert!(dev
            .parse_pfns(
                &[
                    (u64::MAX - 3, (MAX_PFNS_PER_REQUEST * 4) as u32),
                    (u64::MAX - 3, 4),
                ],
                &[],
            )
            .is_none());
    }

    #[test]
    fn pfn_payload_accepts_the_bounded_linux_request_size() {
        let memory = memory();
        let address = 0x10_0000;
        let mut bytes = Vec::with_capacity(MAX_PFNS_PER_REQUEST * 4);
        for pfn in 0..MAX_PFNS_PER_REQUEST as u32 {
            bytes.extend_from_slice(&pfn.to_le_bytes());
        }
        memory
            .inner
            .write_slice(&bytes, GuestAddress(address))
            .unwrap();
        let dev = VirtioBalloonMmio::new(9, memory, 0).unwrap();
        let parsed = dev
            .parse_pfns(&[(address, bytes.len() as u32)], &[])
            .unwrap();
        assert_eq!(parsed.len(), MAX_PFNS_PER_REQUEST);
        assert_eq!(parsed[0], 0);
        assert_eq!(parsed[MAX_PFNS_PER_REQUEST - 1], 255);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restored_pending_interrupt_is_raised_again() {
        let dev = VirtioBalloonMmio::new(9, memory(), 0).unwrap();
        let evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK).expect("evt");
        dev.set_irq_evt(evt.try_clone().expect("clone evt"));
        dev.reassert_pending_interrupt().unwrap();
        assert!(evt.read().is_err(), "nothing pending, nothing raised");
        dev.interrupt_status.store(1, Ordering::SeqCst);
        dev.reassert_pending_interrupt().unwrap();
        assert_eq!(evt.read().expect("interrupt raised"), 1);
    }
}
