//! Shared pieces: case counts, an allocation tracker, an in-memory guest
//! physical memory model and virtqueue layout helpers.

use proptest::prelude::*;
use proptest::test_runner::Config;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap};
use vmm_devices::virtio::vqueue::{desc_flags, Descriptor, MAX_DESC_LEN};

/// Cases per property: `PROPTEST_CASES` when set, otherwise `default`.
/// Read here because an explicit `Config::cases` would hide the variable.
pub fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|cases| *cases > 0)
        .unwrap_or(default)
}

pub fn config(default_cases: u32) -> Config {
    Config {
        cases: cases(default_cases),
        // Findings are kept as literal #[ignore] tests in findings.rs, not as
        // files proptest writes next to the sources.
        failure_persistence: None,
        ..Config::default()
    }
}

// ---------------------------------------------------------------------------
// Allocation tracking: the largest single allocation on this thread.
// ---------------------------------------------------------------------------

pub struct Tracking;

thread_local! {
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

fn note(size: usize) {
    let _ = LARGEST.try_with(|largest| {
        if size > largest.get() {
            largest.set(size);
        }
    });
}

// SAFETY: forwards every call to `System` unchanged; only records sizes in a
// const-initialised thread-local `Cell`, which never allocates.
unsafe impl GlobalAlloc for Tracking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        // SAFETY: same contract as the caller's.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// Run `f` and return its result with the largest single allocation it made.
pub fn largest_allocation<R>(f: impl FnOnce() -> R) -> (R, usize) {
    LARGEST.with(|largest| largest.set(0));
    let result = f();
    (result, LARGEST.with(Cell::get))
}

// ---------------------------------------------------------------------------
// Guest memory model.
//
//   R0 [0x0000_0000, 0x0010_0000)  1 MiB      rings + buffers
//   R1 [0x0010_0000, 0x0011_0000)  64 KiB     contiguous with R0
//      [0x0011_0000, 0x0020_0000)  hole
//   R2 [0x0020_0000, 0x0021_0000)  64 KiB
//
// R0 is at least MAX_DESC_LEN so the per-descriptor limit is reachable
// separately from the range check.
// ---------------------------------------------------------------------------

pub const R0: (u64, u64) = (0, 0x10_0000);
pub const R1: (u64, u64) = (0x10_0000, 0x1_0000);
pub const R2: (u64, u64) = (0x20_0000, 0x1_0000);
pub const REGIONS: [(u64, u64); 3] = [R0, R1, R2];

/// Fixed ring placement used unless a case asks for arbitrary addresses.
pub const DESC: u64 = 0x1000;
pub const AVAIL: u64 = 0x6000;
pub const USED: u64 = 0x7000;
/// Buffers generated "in range" start here, past the largest rings.
pub const BUFFERS: u64 = 0xA000;

pub fn guest_memory() -> GuestMemoryMmap {
    let ranges: Vec<(GuestAddress, usize)> = REGIONS
        .iter()
        .map(|&(base, len)| (GuestAddress(base), len as usize))
        .collect();
    GuestMemoryMmap::from_ranges(&ranges).expect("guest memory model")
}

pub fn in_memory(mem: &GuestMemoryMmap, addr: u64, len: u64) -> bool {
    if len == 0 {
        return true;
    }
    let Some(_) = addr.checked_add(len - 1) else {
        return false;
    };
    usize::try_from(len).is_ok_and(|len| mem.check_range(GuestAddress(addr), len))
}

/// Copy of every region, for before/after comparison.
pub fn snapshot(mem: &GuestMemoryMmap) -> Vec<Vec<u8>> {
    REGIONS
        .iter()
        .map(|&(base, len)| {
            let mut bytes = vec![0u8; len as usize];
            mem.read_slice(&mut bytes, GuestAddress(base)).unwrap();
            bytes
        })
        .collect()
}

/// Guest addresses whose byte differs between `before` and now.
pub fn changed_addresses(mem: &GuestMemoryMmap, before: &[Vec<u8>]) -> Vec<u64> {
    let after = snapshot(mem);
    let mut changed = Vec::new();
    for ((&(base, _), old), new) in REGIONS.iter().zip(before).zip(&after) {
        for (offset, (a, b)) in old.iter().zip(new).enumerate() {
            if a != b {
                changed.push(base + offset as u64);
            }
        }
    }
    changed
}

/// Half-open guest ranges the device is allowed to write.
#[derive(Default, Debug, Clone)]
pub struct Allowed(pub Vec<(u64, u64)>);

impl Allowed {
    pub fn add(&mut self, addr: u64, len: u64) {
        if len > 0 {
            self.0.push((addr, addr.saturating_add(len)));
        }
    }
    pub fn contains(&self, addr: u64) -> bool {
        self.0
            .iter()
            .any(|&(start, end)| (start..end).contains(&addr))
    }
    /// The used ring (flags, idx, entries) and the trailing avail_event.
    pub fn used_ring(&mut self, used: u64, size: u16) {
        self.add(used, 4 + 8 * u64::from(size) + 2);
    }
}

pub fn assert_writes_within(mem: &GuestMemoryMmap, before: &[Vec<u8>], allowed: &Allowed) {
    for addr in changed_addresses(mem, before) {
        assert!(
            allowed.contains(addr),
            "device wrote guest byte {addr:#x} outside the used ring and the \
             device-writable buffers it was given: {allowed:x?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Virtqueue layout.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub struct Rings {
    pub size: u16,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
}

impl Rings {
    pub fn fixed(size: u16) -> Self {
        Self {
            size,
            desc: DESC,
            avail: AVAIL,
            used: USED,
        }
    }
}

pub fn write_descriptor(mem: &GuestMemoryMmap, rings: &Rings, index: u16, desc: Descriptor) {
    let addr = rings.desc.wrapping_add(u64::from(index) * 16);
    let _ = mem.write_obj(desc, GuestAddress(addr));
}

/// Publish `heads` after `start`: ring slots `start..start+len`, idx = end.
pub fn publish(mem: &GuestMemoryMmap, rings: &Rings, start: u16, heads: &[u16], flags: u16) {
    let size = rings.size.max(1);
    for (i, head) in heads.iter().enumerate() {
        let slot = start.wrapping_add(i as u16) % size;
        let addr = rings.avail.wrapping_add(4 + 2 * u64::from(slot));
        let _ = mem.write_obj(*head, GuestAddress(addr));
    }
    let idx = start.wrapping_add(heads.len() as u16);
    let _ = mem.write_obj(flags, GuestAddress(rings.avail));
    let _ = mem.write_obj(idx, GuestAddress(rings.avail.wrapping_add(2)));
}

pub fn set_avail_idx(mem: &GuestMemoryMmap, rings: &Rings, idx: u16) {
    let _ = mem.write_obj(idx, GuestAddress(rings.avail.wrapping_add(2)));
}

pub fn set_used_event(mem: &GuestMemoryMmap, rings: &Rings, value: u16) {
    let addr = rings.avail.wrapping_add(4 + 2 * u64::from(rings.size));
    let _ = mem.write_obj(value, GuestAddress(addr));
}

pub fn used_idx(mem: &GuestMemoryMmap, rings: &Rings) -> u16 {
    mem.read_obj(GuestAddress(rings.used + 2)).unwrap_or(0)
}

/// The used ring entries `from..to` (wrapping) as (id, len).
pub fn used_entries(mem: &GuestMemoryMmap, rings: &Rings, from: u16, to: u16) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut i = from;
    while i != to {
        let slot = u64::from(i % rings.size);
        let addr = rings.used + 4 + 8 * slot;
        let id: u32 = mem.read_obj(GuestAddress(addr)).unwrap_or(u32::MAX);
        let len: u32 = mem.read_obj(GuestAddress(addr + 4)).unwrap_or(u32::MAX);
        out.push((id, len));
        i = i.wrapping_add(1);
    }
    out
}

// ---------------------------------------------------------------------------
// Value strategies, biased to boundaries.
// ---------------------------------------------------------------------------

pub fn boundary_addresses() -> Vec<u64> {
    vec![
        0,
        1,
        0xFFFF,
        R0.1 - 1,
        R0.1,
        R1.0 + R1.1 - 16,
        R1.0 + R1.1 - 1,
        R1.0 + R1.1,
        R2.0 - 1,
        R2.0,
        R2.0 + R2.1 - 1,
        R2.0 + R2.1,
        u64::from(u32::MAX),
        1 << 32,
        u64::MAX - 15,
        u64::MAX,
    ]
}

/// A guest-physical address: mostly a buffer in RAM, sometimes a boundary,
/// the hole, or the top of the address space.
pub fn guest_addr() -> impl Strategy<Value = u64> {
    prop_oneof![
        6 => BUFFERS..(R1.0 + R1.1),
        2 => R2.0..(R2.0 + R2.1),
        2 => prop::sample::select(boundary_addresses()),
        1 => (0u64..64).prop_map(|k| u64::MAX - k),
        1 => any::<u64>(),
    ]
}

pub fn desc_len() -> impl Strategy<Value = u32> {
    prop_oneof![
        6 => 0u32..0x2000,
        2 => prop::sample::select(vec![
            0,
            1,
            15,
            16,
            17,
            44,
            4096,
            0x1_0000,
            MAX_DESC_LEN - 1,
            MAX_DESC_LEN,
            MAX_DESC_LEN + 1,
            u32::MAX - 1,
            u32::MAX,
        ]),
        1 => any::<u32>(),
    ]
}

pub fn desc_flags_strategy() -> impl Strategy<Value = u16> {
    use desc_flags::{INDIRECT, NEXT, WRITE};
    prop_oneof![
        6 => prop::sample::select(vec![0, NEXT, WRITE, NEXT | WRITE]),
        1 => prop::sample::select(vec![INDIRECT, INDIRECT | NEXT, INDIRECT | WRITE]),
        1 => any::<u16>(),
    ]
}

/// A descriptor index for a queue of `size`: mostly valid, sometimes not.
pub fn desc_index(size: u16) -> impl Strategy<Value = u16> {
    prop_oneof![
        6 => 0..size.max(1),
        1 => prop::sample::select(vec![size, size.wrapping_add(1), 0x7FFF, 0x8000, u16::MAX]),
        1 => any::<u16>(),
    ]
}

pub fn queue_size() -> impl Strategy<Value = u16> {
    prop_oneof![
        8 => prop::sample::select(vec![1u16, 2, 4, 8, 16, 32, 64, 128, 256]),
        1 => prop::sample::select(vec![512u16, 1024]),
        1 => prop::sample::select(vec![0u16, 3, 255, 257, 1023, 2048, 0x8000, u16::MAX]),
    ]
}

pub fn interesting_u32() -> impl Strategy<Value = u32> {
    prop_oneof![
        3 => 0u32..16,
        2 => prop::sample::select(vec![
            0x7F, 0x80, 0xFF, 0x100, 0x101, 0x200, 0x400, 0x401, 0xFFFF, 0x1_0000, 0x7FFF_FFFF,
            0x8000_0000, 0xFFFF_FFFE, 0xFFFF_FFFF,
        ]),
        2 => any::<u32>(),
    ]
}

/// One fully random descriptor table entry for a queue of `size`.
pub fn any_descriptor(size: u16) -> impl Strategy<Value = Descriptor> {
    (
        guest_addr(),
        desc_len(),
        desc_flags_strategy(),
        desc_index(size),
    )
        .prop_map(|(addr, len, flags, next)| Descriptor {
            addr,
            len,
            flags,
            next,
        })
}

/// Byte mutations applied to an encoded value.
#[derive(Debug, Clone)]
pub enum Mutation {
    Flip { at: usize, bit: u8 },
    Set { at: usize, value: u8 },
    Truncate { at: usize },
    Insert { at: usize, value: u8 },
    Remove { at: usize },
}

pub fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        4 => (any::<usize>(), 0u8..8).prop_map(|(at, bit)| Mutation::Flip { at, bit }),
        4 => (any::<usize>(), prop::sample::select(vec![0u8, 1, 0x7F, 0x80, 0xFF]))
            .prop_map(|(at, value)| Mutation::Set { at, value }),
        2 => (any::<usize>(), any::<u8>()).prop_map(|(at, value)| Mutation::Set { at, value }),
        1 => any::<usize>().prop_map(|at| Mutation::Truncate { at }),
        1 => (any::<usize>(), any::<u8>()).prop_map(|(at, value)| Mutation::Insert { at, value }),
        1 => any::<usize>().prop_map(|at| Mutation::Remove { at }),
    ]
}

pub fn apply_mutations(bytes: &mut Vec<u8>, mutations: &[Mutation]) {
    for mutation in mutations {
        let len = bytes.len();
        match *mutation {
            Mutation::Flip { at, bit } if len > 0 => bytes[at % len] ^= 1 << bit,
            Mutation::Set { at, value } if len > 0 => bytes[at % len] = value,
            Mutation::Truncate { at } => bytes.truncate(at % (len + 1)),
            Mutation::Insert { at, value } => bytes.insert(at % (len + 1), value),
            Mutation::Remove { at } if len > 0 => {
                bytes.remove(at % len);
            }
            _ => {}
        }
    }
}
