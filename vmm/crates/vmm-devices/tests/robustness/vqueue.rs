//! (a) The virtqueue walker against an in-memory guest: ring indices, chains,
//! loops, indirect descriptors and out-of-range addresses.
//!
//! Every case lays out a descriptor table and avail ring in the guest memory
//! model, runs one processor entry point, and checks:
//! - no panic, and the number of chains handled is at most the number the
//!   avail index published (at most 65535 per call);
//! - every buffer handed to the device lies in guest RAM, within the
//!   per-descriptor and per-chain limits, and no chain is longer than the
//!   queue;
//! - malformed chains (loops, indirect, out-of-range, over the limits) are
//!   never handed to the device, and well-formed ones are, in order (checked
//!   against a reference walker written from the virtio rules);
//! - the device writes guest memory only in the used ring and in buffers the
//!   guest marked device-writable.

use crate::support::*;
use proptest::prelude::*;
use std::cell::RefCell;
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};
use vmm_devices::virtio::vqueue::{
    desc_flags, is_valid_queue_size, Descriptor, QueueConfig, VirtQueueProcessor, MAX_DESC_LEN,
    MAX_SUPPORTED_QUEUE_SIZE,
};

/// vqueue.rs `MAX_CHAIN_BYTES` (private): payload-copying entry points
/// reject chains above 4 MiB.
const MAX_CHAIN_BYTES: u64 = 4 * 1024 * 1024;

type Chain = (Vec<(u64, u32)>, Vec<(u64, u32)>);

#[derive(Debug, Clone, Copy)]
pub enum Api {
    /// `process_queue_descriptors` (net TX/RX, vsock, rng, balloon, mem).
    Descriptors,
    /// `process_queue` (copies payloads, writes a status byte).
    Copying,
    /// `peek_writable` + `use_peeked` + `publish_used` (net RX, MRG_RXBUF).
    Peek { want: usize, lens: usize },
}

#[derive(Debug, Clone)]
pub struct Scenario {
    pub rings: Rings,
    /// Written at indices 0.. of the descriptor table.
    pub table: Vec<Descriptor>,
    /// Processor's last_avail_idx and last_used_idx before the call.
    pub start: u16,
    pub heads: Vec<u16>,
    /// Overrides the avail index after publishing `heads`.
    pub avail_idx: Option<u16>,
    pub event_idx: bool,
    pub used_event: u16,
    /// Rings at the fixed, non-overlapping addresses (reference model valid).
    pub fixed: bool,
}

/// Valid chains laid out back to back, then a few fields overwritten.
fn structured() -> impl Strategy<Value = Scenario> {
    let size = prop_oneof![
        8 => prop::sample::select(vec![1u16, 2, 4, 8, 16, 32, 64, 128, 256]),
        1 => Just(1024u16),
    ];
    size.prop_flat_map(|size| {
        let buffer = (guest_addr(), 0u32..0x2000, any::<bool>());
        let chain = prop::collection::vec(buffer, 1..=4);
        let chains = prop::collection::vec(chain, 0..=12);
        let edit = (0..size, 0u8..4, any_descriptor(size));
        let edits = prop::collection::vec(edit, 0..=4);
        (
            Just(size),
            chains,
            edits,
            any::<u16>(),
            any::<bool>(),
            any::<u16>(),
            prop::option::weighted(0.1, any::<u16>()),
        )
    })
    .prop_map(
        |(size, chains, edits, start, event_idx, used_event, avail_idx)| {
            let mut table = Vec::new();
            let mut heads = Vec::new();
            for chain in chains {
                if table.len() + chain.len() > usize::from(size) {
                    break;
                }
                heads.push(table.len() as u16);
                let last = chain.len() - 1;
                // Readable descriptors must precede writable ones.
                let mut chain = chain;
                chain.sort_by_key(|&(_, _, write)| write);
                for (i, (addr, len, write)) in chain.into_iter().enumerate() {
                    let index = table.len() as u16;
                    let mut flags = if write { desc_flags::WRITE } else { 0 };
                    if i != last {
                        flags |= desc_flags::NEXT;
                    }
                    table.push(Descriptor {
                        addr,
                        len,
                        flags,
                        next: index.wrapping_add(1),
                    });
                }
            }
            for (index, field, random) in edits {
                let index = usize::from(index);
                if index >= table.len() {
                    table.resize(index + 1, Descriptor::default());
                }
                let desc = &mut table[index];
                match field {
                    0 => desc.addr = random.addr,
                    1 => desc.len = random.len,
                    2 => desc.flags = random.flags,
                    _ => desc.next = random.next,
                }
            }
            Scenario {
                rings: Rings::fixed(size),
                table,
                start,
                heads,
                avail_idx,
                event_idx,
                used_event,
                fixed: true,
            }
        },
    )
}

/// A random descriptor table, ring contents and (sometimes) ring addresses.
fn chaos() -> impl Strategy<Value = Scenario> {
    queue_size()
        .prop_flat_map(|size| {
            let table = prop::collection::vec(any_descriptor(size), 0..=64);
            let heads = prop::collection::vec(desc_index(size), 0..=48);
            let avail_idx = prop::option::weighted(
                0.3,
                prop_oneof![
                    any::<u16>(),
                    prop::sample::select(vec![size, size.wrapping_add(1), 0x8000, u16::MAX]),
                ],
            );
            let rings = prop_oneof![
                3 => Just(Rings::fixed(size)),
                1 => (guest_addr(), guest_addr(), guest_addr()).prop_map(move |(desc, avail, used)| {
                    Rings { size, desc, avail, used }
                }),
            ];
            (
                rings,
                table,
                heads,
                any::<u16>(),
                avail_idx,
                any::<bool>(),
                any::<u16>(),
            )
        })
        .prop_map(
            |(rings, table, heads, start, avail_idx, event_idx, used_event)| {
                let fixed = rings.desc == DESC && rings.avail == AVAIL && rings.used == USED;
                Scenario {
                    rings,
                    table,
                    start,
                    heads,
                    avail_idx,
                    event_idx,
                    used_event,
                    fixed,
                }
            },
        )
}

pub fn scenario() -> impl Strategy<Value = Scenario> {
    prop_oneof![structured(), chaos()]
}

fn api() -> impl Strategy<Value = Api> {
    prop_oneof![
        2 => Just(Api::Descriptors),
        1 => Just(Api::Copying),
        1 => (
            prop_oneof![0usize..0x4000, Just(usize::MAX), Just(1usize << 20)],
            0usize..=8,
        )
            .prop_map(|(want, lens)| Api::Peek { want, lens }),
    ]
}

pub fn lay_out(mem: &GuestMemoryMmap, s: &Scenario) -> u16 {
    for (index, desc) in s.table.iter().enumerate() {
        write_descriptor(mem, &s.rings, index as u16, *desc);
    }
    if s.rings.size > 0 {
        publish(mem, &s.rings, s.start, &s.heads, 0);
    }
    let avail_idx = s
        .avail_idx
        .unwrap_or(s.start.wrapping_add(s.heads.len() as u16));
    set_avail_idx(mem, &s.rings, avail_idx);
    set_used_event(mem, &s.rings, s.used_event);
    avail_idx
}

pub fn queue_config(rings: &Rings) -> QueueConfig {
    QueueConfig {
        size: rings.size,
        desc_table_addr: rings.desc,
        avail_ring_addr: rings.avail,
        used_ring_addr: rings.used,
        ready: true,
    }
}

/// Whether the queue is usable at all: a valid size and rings in RAM.
pub fn usable(mem: &GuestMemoryMmap, rings: &Rings, event_idx: bool) -> bool {
    let size = u64::from(rings.size);
    let [desc, avail, used] = ring_areas(rings, event_idx);
    is_valid_queue_size(rings.size, MAX_SUPPORTED_QUEUE_SIZE)
        && in_memory(mem, rings.desc, 16 * size)
        && in_memory(mem, rings.avail, 4 + 2 * size)
        && in_memory(mem, rings.used, 4 + 8 * size)
        // The device runs no queue whose areas overlap (virtio 1.2, 2.7).
        && !overlaps(desc, avail)
        && !overlaps(desc, used)
        && !overlaps(avail, used)
}

/// The queue's own areas: descriptor table, avail ring and used ring, with
/// their EVENT_IDX fields.
fn ring_areas(rings: &Rings, event_idx: bool) -> [(u64, u64); 3] {
    let size = u64::from(rings.size);
    let event = if event_idx { 2 } else { 0 };
    [
        (rings.desc, size * 16),
        (rings.avail, 4 + event + size * 2),
        (rings.used, 4 + event + size * 8),
    ]
}

/// Whether two (address, length) ranges share a byte.
fn overlaps(a: (u64, u64), b: (u64, u64)) -> bool {
    a.1 > 0 && b.1 > 0 && a.0 < b.0.saturating_add(b.1) && b.0 < a.0.saturating_add(a.1)
}

/// Whether a device-writable buffer lies on one of the queue's own areas:
/// the device rejects such a chain, since filling it would rewrite the rings.
fn on_rings(rings: &Rings, event_idx: bool, addr: u64, len: u32) -> bool {
    ring_areas(rings, event_idx)
        .iter()
        .any(|&area| overlaps(area, (addr, u64::from(len))))
}

/// Reference chain walk (virtio 1.x 2.7.5 + this VMM's documented limits):
/// no indirect descriptors (not negotiated), every index below the queue
/// size, at most `size` descriptors, readable buffers before writable ones
/// is NOT required here (the device classifies each one), each buffer in
/// RAM, and the strict payload limits.
pub fn model_walk(
    mem: &GuestMemoryMmap,
    rings: &Rings,
    event_idx: bool,
    head: u16,
) -> Option<Chain> {
    let size = rings.size;
    let mut index = head;
    let (mut readable, mut writable) = (Vec::new(), Vec::new());
    let mut total = 0u64;
    let mut count = 0usize;
    loop {
        if index >= size || count >= usize::from(size) {
            return None;
        }
        let addr = rings.desc.checked_add(u64::from(index) * 16)?;
        let desc: Descriptor = mem.read_obj(GuestAddress(addr)).ok()?;
        if desc.flags & desc_flags::INDIRECT != 0 || desc.len > MAX_DESC_LEN {
            return None;
        }
        total += u64::from(desc.len);
        if total > MAX_CHAIN_BYTES || !in_memory(mem, desc.addr, u64::from(desc.len)) {
            return None;
        }
        if desc.flags & desc_flags::WRITE != 0 {
            if on_rings(rings, event_idx, desc.addr, desc.len) {
                return None;
            }
            writable.push((desc.addr, desc.len));
        } else {
            readable.push((desc.addr, desc.len));
        }
        count += 1;
        if desc.flags & desc_flags::NEXT == 0 {
            return Some((readable, writable));
        }
        index = desc.next;
    }
}

fn model_head(mem: &GuestMemoryMmap, rings: &Rings, position: u16) -> u16 {
    let slot = u64::from(position % rings.size);
    mem.read_obj(GuestAddress(rings.avail + 4 + 2 * slot))
        .unwrap()
}

/// Model of the chains `process_queue_descriptors` hands over, in order.
fn model_chains(mem: &GuestMemoryMmap, s: &Scenario, avail_idx: u16) -> Vec<Chain> {
    let mut out = Vec::new();
    let mut position = s.start;
    while position != avail_idx {
        let head = model_head(mem, &s.rings, position);
        if let Some(chain) = model_walk(mem, &s.rings, s.event_idx, head) {
            out.push(chain);
        }
        position = position.wrapping_add(1);
    }
    out
}

pub fn check_chain_bounds(
    mem: &GuestMemoryMmap,
    size: u16,
    readable: &[(u64, u32)],
    writable: &[(u64, u32)],
) {
    let count = readable.len() + writable.len();
    assert!(
        count >= 1 && count <= usize::from(size),
        "chain of {count} descriptors in a queue of {size}"
    );
    let mut total = 0u64;
    for &(addr, len) in readable.iter().chain(writable) {
        assert!(len <= MAX_DESC_LEN, "descriptor len {len} over the limit");
        assert!(
            in_memory(mem, addr, u64::from(len)),
            "buffer {addr:#x}+{len} outside guest RAM"
        );
        total += u64::from(len);
    }
    assert!(
        total <= MAX_CHAIN_BYTES,
        "chain of {total} bytes over the limit"
    );
}

fn run(s: &Scenario, api: Api) {
    let mem = guest_memory();
    let avail_idx = lay_out(&mem, s);
    let before = snapshot(&mem);
    let delta = avail_idx.wrapping_sub(s.start);
    // A driver has at most a ring's worth outstanding (virtio 1.2, 2.7); the
    // device consumes nothing from a ring whose avail index runs further.
    let is_usable = usable(&mem, &s.rings, s.event_idx) && delta <= s.rings.size;
    let mut processor =
        VirtQueueProcessor::new_with_indices(queue_config(&s.rings), s.start, s.start);
    processor.set_event_idx(s.event_idx);

    // The used ring is the area the guest gave the device to write, even
    // while the rest of the queue is invalid (`publish_used` stores the
    // unchanged used index there; vm-memory bounds-checks it).
    let mut allowed = Allowed::default();
    allowed.used_ring(s.rings.used, s.rings.size);

    match api {
        Api::Descriptors => {
            let seen = RefCell::new(Vec::<Chain>::new());
            let processed = processor.process_queue_descriptors(&mem, |readable, writable| {
                seen.borrow_mut()
                    .push((readable.to_vec(), writable.to_vec()));
                Some(
                    writable
                        .iter()
                        .map(|&(_, len)| len)
                        .fold(0u32, u32::saturating_add),
                )
            });
            let seen = seen.into_inner();
            assert_eq!(processed, seen.len());
            assert!(
                processed <= usize::from(delta),
                "{processed} chains handled, {delta} published"
            );
            for (readable, writable) in &seen {
                check_chain_bounds(&mem, s.rings.size, readable, writable);
            }
            if is_usable {
                assert_eq!(
                    processor.avail_idx(),
                    avail_idx,
                    "published chains left unconsumed"
                );
                assert_eq!(processor.used_idx(), s.start.wrapping_add(processed as u16));
                if s.fixed {
                    assert_eq!(used_idx(&mem, &s.rings), processor.used_idx());
                    assert_eq!(
                        seen,
                        model_chains(&mem, s, avail_idx),
                        "chains differ from the reference walk"
                    );
                }
            } else {
                assert_eq!(processed, 0);
                assert_eq!(processor.avail_idx(), s.start);
            }
        }
        Api::Copying => {
            let seen = RefCell::new(Vec::<(usize, usize)>::new());
            let processed = processor.process_queue(&mem, |readable, writable| {
                seen.borrow_mut().push((readable.len(), writable.len()));
                0
            });
            let seen = seen.into_inner();
            assert_eq!(processed, seen.len());
            assert!(processed <= usize::from(delta));
            if is_usable && s.fixed {
                let model = model_chains(&mem, s, avail_idx);
                let model_sizes: Vec<(usize, usize)> = model
                    .iter()
                    .map(|(r, w)| {
                        let readable = r.iter().map(|&(_, len)| len as usize).sum();
                        let data = w
                            .iter()
                            .take(w.len().saturating_sub(1))
                            .map(|&(_, len)| len as usize)
                            .sum();
                        (readable, data)
                    })
                    .collect();
                // The model reads the table once; a device-writable buffer
                // placed over the rings legitimately changes later chains.
                let rings_untouched =
                    model
                        .iter()
                        .flat_map(|(_, w)| w.iter())
                        .all(|&(addr, len)| {
                            addr >= BUFFERS || addr.saturating_add(u64::from(len)) <= DESC
                        });
                if rings_untouched {
                    assert_eq!(
                        seen, model_sizes,
                        "payload sizes differ from the reference walk"
                    );
                }
                for (_, writable) in &model {
                    for &(addr, len) in writable {
                        allowed.add(addr, u64::from(len));
                    }
                }
            } else if is_usable {
                // Without the model, allow every writable buffer in the table.
                for desc in &s.table {
                    if desc.flags & desc_flags::WRITE != 0 {
                        allowed.add(desc.addr, u64::from(desc.len));
                    }
                }
            }
        }
        Api::Peek { want, lens } => {
            let peeked: Vec<_> = processor.peek_writable(&mem, want).to_vec();
            assert!(peeked.len() <= usize::from(delta.min(s.rings.size)));
            for chain in &peeked {
                assert!(!chain.buffers.is_empty());
                check_chain_bounds(&mem, s.rings.size, &[], &chain.buffers);
                assert_eq!(
                    chain.capacity,
                    chain
                        .buffers
                        .iter()
                        .map(|&(_, len)| len as usize)
                        .sum::<usize>()
                );
            }
            let lens: Vec<u32> = (0..lens as u32).collect();
            processor.use_peeked(&mem, None, &lens);
            let _ = processor.publish_used(&mem, None);
            assert!(processor.avail_idx().wrapping_sub(s.start) <= delta);
        }
    }

    assert_writes_within(&mem, &before, &allowed);
}

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn descriptor_walk_is_bounded_and_matches_the_reference(s in scenario()) {
        run(&s, Api::Descriptors);
    }

    #[test]
    fn every_processor_entry_point_survives_malformed_rings(s in scenario(), api in api()) {
        run(&s, api);
    }

}

proptest! {
    // Each case walks up to 65535 chains; a few cases suffice by default.
    #![proptest_config(config(16))]

    /// A processor rebuilt from snapshot indices far from the guest's avail
    /// index (restore of a corrupted or hostile state) does bounded work.
    #[test]
    fn restored_indices_do_bounded_work(
        size in prop::sample::select(vec![1u16, 4, 256]),
        start in any::<u16>(),
        avail in any::<u16>(),
        head in any::<u16>(),
        flags in desc_flags_strategy(),
    ) {
        let mem = guest_memory();
        let rings = Rings::fixed(size);
        for i in 0..size {
            write_descriptor(&mem, &rings, i, Descriptor { addr: BUFFERS, len: 64, flags, next: i });
            publish(&mem, &rings, i, &[head % (size + 1)], 0);
        }
        set_avail_idx(&mem, &rings, avail);
        let mut processor = VirtQueueProcessor::new_with_indices(queue_config(&rings), start, start);
        let mut calls = 0usize;
        let processed = processor.process_queue_descriptors(&mem, |_, _| { calls += 1; Some(0) });
        prop_assert_eq!(processed, calls);
        prop_assert!(calls <= usize::from(avail.wrapping_sub(start)));
        // An avail index more than a ring ahead is malformed: nothing is
        // consumed, and the next kick looks again.
        let expected = if avail.wrapping_sub(start) <= size { avail } else { start };
        prop_assert_eq!(processor.avail_idx(), expected);
    }
}

/// Unmutated well-formed chains are accepted and handed over intact, so the
/// properties above are not passing because everything is rejected.
#[test]
fn well_formed_chains_reach_the_device() {
    let mem = guest_memory();
    let rings = Rings::fixed(8);
    let chain = [
        Descriptor {
            addr: BUFFERS,
            len: 16,
            flags: desc_flags::NEXT,
            next: 1,
        },
        Descriptor {
            addr: R1.0 - 8,
            len: 16,
            flags: desc_flags::NEXT,
            next: 2,
        },
        Descriptor {
            addr: R2.0,
            len: 1,
            flags: desc_flags::WRITE,
            next: 0,
        },
    ];
    for (i, d) in chain.iter().enumerate() {
        write_descriptor(&mem, &rings, i as u16, *d);
    }
    publish(&mem, &rings, 0, &[0, 0], 0);
    let mut processor = VirtQueueProcessor::new(queue_config(&rings));
    let mut seen = Vec::new();
    let processed = processor.process_queue_descriptors(&mem, |r, w| {
        seen.push((r.to_vec(), w.to_vec()));
        Some(1)
    });
    assert_eq!(processed, 2);
    let expected: Chain = (vec![(BUFFERS, 16), (R1.0 - 8, 16)], vec![(R2.0, 1)]);
    assert_eq!(seen, vec![expected.clone(), expected]);
    assert_eq!(used_idx(&mem, &rings), 2);
    assert_eq!(used_entries(&mem, &rings, 0, 2), vec![(0, 1), (0, 1)]);
}

/// The malformed shapes each have a dedicated deterministic check: the chain
/// is dropped, the avail index still advances, and the next chain is served.
#[test]
fn malformed_chain_shapes_are_rejected_and_skipped() {
    let good = Descriptor {
        addr: BUFFERS,
        len: 8,
        flags: 0,
        next: 0,
    };
    let cases: Vec<(&str, Vec<Descriptor>)> = vec![
        (
            "self loop",
            vec![Descriptor {
                flags: desc_flags::NEXT,
                next: 0,
                ..good
            }],
        ),
        (
            "two-cycle",
            vec![
                Descriptor {
                    flags: desc_flags::NEXT,
                    next: 1,
                    ..good
                },
                Descriptor {
                    flags: desc_flags::NEXT,
                    next: 0,
                    ..good
                },
            ],
        ),
        (
            "indirect",
            vec![Descriptor {
                flags: desc_flags::INDIRECT,
                len: 16,
                ..good
            }],
        ),
        (
            "next out of range",
            vec![Descriptor {
                flags: desc_flags::NEXT,
                next: 8,
                ..good
            }],
        ),
        ("head out of range", vec![]),
        (
            "buffer in the hole",
            vec![Descriptor {
                addr: R1.0 + R1.1,
                ..good
            }],
        ),
        (
            "buffer straddles RAM end",
            vec![Descriptor {
                addr: R2.0 + R2.1 - 4,
                ..good
            }],
        ),
        (
            "buffer at top of address space",
            vec![Descriptor {
                addr: u64::MAX - 3,
                ..good
            }],
        ),
        (
            "descriptor over 1 MiB",
            vec![Descriptor {
                addr: 0,
                len: MAX_DESC_LEN + 1,
                ..good
            }],
        ),
        (
            "chain over 4 MiB",
            (0..4)
                .map(|i| Descriptor {
                    addr: 0,
                    len: MAX_DESC_LEN,
                    flags: desc_flags::NEXT,
                    next: i + 1,
                })
                .chain([Descriptor {
                    addr: 0,
                    len: 1,
                    flags: 0,
                    next: 0,
                }])
                .collect(),
        ),
    ];
    for (name, chain) in cases {
        let mem = guest_memory();
        let rings = Rings::fixed(8);
        for (i, d) in chain.iter().enumerate() {
            write_descriptor(&mem, &rings, i as u16, *d);
        }
        write_descriptor(&mem, &rings, 7, good);
        let first = if chain.is_empty() { 9 } else { 0 };
        publish(&mem, &rings, 0, &[first, 7], 0);
        let mut processor = VirtQueueProcessor::new(queue_config(&rings));
        let mut heads = Vec::new();
        processor.process_queue_descriptors(&mem, |r, _| {
            heads.push(r.to_vec());
            Some(0)
        });
        assert_eq!(
            heads,
            vec![vec![(BUFFERS, 8)]],
            "{name}: only the good chain is served"
        );
        assert_eq!(
            processor.avail_idx(),
            2,
            "{name}: the bad chain is consumed"
        );
    }
}

/// EVENT_IDX re-checks the avail index after publishing avail_event. A
/// guest vCPU that keeps publishing while the device works keeps a single
/// `process_queue_descriptors` call going. The block worker has a budget
/// for this; the unbudgeted entry point (net TX, vsock, rng, balloon, mem)
/// is checked here. See findings.rs for the result.
pub fn event_idx_refill_calls(limit: usize) -> usize {
    let mem = guest_memory();
    let rings = Rings::fixed(8);
    for i in 0..8u16 {
        write_descriptor(
            &mem,
            &rings,
            i,
            Descriptor {
                addr: BUFFERS,
                len: 16,
                flags: 0,
                next: 0,
            },
        );
        publish(&mem, &rings, i, &[i], 0);
    }
    set_avail_idx(&mem, &rings, 1);
    let mut processor = VirtQueueProcessor::new(queue_config(&rings));
    processor.set_event_idx(true);
    let mut calls = 0usize;
    let mut published = 1u16;
    processor.process_queue_descriptors(&mem, |_, _| {
        calls += 1;
        if calls < limit {
            // Another guest vCPU publishes one more buffer.
            published = published.wrapping_add(1);
            set_avail_idx(&mem, &rings, published);
        }
        Some(0)
    });
    calls
}
