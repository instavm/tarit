//! Property-based robustness tests for snapshot input: the device-state blob,
//! snapshot validation and diff application must reject malformed input
//! with an error, never panic, and never allocate beyond their stated bounds.
//!
//! Raise case counts with `PROPTEST_CASES=<n>`; see "Robustness tests" in
//! vmm/README.md.

use proptest::prelude::*;
use proptest::test_runner::Config;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use vmm_memory_backend::dirty::DirtyBitmap;
use vmm_snapshot::crc::crc32;
use vmm_snapshot::diff::{
    build_diff, try_apply_diffs, DiffError, DiffSnapshot, PageDelta, MAX_DIFF_APPLY_BYTES,
};
use vmm_snapshot::format::{Snapshot, SnapshotMeta, MAGIC, VERSION};
use vmm_snapshot::restore::{validate, RestoreError};
use vmm_snapshot::snapshot::{create, SnapshotInput};
use vmm_snapshot::state::{
    DeviceStateBlob, StateError, MAX_DEVICE_STATE_ENTRIES, MAX_DEVICE_STATE_ENTRY_BYTES,
    MAX_DEVICE_STATE_KEY_BYTES, SCHEMA_VERSION,
};

fn config(default_cases: u32) -> Config {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|c| *c > 0)
        .unwrap_or(default_cases);
    Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    }
}

struct Tracking;
thread_local! {
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}
fn note(size: usize) {
    let _ = LARGEST.try_with(|l| l.set(l.get().max(size)));
}
// SAFETY: forwards to `System`; records sizes in a const thread-local Cell.
unsafe impl GlobalAlloc for Tracking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: caller's contract.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: caller's contract.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: caller's contract.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        // SAFETY: caller's contract.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}
#[global_allocator]
static ALLOCATOR: Tracking = Tracking;

fn largest_allocation<R>(f: impl FnOnce() -> R) -> (R, usize) {
    LARGEST.with(|l| l.set(0));
    let r = f();
    (r, LARGEST.with(Cell::get))
}

fn mutate(bytes: &mut Vec<u8>, edits: &[(u8, usize, u8)]) {
    for &(kind, at, value) in edits {
        let len = bytes.len();
        match kind % 5 {
            0 if len > 0 => bytes[at % len] ^= 1 << (value % 8),
            1 if len > 0 => bytes[at % len] = value,
            2 => bytes.truncate(at % (len + 1)),
            3 => bytes.insert(at % (len + 1), value),
            4 if len > 0 => {
                bytes.remove(at % len);
            }
            _ => {}
        }
    }
}

fn edits() -> impl Strategy<Value = Vec<(u8, usize, u8)>> {
    prop::collection::vec(
        (
            any::<u8>(),
            any::<usize>(),
            prop_oneof![Just(0u8), Just(0xFF), Just(0x80), any::<u8>()],
        ),
        1..6,
    )
}

fn blob() -> impl Strategy<Value = DeviceStateBlob> {
    let key = prop_oneof![
        "[a-z:_]{0,40}".prop_map(String::from),
        Just("k".repeat(MAX_DEVICE_STATE_KEY_BYTES)),
    ];
    prop::collection::btree_map(key, prop::collection::vec(any::<u8>(), 0..64), 0..8).prop_map(
        |entries| DeviceStateBlob {
            schema_version: SCHEMA_VERSION,
            entries,
        },
    )
}

/// postcard varint for a length.
fn varint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (n & 0x7F) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

proptest! {
    #![proptest_config(config(512))]

    #[test]
    fn state_blob_round_trips(blob in blob()) {
        let bytes = blob.to_bytes().unwrap();
        prop_assert_eq!(DeviceStateBlob::from_bytes(&bytes).unwrap(), blob);
    }

    #[test]
    fn state_blob_decode_rejects_or_respects_bounds(
        blob in blob(),
        edits in edits(),
        raw in prop::collection::vec(any::<u8>(), 0..64),
        use_raw in prop::bool::weighted(0.2),
    ) {
        let mut bytes = if use_raw { raw } else { blob.to_bytes().unwrap() };
        mutate(&mut bytes, &edits);
        let (decoded, largest) = largest_allocation(|| DeviceStateBlob::from_bytes(&bytes));
        // Sequences are pre-sized by serde's cautious hint (<= 1 MiB).
        prop_assert!(largest <= (1 << 20) + 64 * bytes.len(), "largest allocation {}", largest);
        if let Ok(decoded) = decoded {
            prop_assert_eq!(decoded.schema_version, SCHEMA_VERSION);
            prop_assert!(decoded.entries.len() <= MAX_DEVICE_STATE_ENTRIES);
            for (k, v) in &decoded.entries {
                prop_assert!(k.len() <= MAX_DEVICE_STATE_KEY_BYTES);
                prop_assert!(v.len() <= MAX_DEVICE_STATE_ENTRY_BYTES);
            }
            let again = DeviceStateBlob::from_bytes(&decoded.to_bytes().unwrap()).unwrap();
            prop_assert_eq!(again, decoded);
        }
    }

    /// Length prefixes claiming far more than the input holds fail fast.
    #[test]
    fn state_blob_huge_length_prefixes_fail_cheaply(
        claimed in prop_oneof![Just(u64::from(u32::MAX)), Just(u64::MAX >> 1), 1u64 << 20..1u64 << 40],
        position in 0u8..3,
    ) {
        // schema_version (varint 1), entry count, key length, value length.
        let mut bytes = varint(u64::from(SCHEMA_VERSION));
        match position {
            0 => bytes.extend(varint(claimed)),
            1 => { bytes.extend(varint(1)); bytes.extend(varint(claimed)); }
            _ => { bytes.extend(varint(1)); bytes.extend(varint(1)); bytes.push(b'k'); bytes.extend(varint(claimed)); }
        }
        bytes.extend_from_slice(&[0u8; 16]);
        let (decoded, largest) = largest_allocation(|| DeviceStateBlob::from_bytes(&bytes));
        prop_assert!(decoded.is_err());
        prop_assert!(largest <= 1 << 20, "largest allocation {}", largest);
    }

    #[test]
    fn snapshot_validation_matches_its_fields(
        state in prop::collection::vec(any::<u8>(), 0..64),
        mem in prop::collection::vec(any::<u8>(), 0..256),
        diff in any::<bool>(),
        field in 0u8..8,
        value in any::<u64>(),
    ) {
        let mut snap = create(SnapshotInput { state_blob: &state, mem: &mem, diff });
        prop_assert!(validate(&snap).is_ok());
        match field {
            0 => snap.meta.magic = (value as u32).to_le_bytes(),
            1 => snap.meta.version = value as u16,
            2 => snap.meta.state_len = value,
            3 => snap.meta.mem_len = value,
            4 => snap.meta.state_crc = value as u32,
            5 => snap.meta.mem_crc = value as u32,
            6 => snap.state.truncate(value as usize % (state.len() + 1)),
            _ => snap.meta.flags = value as u16,
        }
        let expect_ok = snap.meta.magic == *MAGIC
            && snap.meta.version == VERSION
            && snap.meta.state_len == snap.state.len() as u64
            && snap.meta.mem_len == snap.mem.len() as u64
            && snap.meta.state_crc == crc32(&snap.state)
            && snap.meta.mem_crc == crc32(&snap.mem);
        prop_assert_eq!(validate(&snap).is_ok(), expect_ok);
    }

    #[test]
    fn snapshot_validation_survives_any_meta(
        magic in any::<[u8; 4]>(), version in any::<u16>(), flags in any::<u16>(),
        state_len in any::<u64>(), state_crc in any::<u32>(), mem_len in any::<u64>(), mem_crc in any::<u32>(),
        state in prop::collection::vec(any::<u8>(), 0..16),
    ) {
        let snap = Snapshot {
            meta: SnapshotMeta { magic, version, flags, state_len, state_crc, mem_len, mem_crc },
            state,
            mem: Vec::new(),
        };
        let result = validate(&snap);
        if magic != *MAGIC {
            prop_assert!(matches!(result, Err(RestoreError::BadMagic { .. })), "{:?}", result);
        }
    }

    /// build_diff then apply reproduces memory byte for byte.
    #[test]
    fn diff_round_trips(
        base in prop::collection::vec(any::<u8>(), 0..6 * 4096),
        writes in prop::collection::vec((0usize..8 * 4096, any::<u8>()), 0..16),
        extra_dirty in prop::collection::vec(0u64..64, 0..4),
    ) {
        let mut current = base.clone();
        let mut dirty = DirtyBitmap::new();
        for &(at, value) in &writes {
            if at < current.len() {
                current[at] = value;
                dirty.mark(at as u64);
            }
        }
        // Dirty PFNs past the end of memory are ignored, not trusted.
        for pfn in extra_dirty {
            dirty.mark(pfn * 4096);
        }
        let diff = build_diff(&current, &dirty, vec![1, 2, 3]);
        prop_assert!(diff.pages.windows(2).all(|w| w[0].gpa < w[1].gpa));
        prop_assert_eq!(try_apply_diffs(&base, &[diff]).unwrap(), current);
    }

    /// Applying hostile page deltas: in-range pages land exactly; ranges that
    /// overflow or exceed the cap are errors. GPAs are kept to a few MiB here
    /// because the cap itself is 1 TiB (see the report).
    #[test]
    fn diff_apply_rejects_bad_ranges(
        base in prop::collection::vec(any::<u8>(), 0..4096),
        pages in prop::collection::vec(
            (prop_oneof![
                6 => 0u64..(4 << 20),
                1 => prop::sample::select(vec![
                    MAX_DIFF_APPLY_BYTES + 1,
                    u64::MAX - 1,
                    u64::MAX,
                    1u64 << 63,
                ]),
            ], prop::collection::vec(any::<u8>(), 0..64)),
            0..6,
        ),
    ) {
        let diffs: Vec<DiffSnapshot> = pages
            .iter()
            .map(|(gpa, bytes)| DiffSnapshot {
                pages: vec![PageDelta { gpa: *gpa, bytes: bytes.clone() }],
                state: Vec::new(),
            })
            .collect();
        let mut model = base.clone();
        let mut model_err = None;
        for (gpa, bytes) in &pages {
            let end = gpa.checked_add(bytes.len() as u64);
            match end {
                None => { model_err = Some(()); break; }
                Some(end) if end > MAX_DIFF_APPLY_BYTES => { model_err = Some(()); break; }
                Some(end) => {
                    let (start, end) = (*gpa as usize, end as usize);
                    if end > model.len() { model.resize(end, 0); }
                    model[start..end].copy_from_slice(bytes);
                }
            }
        }
        let (result, largest) = largest_allocation(|| try_apply_diffs(&base, &diffs));
        match (result, model_err) {
            (Ok(out), None) => prop_assert_eq!(out, model),
            (Err(DiffError::RangeOverflow { .. } | DiffError::ResizeTooLarge { .. } | DiffError::GpaTooLarge(_)), Some(())) => {
                // Earlier in-range pages (< 4 MiB + 64) may have grown the
                // image, with amortised doubling; the rejected page adds none.
                prop_assert!(largest <= (9 << 20), "rejected input allocated {} bytes", largest);
            }
            (other, expected) => prop_assert!(false, "got {:?}, model error {:?}", other.map(|v| v.len()), expected),
        }
    }
}

#[test]
fn state_blob_bounds_are_enforced_on_decode() {
    let mut entries = BTreeMap::new();
    entries.insert("k".repeat(MAX_DEVICE_STATE_KEY_BYTES + 1), vec![0u8]);
    let blob = DeviceStateBlob {
        schema_version: SCHEMA_VERSION,
        entries,
    };
    assert!(blob.to_bytes().is_err());
    // Encode by hand, bypassing the encoder's own check.
    let mut bytes = varint(u64::from(SCHEMA_VERSION));
    bytes.extend(varint(1));
    bytes.extend(varint(MAX_DEVICE_STATE_KEY_BYTES as u64 + 1));
    bytes.extend(std::iter::repeat_n(b'k', MAX_DEVICE_STATE_KEY_BYTES + 1));
    bytes.extend(varint(1));
    bytes.push(0);
    assert!(matches!(
        DeviceStateBlob::from_bytes(&bytes),
        Err(StateError::KeyTooLarge { .. })
    ));
}
