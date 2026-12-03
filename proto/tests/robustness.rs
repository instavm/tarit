//! Property-based robustness tests for the chunk-integrity manifest (the
//! durable snapshot manifest and the live-snapshot sidecar share this
//! encoding) and for PTY stream frames.
//!
//! Raise case counts with `PROPTEST_CASES=<n>`; see "Robustness tests" in
//! vmm/README.md.

use proptest::prelude::*;
use proptest::test_runner::Config;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use tarit_proto::{
    read_frame, write_frame, ArtifactIntegrity, ArtifactKind, IntegrityManifest, MAX_FRAME_LEN,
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

const CHUNK_SIZES: [u32; 5] = [4096, 8192, 64 * 1024, 1024 * 1024, 4 * 1024 * 1024];

fn artifact(kind: ArtifactKind, chunk_size: u32) -> impl Strategy<Value = ArtifactIntegrity> {
    let max = u64::from(chunk_size) * 24;
    prop_oneof![
        Just(0u64),
        1..max,
        Just(u64::from(chunk_size)),
        Just(u64::from(chunk_size) + 1)
    ]
    .prop_flat_map(move |len| {
        let chunks = len.div_ceil(u64::from(chunk_size)) as usize;
        prop::collection::vec(any::<[u8; 32]>(), chunks).prop_map(move |chunk_hashes| {
            ArtifactIntegrity {
                kind,
                len,
                chunk_hashes,
            }
        })
    })
}

/// A manifest `encode` accepts: one RAM, one metadata, maybe one overlay, in
/// any order, with an ascending working set over the RAM chunks.
fn manifest() -> impl Strategy<Value = IntegrityManifest> {
    prop::sample::select(CHUNK_SIZES.to_vec())
        .prop_flat_map(|chunk_size| {
            (
                Just(chunk_size),
                artifact(ArtifactKind::Ram, chunk_size),
                artifact(ArtifactKind::SnapshotMetadata, chunk_size),
                prop::option::of(artifact(ArtifactKind::Overlay, chunk_size)),
                any::<u64>(),
                any::<u64>(),
            )
        })
        .prop_map(|(chunk_size, ram, meta, overlay, order, picks)| {
            let ram_chunks = ram.chunk_hashes.len();
            let mut artifacts = vec![ram, meta];
            artifacts.extend(overlay);
            let n = artifacts.len();
            artifacts.rotate_left((order % n as u64) as usize);
            if order & 0x100 != 0 {
                artifacts.swap(0, n - 1);
            }
            let working_set = (0..ram_chunks as u32)
                .filter(|i| picks >> (i % 64) & 1 == 1)
                .collect();
            IntegrityManifest {
                chunk_size,
                artifacts,
                working_set,
            }
        })
}

fn edits() -> impl Strategy<Value = Vec<(u8, usize, u8)>> {
    prop::collection::vec(
        (
            any::<u8>(),
            any::<usize>(),
            prop_oneof![Just(0u8), Just(0xFF), Just(1), any::<u8>()],
        ),
        1..6,
    )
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

/// The largest allocation decode may make: proportional to the input, plus
/// the up-front `Vec::with_capacity(artifact_count)` (at most 65535 entries).
fn decode_allocation_bound(input_len: usize) -> usize {
    8 * input_len + 65535 * std::mem::size_of::<ArtifactIntegrity>() + 4096
}

proptest! {
    #![proptest_config(config(512))]

    #[test]
    fn manifest_round_trips(manifest in manifest()) {
        let bytes = manifest.encode().unwrap();
        prop_assert_eq!(IntegrityManifest::decode(&bytes).unwrap(), manifest);
    }

    /// Decode accepts only canonical encodings: anything it accepts
    /// re-encodes to the same bytes, so two manifests cannot share a digest
    /// but differ in meaning.
    #[test]
    fn manifest_decode_rejects_or_is_canonical(
        manifest in manifest(),
        edits in edits(),
        raw in prop::collection::vec(any::<u8>(), 0..96),
        use_raw in prop::bool::weighted(0.15),
    ) {
        let mut bytes = if use_raw {
            let mut b = b"TIMF".to_vec();
            b.extend(raw);
            b
        } else {
            manifest.encode().unwrap()
        };
        mutate(&mut bytes, &edits);
        let (decoded, largest) = largest_allocation(|| IntegrityManifest::decode(&bytes));
        prop_assert!(largest <= decode_allocation_bound(bytes.len()), "largest allocation {}", largest);
        if let Ok(decoded) = decoded {
            prop_assert_eq!(decoded.encode().unwrap(), bytes);
            prop_assert!(decoded.artifact(ArtifactKind::Ram).is_some());
        }
    }

    #[test]
    fn manifest_decode_survives_any_bytes(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let (_, largest) = largest_allocation(|| IntegrityManifest::decode(&bytes));
        prop_assert!(largest <= decode_allocation_bound(bytes.len()));
    }

    /// Header fields at their extremes: chunk sizes, artifact counts and
    /// lengths whose chunk count overflows.
    #[test]
    fn manifest_header_extremes(
        version in prop_oneof![Just(1u16), Just(2u16), any::<u16>()],
        count in prop_oneof![Just(0u16), Just(1), Just(3), Just(u16::MAX), any::<u16>()],
        chunk_size in prop_oneof![prop::sample::select(CHUNK_SIZES.to_vec()), Just(0u32), Just(4095), Just(u32::MAX), any::<u32>()],
        kind in prop_oneof![1u8..=3, any::<u8>()],
        len in prop_oneof![Just(u64::MAX), Just(u64::MAX - 4095), Just(1u64 << 40), any::<u64>()],
        encoded_count in prop_oneof![Just(u64::MAX), Just(1u64 << 59), any::<u64>()],
        tail in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let mut bytes = b"TIMF".to_vec();
        bytes.extend(version.to_le_bytes());
        bytes.extend(count.to_le_bytes());
        bytes.extend(chunk_size.to_le_bytes());
        bytes.push(kind);
        bytes.extend([0u8; 7]);
        bytes.extend(len.to_le_bytes());
        bytes.extend(encoded_count.to_le_bytes());
        bytes.extend(tail);
        let (decoded, largest) = largest_allocation(|| IntegrityManifest::decode(&bytes));
        prop_assert!(largest <= decode_allocation_bound(bytes.len()), "largest allocation {}", largest);
        if let Ok(decoded) = decoded {
            prop_assert_eq!(decoded.encode().unwrap(), bytes);
        }
    }

    #[test]
    fn pty_frames_round_trip(frame_type in any::<u8>(), payload in prop::collection::vec(any::<u8>(), 0..512)) {
        let mut buf = Vec::new();
        write_frame(&mut buf, frame_type, &payload).unwrap();
        let frame = read_frame(&mut &buf[..]).unwrap();
        prop_assert_eq!(frame.frame_type, frame_type);
        prop_assert_eq!(frame.payload, payload);
    }

    /// A frame header claiming more than the stream holds fails; the claim
    /// is capped at MAX_FRAME_LEN before anything is allocated.
    #[test]
    fn pty_frame_lengths_are_capped(
        frame_type in any::<u8>(),
        claimed in prop_oneof![0u32..1024, Just(MAX_FRAME_LEN as u32), Just(MAX_FRAME_LEN as u32 + 1), Just(u32::MAX)],
        body in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let mut buf = vec![frame_type];
        buf.extend(claimed.to_be_bytes());
        buf.extend(&body);
        let (result, largest) = largest_allocation(|| read_frame(&mut &buf[..]));
        prop_assert!(largest <= MAX_FRAME_LEN);
        match result {
            Ok(frame) => prop_assert_eq!(&frame.payload[..], &body[..claimed as usize]),
            Err(_) => prop_assert!(claimed as usize > body.len()),
        }
    }
}

/// Unmutated manifests and their sidecar form decode, so the properties
/// above do not pass only because everything is rejected.
#[test]
fn version_1_and_2_manifests_decode() {
    let ram = ArtifactIntegrity {
        kind: ArtifactKind::Ram,
        len: 3 * 65536,
        chunk_hashes: vec![[1; 32]; 3],
    };
    let meta = ArtifactIntegrity {
        kind: ArtifactKind::SnapshotMetadata,
        len: 10,
        chunk_hashes: vec![[2; 32]],
    };
    for working_set in [vec![], vec![0, 2]] {
        let m = IntegrityManifest {
            chunk_size: 65536,
            artifacts: vec![meta.clone(), ram.clone()],
            working_set,
        };
        assert_eq!(IntegrityManifest::decode(&m.encode().unwrap()).unwrap(), m);
    }
}
