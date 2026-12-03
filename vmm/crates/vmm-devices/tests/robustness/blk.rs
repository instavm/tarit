//! (b) virtio-blk: request header and segment parsing, the file backend's
//! request validation, the CoW overlay header, and whole requests driven
//! through the MMIO transport with malformed descriptor chains.

use crate::support::*;
use proptest::prelude::*;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use vm_memory::{ByteValued, Bytes, GuestAddress};
use vmm_devices::bus::MmioDevice;
use vmm_devices::virtio::blk::{req_type, status, validate_req, BlkParseError, BlkReqHeader};
use vmm_devices::virtio::blk_backend::{init_volatile_cow_overlay, BlkBackend};
use vmm_devices::virtio::blk_transport::VirtioBlkMmio;
use vmm_devices::virtio::regs::reg;
use vmm_devices::virtio::vqueue::{desc_flags, Descriptor};

const SECTORS: u64 = 64;
/// VIRTIO_BLK_T_BARRIER, accepted by the backend as a FUA write marker.
const BARRIER: u32 = 0x8000_0000;
const FEATURE_SIZE_MAX: u32 = 1 << 1;
const FEATURE_FLUSH: u32 = 1 << 9;
const FEATURE_EVENT_IDX: u32 = 1 << 29;

fn req_type_strategy() -> impl Strategy<Value = u32> {
    let known = vec![
        req_type::IN,
        req_type::OUT,
        req_type::FLUSH,
        req_type::GET_ID,
        req_type::DISCARD,
        req_type::WRITE_ZEROES,
    ];
    prop_oneof![
        6 => prop::sample::select(known.clone()),
        2 => prop::sample::select(known).prop_map(|t| t | BARRIER),
        1 => any::<u32>(),
    ]
}

fn sector_strategy() -> impl Strategy<Value = u64> {
    prop_oneof![
        4 => 0..SECTORS + 2,
        1 => prop::sample::select(vec![
            SECTORS - 1,
            SECTORS,
            u64::MAX / 512,
            u64::MAX / 512 + 1,
            u64::MAX - 1,
            u64::MAX,
        ]),
        1 => any::<u64>(),
    ]
}

fn header_strategy() -> impl Strategy<Value = BlkReqHeader> {
    (req_type_strategy(), any::<u32>(), sector_strategy()).prop_map(
        |(req_type, reserved, sector)| BlkReqHeader {
            req_type,
            reserved,
            sector,
        },
    )
}

/// A raw file backend of `SECTORS` sectors with a recognisable pattern.
fn backing(dir: &Path) -> (std::path::PathBuf, Vec<u8>) {
    let path = dir.join("disk.img");
    let content: Vec<u8> = (0..SECTORS * 512).map(|i| (i * 7 % 251) as u8).collect();
    fs::write(&path, &content).unwrap();
    (path, content)
}

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn header_parse_accepts_exactly_16_or_more_bytes(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
        match BlkReqHeader::from_bytes(&bytes) {
            None => prop_assert!(bytes.len() < BlkReqHeader::SIZE),
            Some(header) => {
                prop_assert!(bytes.len() >= BlkReqHeader::SIZE);
                // Round trip through the guest layout.
                prop_assert_eq!(header.as_slice(), &bytes[..BlkReqHeader::SIZE]);
            }
        }
    }

    #[test]
    fn header_round_trips(header in header_strategy()) {
        prop_assert_eq!(BlkReqHeader::from_bytes(header.as_slice()), Some(header));
    }

    #[test]
    fn validate_req_never_overflows(header in header_strategy(), data_len in any::<u64>(), sectors in sector_strategy()) {
        match validate_req(&header, data_len, sectors) {
            Ok(offset) => match header.req_type {
                req_type::FLUSH | req_type::GET_ID => prop_assert_eq!(offset, 0),
                req_type::IN | req_type::OUT | req_type::DISCARD | req_type::WRITE_ZEROES => {
                    let n = (data_len / 512).max(1);
                    prop_assert!(header.sector.checked_add(n).is_some_and(|end| end <= sectors));
                    prop_assert_eq!(Some(offset), header.sector.checked_mul(512));
                }
                other => prop_assert!(false, "accepted unknown request type {}", other),
            },
            Err(BlkParseError::UnknownReqType(t)) => prop_assert_eq!(t, header.req_type),
            Err(_) => {}
        }
    }

    /// The backend never touches bytes outside the device or changes its
    /// size, and every status is one of the three the spec defines.
    #[test]
    fn backend_service_stays_inside_the_device(
        header in header_strategy(),
        data_len in prop_oneof![0usize..2048, Just(SECTORS as usize * 512), Just(SECTORS as usize * 512 + 1)],
        fill in any::<u8>(),
        read_only in any::<bool>(),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let (path, content) = backing(dir.path());
        let mut backend = BlkBackend::open(&path, read_only).unwrap();
        let mut data = vec![fill; data_len];
        let st = backend.service(&header, &mut data);
        prop_assert!(matches!(st, status::OK | status::IO_ERR | status::UNSUPP));
        drop(backend);
        let after = fs::read(&path).unwrap();
        prop_assert_eq!(after.len(), content.len());
        let op = header.req_type & !BARRIER;
        if st == status::OK && op == req_type::OUT {
            prop_assert!(!read_only);
            let offset = (header.sector * 512) as usize;
            prop_assert!(offset + data_len <= content.len());
            prop_assert_eq!(&after[offset..offset + data_len], &data[..]);
            prop_assert_eq!(&after[..offset], &content[..offset]);
            prop_assert_eq!(&after[offset + data_len..], &content[offset + data_len..]);
        } else {
            prop_assert_eq!(&after, &content);
        }
        if st == status::OK && op == req_type::IN {
            let offset = (header.sector * 512) as usize;
            prop_assert_eq!(&data[..], &content[offset..offset + data_len]);
        }
    }

    /// A CoW overlay whose 4 KiB header or bitmap was corrupted is refused
    /// (or, if the corruption is benign, still serves in-range requests).
    #[test]
    fn corrupted_cow_overlay_is_refused_or_safe(
        mutations in prop::collection::vec(mutation(), 1..6),
        target in prop_oneof![Just(0usize..64), Just(0usize..4096 + 16)],
        header in header_strategy(),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let (base, _) = backing(dir.path());
        let overlay = dir.path().join("overlay.cow");
        {
            let mut file = fs::OpenOptions::new().read(true).write(true).create_new(true).open(&overlay).unwrap();
            init_volatile_cow_overlay(&mut file, &base).unwrap();
        }
        let original = fs::read(&overlay).unwrap();
        let mut bytes = original.clone();
        // Confine edits to the header (and bitmap) region so they matter.
        let mut region = bytes[..target.end.min(bytes.len())].to_vec();
        apply_mutations(&mut region, &mutations);
        bytes.splice(..target.end.min(original.len()), region);
        fs::write(&overlay, &bytes).unwrap();
        let ((), largest) = largest_allocation(|| {
            if let Ok(mut backend) = BlkBackend::open_cow(&base, &overlay) {
                let mut data = vec![0u8; 1024];
                let st = backend.service(&header, &mut data);
                assert!(matches!(st, status::OK | status::IO_ERR | status::UNSUPP));
            }
        });
        // The bitmap is sized from the base image, never from the header.
        prop_assert!(largest <= 1 << 20, "allocated {} bytes for a 32 KiB disk", largest);
    }
}

// ---------------------------------------------------------------------------
// Whole requests through the transport.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct BlkRequest {
    header: BlkReqHeader,
    /// Header descriptor length (16 normally; boundary values otherwise).
    header_len: u32,
    data: Vec<(u64, u32, bool)>,
    status_len: u32,
    status_writable: bool,
}

fn blk_request() -> impl Strategy<Value = BlkRequest> {
    let data = prop::collection::vec(
        (
            guest_addr(),
            prop_oneof![0u32..2048, desc_len()],
            any::<bool>(),
        ),
        0..=3,
    );
    (
        header_strategy(),
        prop_oneof![8 => Just(16u32), 1 => prop::sample::select(vec![0u32, 1, 15, 17, 512])],
        data,
        prop_oneof![8 => Just(1u32), 1 => prop::sample::select(vec![0u32, 2, 4096])],
        prop::bool::weighted(0.9),
    )
        .prop_map(
            |(header, header_len, data, status_len, status_writable)| BlkRequest {
                header,
                header_len,
                data,
                status_len,
                status_writable,
            },
        )
}

/// Lay the requests out as chains (header, data..., status) at fixed
/// addresses, publish them, then apply a few random descriptor edits.
fn lay_out_requests(
    mem: &vm_memory::GuestMemoryMmap,
    rings: &Rings,
    requests: &[BlkRequest],
    edits: &[(u16, u8, Descriptor)],
) -> Vec<Descriptor> {
    let mut table = Vec::new();
    let mut heads = Vec::new();
    // Headers and status bytes sit between the rings and the buffers.
    for (i, request) in requests.iter().enumerate() {
        let header_at = 0x9800 + 16 * i as u64;
        let status_at = 0x9F00 + i as u64;
        let count = 2 + request.data.len();
        if table.len() + count > usize::from(rings.size) {
            break;
        }
        heads.push(table.len() as u16);
        let _ = mem.write_obj(request.header, GuestAddress(header_at));
        let mut chain = vec![(header_at, request.header_len, false)];
        chain.extend(request.data.iter().copied());
        chain.push((status_at, request.status_len, request.status_writable));
        for (i, (addr, len, write)) in chain.iter().enumerate() {
            let index = table.len() as u16;
            let mut flags = if *write { desc_flags::WRITE } else { 0 };
            if i + 1 != chain.len() {
                flags |= desc_flags::NEXT;
            }
            table.push(Descriptor {
                addr: *addr,
                len: *len,
                flags,
                next: index + 1,
            });
        }
    }
    for &(index, field, random) in edits {
        let index = usize::from(index % rings.size);
        if index >= table.len() {
            table.resize(index + 1, Descriptor::default());
        }
        let desc = &mut table[index];
        match field % 4 {
            0 => desc.addr = random.addr,
            1 => desc.len = random.len,
            2 => desc.flags = random.flags,
            _ => desc.next = random.next,
        }
    }
    for (i, desc) in table.iter().enumerate() {
        write_descriptor(mem, rings, i as u16, *desc);
    }
    publish(mem, rings, 0, &heads, 0);
    table
}

pub fn configure_queue(dev: &dyn MmioDevice, queue: u32, rings: &Rings) {
    let w = |off, val: u64| {
        let _ = dev.mmio_write(off, val, 4);
    };
    w(reg::QUEUE_SEL, u64::from(queue));
    w(reg::QUEUE_NUM, u64::from(rings.size));
    w(reg::QUEUE_DESC_LOW, rings.desc & 0xFFFF_FFFF);
    w(reg::QUEUE_DESC_HIGH, rings.desc >> 32);
    w(reg::QUEUE_DRIVER_LOW, rings.avail & 0xFFFF_FFFF);
    w(reg::QUEUE_DRIVER_HIGH, rings.avail >> 32);
    w(reg::QUEUE_DEVICE_LOW, rings.used & 0xFFFF_FFFF);
    w(reg::QUEUE_DEVICE_HIGH, rings.used >> 32);
    w(reg::QUEUE_READY, 1);
}

/// Reset, ACKNOWLEDGE | DRIVER, features, FEATURES_OK. DRIVER_OK (bit 2) is
/// set by `activate` after the queues are configured.
pub fn negotiate(dev: &dyn MmioDevice, features_low: u32, features_high: u32) {
    let w = |off, val: u64| {
        let _ = dev.mmio_write(off, val, 4);
    };
    w(reg::STATUS, 0);
    w(reg::STATUS, 1 | 2);
    w(reg::GUEST_FEATURES_SEL, 0);
    w(reg::GUEST_FEATURES, u64::from(features_low));
    w(reg::GUEST_FEATURES_SEL, 1);
    w(reg::GUEST_FEATURES, u64::from(features_high));
    // FEATURES_OK (bit 3).
    w(reg::STATUS, 1 | 2 | 8);
}

pub fn activate(dev: &dyn MmioDevice) {
    let _ = dev.mmio_write(reg::STATUS, 1 | 2 | 4 | 8, 4);
}

proptest! {
    #![proptest_config(config(128))]

    #[test]
    fn transport_handles_malformed_requests(
        size in prop::sample::select(vec![4u16, 8, 32, 256]),
        requests in prop::collection::vec(blk_request(), 1..8),
        edits in prop::collection::vec((any::<u16>(), any::<u8>(), any_descriptor(256)), 0..4),
        features in prop::sample::subsequence(vec![FEATURE_SIZE_MAX, FEATURE_FLUSH, FEATURE_EVENT_IDX], 0..=3),
        read_only in any::<bool>(),
        // Rarely, an avail index far past what was laid out: every extra
        // entry re-serves a ring slot, with real file I/O each time.
        start_avail_idx in prop_oneof![
            12 => Just(None),
            1 => prop::sample::select(vec![9u16, 0x101, u16::MAX]).prop_map(Some),
        ],
    ) {
        let dir = tempfile::tempdir().unwrap();
        let (path, content) = backing(dir.path());
        let dev = VirtioBlkMmio::new(5, BlkBackend::open(&path, read_only).unwrap());
        let mem = Arc::new(guest_memory());
        dev.set_guest_memory(mem.clone());
        let rings = Rings::fixed(size);
        let table = lay_out_requests(&mem, &rings, &requests, &edits);
        if let Some(idx) = start_avail_idx {
            set_avail_idx(&mem, &rings, idx);
        }
        negotiate(&dev, features.iter().fold(0, |a, b| a | b), 1);
        configure_queue(&dev, 0, &rings);
        activate(&dev);
        let before = snapshot(&mem);

        let ((), largest) = largest_allocation(|| {
            dev.mmio_write(reg::QUEUE_NOTIFY, 0, 4).expect("a malformed request must not fail the device");
        });
        // Payloads go straight between guest RAM and the file: no
        // payload-sized host buffer, whatever lengths the guest wrote.
        prop_assert!(largest <= 256 * 1024, "largest allocation {} bytes", largest);

        let mut allowed = Allowed::default();
        allowed.used_ring(rings.used, rings.size);
        for desc in &table {
            if desc.flags & desc_flags::WRITE != 0 {
                allowed.add(desc.addr, u64::from(desc.len));
            }
        }
        assert_writes_within(&mem, &before, &allowed);

        let used = used_idx(&mem, &rings);
        for (id, len) in used_entries(&mem, &rings, 0, used.min(rings.size)) {
            prop_assert!(id < u32::from(rings.size), "used id {} out of range", id);
            prop_assert!(len <= 1 + SECTORS as u32 * 512 + 20, "used len {} beyond any request", len);
        }
        drop(dev);
        let after = fs::read(&path).unwrap();
        prop_assert_eq!(after.len(), content.len());
        if read_only {
            prop_assert_eq!(after, content);
        }
    }
}

/// An unmutated read and write complete with OK, so the property above is
/// not passing only because every request is rejected.
#[test]
fn well_formed_requests_complete() {
    let dir = tempfile::tempdir().unwrap();
    let (path, content) = backing(dir.path());
    let dev = VirtioBlkMmio::new(5, BlkBackend::open(&path, false).unwrap());
    let mem = Arc::new(guest_memory());
    dev.set_guest_memory(mem.clone());
    let rings = Rings::fixed(8);
    let read = BlkRequest {
        header: BlkReqHeader {
            req_type: req_type::IN,
            reserved: 0,
            sector: 2,
        },
        header_len: 16,
        data: vec![(BUFFERS, 1024, true)],
        status_len: 1,
        status_writable: true,
    };
    let write = BlkRequest {
        header: BlkReqHeader {
            req_type: req_type::OUT,
            reserved: 0,
            sector: 10,
        },
        header_len: 16,
        data: vec![(R2.0, 512, false)],
        status_len: 1,
        status_writable: true,
    };
    mem.write_slice(&[0xAB; 512], GuestAddress(R2.0)).unwrap();
    lay_out_requests(&mem, &rings, &[read, write], &[]);
    negotiate(&dev, FEATURE_SIZE_MAX | FEATURE_FLUSH, 1);
    configure_queue(&dev, 0, &rings);
    activate(&dev);
    dev.mmio_write(reg::QUEUE_NOTIFY, 0, 4).unwrap();
    assert_eq!(used_idx(&mem, &rings), 2);
    let mut buf = vec![0u8; 1024];
    mem.read_slice(&mut buf, GuestAddress(BUFFERS)).unwrap();
    assert_eq!(&buf[..], &content[1024..2048]);
    assert_eq!(
        mem.read_obj::<u8>(GuestAddress(0x9F00)).unwrap(),
        status::OK
    );
    assert_eq!(
        mem.read_obj::<u8>(GuestAddress(0x9F01)).unwrap(),
        status::OK
    );
    drop(dev);
    assert_eq!(
        &fs::read(&path).unwrap()[10 * 512..11 * 512],
        &[0xAB; 512][..]
    );
}
