//! (c) virtio-net and virtio-vsock: packet header parsing where it is
//! separable, and guest TX/RX through the transports with malformed chains
//! and hostile packet headers.

use crate::blk::{activate, configure_queue, negotiate};
use crate::support::*;
use crate::vqueue::{lay_out, scenario, Scenario};
use proptest::prelude::*;
use std::sync::Arc;
use vm_memory::{Bytes, GuestAddress};
use vmm_devices::bus::MmioDevice;
use vmm_devices::virtio::net_transport::{
    net_features, tap_offloads_for, VirtioNetMmio, MAX_GSO_FRAME_BYTES, VIRTIO_NET_HDR_LEN,
};
use vmm_devices::virtio::regs::reg;
use vmm_devices::virtio::vqueue::{desc_flags, Descriptor};
use vmm_devices::virtio::vsock::{
    op, VirtioVsockMmio, VsockPacket, VsockPacketHeader, VSOCK_HEADER_LEN, VSOCK_HOST_CID,
};

/// vsock.rs `MAX_PACKET_BYTES` (private).
const MAX_VSOCK_PAYLOAD: usize = 64 * 1024;
/// vsock.rs `MAX_CONNECTIONS` (private).
const MAX_VSOCK_CONNECTIONS: usize = 1024;
const GUEST_CID: u64 = 3;

fn vsock_header() -> impl Strategy<Value = VsockPacketHeader> {
    let cid = prop_oneof![
        4 => Just(GUEST_CID),
        2 => Just(VSOCK_HOST_CID),
        1 => prop::sample::select(vec![0u64, 1, u64::from(u32::MAX), u64::MAX]),
        1 => any::<u64>(),
    ];
    let port = prop_oneof![
        3 => 0u32..8,
        2 => prop::sample::select(vec![1024u32, 49151, 49152, 65535, 65536, u32::MAX]),
        1 => any::<u32>(),
    ];
    let len = prop_oneof![
        4 => 0u32..256,
        1 => prop::sample::select(vec![
            MAX_VSOCK_PAYLOAD as u32 - 1,
            MAX_VSOCK_PAYLOAD as u32,
            MAX_VSOCK_PAYLOAD as u32 + 1,
            u32::MAX,
        ]),
        1 => any::<u32>(),
    ];
    (
        (cid.clone(), cid, port.clone(), port),
        len,
        prop_oneof![4 => Just(1u16), 1 => any::<u16>()],
        prop_oneof![6 => 0u16..9, 1 => any::<u16>()],
        (interesting_u32(), interesting_u32(), interesting_u32()),
    )
        .prop_map(
            |(
                (src_cid, dst_cid, src_port, dst_port),
                len,
                type_,
                op,
                (flags, buf_alloc, fwd_cnt),
            )| {
                VsockPacketHeader {
                    src_cid,
                    dst_cid,
                    src_port,
                    dst_port,
                    len,
                    type_,
                    op,
                    flags,
                    buf_alloc,
                    fwd_cnt,
                }
            },
        )
}

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn vsock_header_round_trips(header in vsock_header()) {
        let bytes = header.to_bytes();
        prop_assert_eq!(VsockPacketHeader::from_bytes(&bytes), Some(header));
    }

    #[test]
    fn vsock_packet_parse_is_bounded(
        header in vsock_header(),
        payload in prop::collection::vec(any::<u8>(), 0..512),
        cut in any::<usize>(),
    ) {
        let mut bytes = header.to_bytes().to_vec();
        bytes.extend_from_slice(&payload);
        bytes.truncate(cut % (bytes.len() + 1));
        let (parsed, largest) = largest_allocation(|| VsockPacket::from_bytes(&bytes));
        prop_assert!(largest <= bytes.len().max(16));
        match parsed {
            None => prop_assert!(
                bytes.len() < VSOCK_HEADER_LEN
                    || header.len as usize > MAX_VSOCK_PAYLOAD
                    || bytes.len() < VSOCK_HEADER_LEN + header.len as usize
            ),
            Some(packet) => {
                prop_assert_eq!(packet.header, header);
                prop_assert_eq!(packet.data.len(), header.len as usize);
                prop_assert_eq!(packet.to_bytes(), bytes[..VSOCK_HEADER_LEN + header.len as usize].to_vec());
            }
        }
    }

    #[test]
    fn tap_offloads_follow_guest_features(features in any::<u32>()) {
        let flags = tap_offloads_for(features);
        prop_assert_eq!(flags & !0x7, 0);
        if features & net_features::GUEST_CSUM == 0 {
            prop_assert_eq!(flags, 0);
        }
    }
}

/// Queue placement for a two-queue device: RX/TX rings side by side, each
/// with room for 1024 entries.
fn rings_pair(size: u16) -> (Rings, Rings) {
    let rx = Rings {
        size,
        desc: 0x1000,
        avail: 0x5000,
        used: 0x5800,
    };
    let tx = Rings {
        size,
        desc: 0xC000,
        avail: 0x10000,
        used: 0x10800,
    };
    (rx, tx)
}

/// Device-writable buffers in a table and the used ring: what a device may
/// write for one queue.
fn allow_queue(allowed: &mut Allowed, rings: &Rings, table: &[Descriptor]) {
    allowed.used_ring(rings.used, rings.size);
    for desc in table {
        if desc.flags & desc_flags::WRITE != 0 {
            allowed.add(desc.addr, u64::from(desc.len));
        }
    }
}

/// A random queue scenario moved onto `rings` (contents kept, addresses
/// replaced). Buffers that land on the other queue's rings stay possible.
fn place(mut s: Scenario, rings: Rings) -> Scenario {
    s.rings = Rings {
        size: s.rings.size,
        ..rings
    };
    s.fixed = false;
    s
}

fn frame() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        4 => prop::collection::vec(any::<u8>(), 0..2048),
        1 => (0usize..4).prop_map(|k| vec![0x5A; [0, 1, VIRTIO_NET_HDR_LEN, MAX_GSO_FRAME_BYTES + 1][k]]),
    ]
}

proptest! {
    #![proptest_config(config(128))]

    #[test]
    fn net_tx_and_rx_survive_malformed_rings(
        rx in scenario(),
        tx in scenario(),
        extra_features in interesting_u32(),
        accept_all in any::<bool>(),
        vnet_hdr in any::<bool>(),
        packets in prop::collection::vec(frame(), 0..4),
        vnet_frames in prop::collection::vec(frame(), 0..4),
        good_rx in prop::collection::vec((BUFFERS..R1.0, 1u32..4096), 1..=8),
    ) {
        let dev = VirtioNetMmio::new(7, [2, 0, 0, 0, 0, 1]);
        let mem = Arc::new(guest_memory());
        dev.set_guest_memory(mem.clone());
        dev.set_vnet_hdr(vnet_hdr);
        let (rx_rings, tx_rings) = rings_pair(0);
        let features = if accept_all { dev.host_features() | extra_features } else { extra_features };
        // Finding 1 (findings.rs): with MRG_RXBUF and EVENT_IDX both on, a
        // receive ring the walker cannot fully take makes RX spin forever.
        // Keep that pair (Linux negotiates it) but give it a well-formed
        // receive ring: single writable buffers, published once.
        let rx = if crate::findings::net_rx_may_spin(features) {
            let table: Vec<Descriptor> = good_rx
                .iter()
                .map(|&(addr, len)| Descriptor { addr, len, flags: desc_flags::WRITE, next: 0 })
                .collect();
            let heads = (0..table.len() as u16).collect();
            Scenario {
                rings: Rings { size: 8, ..rx_rings },
                table,
                start: rx.start,
                heads,
                avail_idx: None,
                event_idx: true,
                used_event: rx.used_event,
                fixed: false,
            }
        } else {
            place(rx, rx_rings)
        };
        let tx = place(tx, tx_rings);
        lay_out(&mem, &rx);
        lay_out(&mem, &tx);
        negotiate(&dev, features, 1);
        configure_queue(&dev, 0, &rx.rings);
        configure_queue(&dev, 1, &tx.rings);
        activate(&dev);
        let before = snapshot(&mem);

        let (_, largest) = largest_allocation(|| {
            dev.mmio_write(reg::QUEUE_NOTIFY, 1, 4).expect("TX kick");
            dev.mmio_write(reg::QUEUE_NOTIFY, 0, 4).expect("RX kick");
            for packet in &packets {
                dev.inject_rx_packet(packet).expect("RX packet");
            }
            for frame in &vnet_frames {
                dev.inject_rx_vnet_frame(frame).expect("RX vnet frame");
            }
            dev.signal_rx().unwrap();
        });
        // Frame buffers are bounded by the largest GSO frame, not by the
        // guest's descriptor lengths.
        prop_assert!(largest <= 4 * MAX_GSO_FRAME_BYTES, "largest allocation {} bytes", largest);
        prop_assert!(dev.negotiated_offloads() & !net_features::OFFLOADS == 0);

        let mut allowed = Allowed::default();
        allow_queue(&mut allowed, &rx.rings, &rx.table);
        allow_queue(&mut allowed, &tx.rings, &tx.table);
        assert_writes_within(&mem, &before, &allowed);
    }

    #[test]
    fn vsock_tx_survives_hostile_packets(
        packets in prop::collection::vec((vsock_header(), prop::collection::vec(any::<u8>(), 0..128), 0u8..4), 1..12),
        rx_buffers in prop::collection::vec((guest_addr(), prop_oneof![Just(4096u32), desc_len()]), 0..6),
        size in prop::sample::select(vec![8u16, 64, 256]),
        rounds in 1usize..4,
    ) {
        vsock_tx_case(&packets, &rx_buffers, size, rounds)?;
    }
}

/// Receive buffers to post: each generated buffer that shares no byte with
/// a buffer already kept or with `taken` (the rings and transmit packets).
///
/// The case reads every reply back from the buffer the device wrote it to.
/// If that buffer overlaps another one, or memory the device writes later
/// (a used ring), a later write replaces part of the reply and the read-back
/// fails although the device wrote everything where it was told to.
fn free_buffers(buffers: &[(u64, u32)], taken: &[(u64, u64)]) -> Vec<(u64, u32)> {
    let span = |addr: u64, len: u64| (u128::from(addr), u128::from(addr) + u128::from(len));
    let mut occupied: Vec<(u128, u128)> =
        taken.iter().map(|&(addr, len)| span(addr, len)).collect();
    let mut kept = Vec::new();
    for &(addr, len) in buffers {
        let (start, end) = span(addr, u64::from(len));
        if occupied.iter().all(|&(s, e)| end <= s || e <= start) {
            occupied.push((start, end));
            kept.push((addr, len));
        }
    }
    kept
}

/// Guest memory a queue's rings take, from the descriptor table to the end
/// of the used ring (with its event index).
fn ring_span(rings: &Rings) -> (u64, u64) {
    let used_len = 6 + 8 * u64::from(rings.size);
    (rings.desc, rings.used + used_len - rings.desc)
}

/// Inputs the property failed on although the device behaved: in each, a
/// receive buffer overlapped memory the device writes after the reply, so the
/// reply read back was partly overwritten. Both pass now because such
/// buffers are not posted.
#[test]
fn vsock_replies_are_read_back_from_buffers_nothing_else_overlaps() {
    let header = |type_, op| VsockPacketHeader {
        src_cid: GUEST_CID,
        dst_cid: GUEST_CID,
        src_port: 0,
        dst_port: 0,
        len: 0,
        type_,
        op,
        flags: 0,
        buf_alloc: 0,
        fwd_cnt: 0,
    };
    // Found in CI on 2026-12-19: the second buffer starts one byte into the
    // first, so the second reply overwrote the end of the first.
    let packets = vec![
        (header(2, 0), vec![], 0),
        (header(1, 1), vec![], 0),
        (header(1, 1), vec![], 0),
    ];
    vsock_tx_case(&packets, &[(R0.1 - 1, 4096), (R0.1, 4096)], 8, 1).unwrap();
    // The buffer runs over the transmit used ring, so the used index landed
    // in the reply's destination CID.
    vsock_tx_case(&[(header(1, 4), vec![], 0)], &[(0x107F3, 4096)], 8, 2).unwrap();

    assert_eq!(
        free_buffers(&[(R0.1 - 1, 4096), (R0.1, 4096)], &[]),
        vec![(R0.1 - 1, 4096)]
    );
    // Buffers that only meet end to end are both kept.
    assert_eq!(
        free_buffers(&[(R0.1 - 4096, 4096), (R0.1, 4096)], &[]).len(),
        2
    );
    assert!(free_buffers(&[(0x107F3, 4096)], &[ring_span(&rings_pair(8).1)]).is_empty());
}

fn vsock_tx_case(
    packets: &[(VsockPacketHeader, Vec<u8>, u8)],
    rx_buffers: &[(u64, u32)],
    size: u16,
    rounds: usize,
) -> Result<(), TestCaseError> {
    let dev = VirtioVsockMmio::new(9, GUEST_CID);
    let mem = Arc::new(guest_memory());
    dev.set_guest_memory(mem.clone());
    let (rx_rings, tx_rings) = rings_pair(size);

    // TX packets are laid out from here, one page each (below).
    let tx_area = (0x20000u64, 0x1000 * packets.len() as u64);
    let event_rings = Rings {
        size: 8,
        desc: 0x14000,
        avail: 0x14800,
        used: 0x14900,
    };
    let taken = [
        ring_span(&rx_rings),
        ring_span(&tx_rings),
        ring_span(&event_rings),
        tx_area,
    ];
    let rx_buffers = free_buffers(rx_buffers, &taken);

    // RX: single writable buffers for the device's replies.
    let mut rx_table = Vec::new();
    for (i, (addr, len)) in rx_buffers.iter().enumerate() {
        rx_table.push(Descriptor {
            addr: *addr,
            len: *len,
            flags: desc_flags::WRITE,
            next: i as u16 + 1,
        });
    }
    for (i, d) in rx_table.iter().enumerate() {
        write_descriptor(&mem, &rx_rings, i as u16, *d);
    }
    let rx_heads: Vec<u16> = (0..rx_table.len() as u16).collect();
    publish(&mem, &rx_rings, 0, &rx_heads, 0);

    // TX: header and payload, split across descriptors in a few ways.
    let mut tx_table = Vec::new();
    let mut heads = Vec::new();
    let mut at = tx_area.0;
    for (header, payload, split) in packets {
        if tx_table.len() + 3 > usize::from(size) {
            break;
        }
        let mut bytes = header.to_bytes().to_vec();
        bytes.extend_from_slice(payload);
        mem.write_slice(&bytes, GuestAddress(at)).unwrap();
        let len = bytes.len() as u32;
        let pieces: Vec<(u64, u32)> = match split {
            0 => vec![(at, len)],
            1 => vec![
                (at, VSOCK_HEADER_LEN as u32),
                (at + VSOCK_HEADER_LEN as u64, len - VSOCK_HEADER_LEN as u32),
            ],
            2 => vec![(at, 10), (at + 10, len - 10)],
            _ => vec![(at, len), (at, 0)],
        };
        heads.push(tx_table.len() as u16);
        let last = pieces.len() - 1;
        for (i, (addr, len)) in pieces.into_iter().enumerate() {
            let index = tx_table.len() as u16;
            let flags = if i == last { 0 } else { desc_flags::NEXT };
            tx_table.push(Descriptor {
                addr,
                len,
                flags,
                next: index + 1,
            });
        }
        at += 0x1000;
    }
    for (i, d) in tx_table.iter().enumerate() {
        write_descriptor(&mem, &tx_rings, i as u16, *d);
    }
    publish(&mem, &tx_rings, 0, &heads, 0);

    negotiate(&dev, 0, 1);
    configure_queue(&dev, 0, &rx_rings);
    configure_queue(&dev, 1, &tx_rings);
    configure_queue(&dev, 2, &event_rings);
    activate(&dev);
    let before = snapshot(&mem);

    let (_, largest) = largest_allocation(|| {
        for _ in 0..rounds {
            dev.mmio_write(reg::QUEUE_NOTIFY, 1, 4).expect("TX kick");
            dev.mmio_write(reg::QUEUE_NOTIFY, 0, 4).expect("RX kick");
            let _ = dev.pump_host_streams();
        }
    });
    prop_assert!(largest <= 1 << 20, "largest allocation {} bytes", largest);
    prop_assert!(dev.active_connection_states().len() <= MAX_VSOCK_CONNECTIONS);

    let mut allowed = Allowed::default();
    allow_queue(&mut allowed, &rx_rings, &rx_table);
    allow_queue(&mut allowed, &tx_rings, &tx_table);
    assert_writes_within(&mem, &before, &allowed);

    // Every reply the device wrote is a well-formed host packet.
    let used = used_idx(&mem, &rx_rings);
    for (id, len) in used_entries(&mem, &rx_rings, 0, used.min(size)) {
        let Some(&Descriptor { addr, .. }) = rx_table.get(id as usize) else {
            prop_assert!(false, "RX used id {} names no posted buffer", id);
            unreachable!();
        };
        if len as usize >= VSOCK_HEADER_LEN {
            let mut header = [0u8; VSOCK_HEADER_LEN];
            mem.read_slice(&mut header, GuestAddress(addr)).unwrap();
            let header = VsockPacketHeader::from_bytes(&header).unwrap();
            prop_assert_eq!(header.src_cid, VSOCK_HOST_CID);
            // Replies (RST) go back to the sender's claimed CID; REQUESTs
            // from any CID but the guest's are refused.
            prop_assert!(
                header.dst_cid == GUEST_CID
                    || packets.iter().any(|(h, _, _)| h.src_cid == header.dst_cid),
                "reply to CID {} that no guest packet named",
                header.dst_cid
            );
            prop_assert!(header.op <= op::CREDIT_REQUEST && header.op != op::INVALID);
        }
    }
    Ok(())
}
