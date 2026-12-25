//! Minimal literal cases for inputs the properties once found unhandled.
//! The product code now handles all but the last of these (a copying entry
//! point with no production caller); the rest run in the default suite as
//! regression guards, and the properties that found them no longer exclude
//! their shape.
//!
//! The one still-open case stays `#[ignore]`d and opt-in behind
//! `TARIT_ROBUSTNESS_FINDINGS=1`:
//!
//!   cargo test -p vmm-devices --test robustness findings -- --ignored

use crate::blk::{activate, configure_queue, negotiate};
use crate::support::*;
use crate::vqueue::{event_idx_refill_calls, queue_config};
use serde_json::json;
use std::sync::{mpsc, Arc};
use std::time::Duration;
use vm_memory::{Bytes, GuestAddress};
use vmm_devices::bus::MmioDevice;
use vmm_devices::persist::Persist;
use vmm_devices::virtio::balloon::{VirtioBalloonMmio, VirtioBalloonMmioState};
use vmm_devices::virtio::net_transport::{net_features, VirtioNetMmio};
use vmm_devices::virtio::regs::reg;
use vmm_devices::virtio::vqueue::{desc_flags, Descriptor, VirtQueueProcessor};
use vmm_memory_backend::GuestMemory;

/// Findings run only when asked for (see the module comment).
fn opted_in() -> bool {
    let on = std::env::var_os("TARIT_ROBUSTNESS_FINDINGS").is_some_and(|v| v == "1");
    if !on {
        eprintln!("skipped: set TARIT_ROBUSTNESS_FINDINGS=1 to run known robustness findings");
    }
    on
}

/// Run `f` on its own thread; report whether it returned within `limit`.
/// A looping call is left running (the test process exits after the run).
fn finishes_within(limit: Duration, f: impl FnOnce() + Send + 'static) -> bool {
    let (done, wait) = mpsc::channel();
    std::thread::spawn(move || {
        f();
        let _ = done.send(());
    });
    wait.recv_timeout(limit).is_ok()
}

/// A guest-built RX queue for the net device: one good 16-byte writable
/// chain at head 0, and whatever `second` is at head 1, both published.
fn net_rx_guest(second: Option<Descriptor>, avail_idx: u16) -> (Arc<VirtioNetMmio>, Rings) {
    let dev = Arc::new(VirtioNetMmio::new(7, [2, 0, 0, 0, 0, 1]));
    let mem = Arc::new(guest_memory());
    dev.set_guest_memory(mem.clone());
    let rings = Rings::fixed(8);
    write_descriptor(
        &mem,
        &rings,
        0,
        Descriptor {
            addr: BUFFERS,
            len: 16,
            flags: desc_flags::WRITE,
            next: 0,
        },
    );
    let mut heads = vec![0u16];
    if let Some(desc) = second {
        write_descriptor(&mem, &rings, 1, desc);
        heads.push(1);
    }
    publish(&mem, &rings, 0, &heads, 0);
    set_avail_idx(&mem, &rings, avail_idx);
    negotiate(
        dev.as_ref(),
        net_features::MRG_RXBUF | net_features::RING_EVENT_IDX,
        1,
    );
    configure_queue(dev.as_ref(), 0, &rings);
    activate(dev.as_ref());
    (dev, rings)
}

/// FINDING 1 (fixed; regression guard): virtio-net mergeable receive once
/// spun forever.
///
/// With VIRTIO_NET_F_MRG_RXBUF and VIRTIO_RING_F_EVENT_IDX negotiated (both
/// offered; Linux negotiates both), `inject_rx_mergeable` loops
/// `peek_writable` / `publish_used` until `publish_used` returns false. If
/// the guest published a chain the walker cannot take (here an INDIRECT
/// descriptor behind a good chain), the peek never advanced past it and the
/// call never returned: the net worker spun holding the RX processor lock.
/// `publish_used` now returns false once the avail index has not moved since
/// the last peek (the `peek_read_avail` guard in vqueue.rs), so the walk
/// stops instead of re-reading the same chain. Found by
/// `net_vsock::net_tx_and_rx_survive_malformed_rings` and `mmio::net_registers`.
///
/// `rx_from_vnet_tap`, the Linux vnet-header path, ends its loop on the same
/// `publish_used` result, so the same guard bounds it (confirmed by reading;
/// that path is not compiled on non-Linux hosts).
#[test]
fn net_mergeable_rx_with_malformed_chain_terminates() {
    let bad = Descriptor {
        addr: BUFFERS + 0x100,
        len: 16,
        flags: desc_flags::WRITE | desc_flags::INDIRECT,
        next: 0,
    };
    let (dev, _) = net_rx_guest(Some(bad), 2);
    let returned = finishes_within(Duration::from_secs(5), move || {
        let _ = dev.inject_rx_packet(&[0xAB; 100]);
    });
    assert!(
        returned,
        "inject_rx_packet did not return within 5 s (spinning in inject_rx_mergeable)"
    );
}

/// Same loop, second trigger: the guest's avail index runs more than a ring
/// ahead (`peek_writable` stops at the ring size, so the index never
/// matches).
#[test]
fn net_mergeable_rx_with_avail_idx_past_ring_terminates() {
    // Every ring slot names the good 16-byte chain: 8 peeked chains hold
    // 128 bytes, short of the frame, and the 9th published entry is never
    // peeked.
    let (dev, _) = net_rx_guest(None, 9);
    let returned = finishes_within(Duration::from_secs(5), move || {
        let _ = dev.inject_rx_packet(&[0xAB; 1000]);
    });
    assert!(returned, "inject_rx_packet did not return within 5 s");
}

/// Control: the same queue with only good chains returns (no room -> false).
#[test]
fn net_mergeable_rx_with_good_chains_returns() {
    let (dev, _) = net_rx_guest(None, 1);
    let returned = finishes_within(Duration::from_secs(5), move || {
        assert!(!dev.inject_rx_packet(&[0xAB; 100]).unwrap());
    });
    assert!(returned);
}

/// The balloon snapshot state with two ready queues but one processor slot.
pub fn short_balloon_state() -> VirtioBalloonMmioState {
    serde_json::from_value(json!({
        "status": 15, "queue_sel": 0, "host_features_sel": 0, "guest_features_sel": 0,
        "guest_features_low": 0, "guest_features_high": 1,
        "queues": [
            {"size": 2, "desc_table_addr": 0x1000, "avail_ring_addr": 0x2000, "used_ring_addr": 0x3000, "ready": true},
            {"size": 2, "desc_table_addr": 0x4000, "avail_ring_addr": 0x5000, "used_ring_addr": 0x6000, "ready": true},
        ],
        "processors": [null],
        "activated": true, "interrupt_status": 0, "config_generation": 0,
        "target_pages": 0, "actual_pages": 0,
    }))
    .unwrap()
}

/// FINDING 2 (fixed; regression guard): virtio-balloon once panicked after
/// restoring a state whose `processors` list is shorter than its queue list.
///
/// `Persist::restore` stored both vectors as decoded. The next QUEUE_NOTIFY
/// indexed `processors[queue_index]` out of bounds (balloon.rs process_queue)
/// on the vCPU thread that took the MMIO exit (the balloon has no ioeventfd).
/// `apply_state` now resizes the processor list to `QUEUE_COUNT`, padding with
/// `None` (the same resize that keeps two-queue snapshots working), so a short
/// list no longer indexes out of bounds. Found by
/// `restore::balloon::edited_saved_state`.
#[test]
fn balloon_restore_with_short_processor_list_rejects_or_survives() {
    let state = short_balloon_state();
    // The snapshot bytes as the controller would decode them.
    let bytes = postcard::to_allocvec(&state).unwrap();
    let decoded: VirtioBalloonMmioState = postcard::from_bytes(&bytes).unwrap();
    let mut dev = VirtioBalloonMmio::new(9, GuestMemory::new(8 << 20).unwrap(), 16).unwrap();
    Persist::restore(&mut dev, decoded);
    let _ = dev.mmio_write(reg::QUEUE_NOTIFY, 1, 4); // panics here
}

/// Observation (not a crash): `process_queue_descriptors` with EVENT_IDX
/// re-reads the avail index after publishing avail_event and keeps going
/// while it moves. A guest vCPU that publishes as fast as the device
/// consumes keeps one call (net TX, which negotiates EVENT_IDX) running
/// with no budget; the block worker has one. Pausing stops the vCPUs first,
/// which ends it. Asserts the call is bounded by one ring's worth of index
/// space; the probe stops refilling after 200k chains.
#[test]
fn event_idx_recheck_is_bounded_without_a_budget() {
    let calls = event_idx_refill_calls(200_000);
    assert!(calls <= 65_536, "{calls} chains in one call");
}

/// Observation (not a crash): `VirtQueueProcessor::process_queue` writes the
/// status byte into the last device-writable descriptor even when the guest
/// gave it length 0 (blk's own path checks `len > 0`). This entry point has
/// no production caller.
#[test]
#[ignore = "observation: process_queue writes a status byte into a 0-length descriptor"]
fn copying_entry_point_respects_zero_length_status_descriptor() {
    if !opted_in() {
        return;
    }
    let mem = guest_memory();
    let rings = Rings::fixed(4);
    write_descriptor(
        &mem,
        &rings,
        0,
        Descriptor {
            addr: BUFFERS,
            len: 16,
            flags: desc_flags::NEXT,
            next: 1,
        },
    );
    write_descriptor(
        &mem,
        &rings,
        1,
        Descriptor {
            addr: R2.0,
            len: 0,
            flags: desc_flags::WRITE,
            next: 0,
        },
    );
    publish(&mem, &rings, 0, &[0], 0);
    mem.write_obj(0xEEu8, GuestAddress(R2.0)).unwrap();
    let mut processor = VirtQueueProcessor::new(queue_config(&rings));
    assert_eq!(processor.process_queue(&mem, |_, _| 7), 1);
    assert_eq!(
        mem.read_obj::<u8>(GuestAddress(R2.0)).unwrap(),
        0xEE,
        "status written past a 0-length buffer"
    );
}
