//! Inputs the properties found that the product code does not yet handle.
//! Each is a minimal literal case, `#[ignore]`d so the default suite stays
//! green, and excluded from the property that found it (see the pointers
//! there). Run them with:
//!
//!   cargo test -p vmm-devices --test robustness findings -- --ignored
//!
//! A test here passes once the product code is fixed; then drop `#[ignore]`
//! and the exclusion.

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

/// FINDING 1 (guest-reachable): virtio-net receive spins forever.
///
/// With VIRTIO_NET_F_MRG_RXBUF and VIRTIO_RING_F_EVENT_IDX negotiated (both
/// offered; Linux negotiates both), `inject_rx_mergeable` loops
/// `peek_writable` / `publish_used` until `publish_used` returns false.
/// With EVENT_IDX, `publish_used` returns true whenever the avail index is
/// not `last_avail_idx + peeked`. If the guest publishes a chain the walker
/// cannot take (here an INDIRECT descriptor behind a good chain), the peek
/// never advances past it and the call never returns: the net worker thread
/// spins holding the RX processor lock for any frame bigger than the good
/// buffers. Found by `net_vsock::net_tx_and_rx_survive_malformed_rings` and
/// `mmio::net_registers`.
///
/// Not executed here (by reading the code): `rx_from_vnet_tap`, the Linux
/// vnet-header path, ends its loop on the same `publish_used` result; the
/// net worker's `pause()` then times out and fails the device (snapshot
/// fails), and `stop()` joins the worker thread, which would not return.
#[test]
#[ignore = "finding: virtio-net mergeable RX spins forever on a malformed chain"]
fn net_mergeable_rx_with_malformed_chain_terminates() {
    if !opted_in() {
        return;
    }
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
#[ignore = "finding: virtio-net mergeable RX spins forever when avail idx runs past the ring"]
fn net_mergeable_rx_with_avail_idx_past_ring_terminates() {
    if !opted_in() {
        return;
    }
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

/// Whether a net device has negotiated the feature pair that can make RX
/// spin (finding 1); properties skip RX injection then.
pub fn net_rx_may_spin(features: u32) -> bool {
    let both = net_features::MRG_RXBUF | net_features::RING_EVENT_IDX;
    features & both == both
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

/// Whether a balloon state has fewer processor slots than queues
/// (finding 2); properties do not restore such states.
pub fn balloon_state_is_short(state: &VirtioBalloonMmioState) -> bool {
    let value = serde_json::to_value(state).unwrap();
    let len = |key: &str| value[key].as_array().map_or(0, Vec::len);
    len("processors") < len("queues").min(2)
}

/// FINDING 2 (restore-only): virtio-balloon panics after restoring a state
/// whose `processors` list is shorter than its queue list.
///
/// `Persist::restore` (used by controller.rs for the balloon trailer)
/// stores both vectors as decoded. The next QUEUE_NOTIFY indexes
/// `processors[queue_index]`: "index out of bounds: the len is 1 but the
/// index is 1" at balloon.rs:303 (process_queue). The balloon has no
/// ioeventfd (controller.rs registers them for blk, net and vsock only), so
/// the kick is handled on the vCPU thread that took the MMIO exit. virtio-mem rejects the same shape in
/// `validate_layout`. Found by `restore::balloon::edited_saved_state`.
#[test]
#[ignore = "finding: balloon restore with fewer processors than queues panics on kick"]
fn balloon_restore_with_short_processor_list_rejects_or_survives() {
    if !opted_in() {
        return;
    }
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
#[ignore = "observation: unbudgeted EVENT_IDX re-check runs as long as the guest keeps publishing"]
fn event_idx_recheck_is_bounded_without_a_budget() {
    if !opted_in() {
        return;
    }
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
