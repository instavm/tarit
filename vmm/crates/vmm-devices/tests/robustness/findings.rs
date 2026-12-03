//! Regression cases found by the properties, plus two opt-in observations.

use crate::blk::{activate, configure_queue, negotiate};
use crate::support::*;
use crate::vqueue::{event_idx_refill_calls, queue_config};
use serde_json::json;
use std::sync::{mpsc, Arc};
use std::time::Duration;
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};
use vmm_devices::persist::Persist;
use vmm_devices::virtio::balloon::{VirtioBalloonMmio, VirtioBalloonMmioState};
use vmm_devices::virtio::net_transport::{net_features, VirtioNetMmio};
use vmm_devices::virtio::vqueue::{desc_flags, Descriptor, VirtQueueProcessor};
use vmm_memory_backend::GuestMemory;

/// Keep the two outstanding observations opt-in when CI runs ignored tests.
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
    let (dev, rings, _) = net_rx_guest_memory(second, avail_idx);
    (dev, rings)
}

/// [`net_rx_guest`], also returning the guest memory so a test can keep
/// publishing as the guest would.
fn net_rx_guest_memory(
    second: Option<Descriptor>,
    avail_idx: u16,
) -> (Arc<VirtioNetMmio>, Rings, Arc<GuestMemoryMmap>) {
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
    (dev, rings, mem)
}

/// A malformed chain behind a valid prefix must not keep RX looping.
#[test]
fn net_mergeable_rx_with_malformed_chain_terminates() {
    let bad = Descriptor {
        addr: BUFFERS + 0x100,
        len: 16,
        flags: desc_flags::WRITE | desc_flags::INDIRECT,
        next: 0,
    };
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let (dev, _) = net_rx_guest(Some(bad), 2);
        dev.set_vnet_hdr(true);
        let (tap, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        tap.set_nonblocking(true).unwrap();
        assert!(finishes_within(Duration::from_secs(5), move || {
            let _ = dev.rx_from_vnet_tap(tap.as_raw_fd(), 64);
        }));
    }
    let (dev, _) = net_rx_guest(Some(bad), 2);
    let returned = finishes_within(Duration::from_secs(5), move || {
        assert!(!matches!(dev.inject_rx_packet(&[0xAB; 100]), Ok(true)));
    });
    assert!(
        returned,
        "inject_rx_packet did not return within 5 s on a malformed receive chain"
    );
}

/// A driver cannot publish more outstanding chains than there are slots.
#[test]
fn net_mergeable_rx_with_avail_idx_past_ring_terminates() {
    // Every ring slot names the good 16-byte chain: 8 peeked chains hold
    // 128 bytes, short of the frame, and the 9th published entry is never
    // peeked.
    let (dev, _) = net_rx_guest(None, 9);
    let returned = finishes_within(Duration::from_secs(5), move || {
        assert!(!matches!(dev.inject_rx_packet(&[0xAB; 1000]), Ok(true)));
    });
    assert!(returned, "inject_rx_packet did not return within 5 s");
}

/// #207: a guest that keeps publishing buffers too small for the frame
/// (EVENT_IDX makes every new index a reason to look again) must not keep
/// one receive call running for as long as it publishes.
#[test]
fn net_mergeable_rx_returns_while_the_guest_keeps_publishing() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (dev, rings, mem) = net_rx_guest_memory(None, 1);
    let stop = Arc::new(AtomicBool::new(false));
    let publisher = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut idx = 1u16;
            while !stop.load(Ordering::Relaxed) {
                publish(&mem, &rings, idx, &[0], 0);
                idx = idx.wrapping_add(1);
                set_avail_idx(&mem, &rings, idx);
            }
        })
    };
    let returned = finishes_within(Duration::from_secs(5), move || {
        assert!(!matches!(dev.inject_rx_packet(&[0xAB; 1000]), Ok(true)));
    });
    stop.store(true, Ordering::Relaxed);
    publisher.join().unwrap();
    assert!(
        returned,
        "inject_rx_packet kept running while the guest kept publishing"
    );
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
fn short_balloon_state() -> VirtioBalloonMmioState {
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

#[test]
fn balloon_restore_rejects_short_processor_list() {
    let state = short_balloon_state();
    // The snapshot bytes as the controller would decode them.
    let bytes = postcard::to_allocvec(&state).unwrap();
    let decoded: VirtioBalloonMmioState = postcard::from_bytes(&bytes).unwrap();
    let mut dev = VirtioBalloonMmio::new(9, GuestMemory::new(8 << 20).unwrap(), 16).unwrap();
    let before = dev.save();
    assert!(dev.try_restore(decoded).is_err());
    assert_eq!(dev.save(), before);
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
