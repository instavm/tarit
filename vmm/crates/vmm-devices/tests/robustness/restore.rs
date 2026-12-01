//! (e) Restore-time decoding of saved device state, as vmm-core does it:
//! postcard bytes -> `*MmioState` -> the device's production restore path,
//! then the guest kicks every queue and reads every register.
//!
//! Inputs: arbitrary bytes; real saved states with byte mutations; and
//! states edited (via serde_json) to carry values the register path refuses:
//! queue sizes of 0 with ready set, non-powers of two, sizes above the cap,
//! no queues at all, a huge QUEUE_SEL, ring addresses at the end of RAM,
//! and arbitrary processor cursors.

use crate::devices::{Ctx, Harness};
use crate::mmio::{drive, ops, queue_rings, setup, Op, BASE, WINDOW};
use crate::support::*;
use crate::vqueue::{lay_out, Scenario};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::sync::Arc;
use vmm_devices::bus::{MmioBus, MmioRange};
#[cfg(not(target_os = "linux"))]
use vmm_devices::serial::EventFd;
use vmm_devices::serial::{Serial, SerialRuntimeState, SerialState};
use vmm_devices::virtio::balloon::VirtioBalloonMmio;
use vmm_devices::virtio::blk_transport::VirtioBlkMmio;
use vmm_devices::virtio::mem::VirtioMemMmio;
use vmm_devices::virtio::net_transport::VirtioNetMmio;
use vmm_devices::virtio::regs::reg;
use vmm_devices::virtio::rng_transport::VirtioRngMmio;
use vmm_devices::virtio::vqueue::VirtQueueProcessorState;
use vmm_devices::virtio::vsock::VirtioVsockMmio;
#[cfg(target_os = "linux")]
use vmm_sys_util::eventfd::EventFd;

/// After a restore: lay out ring contents where the default queues live,
/// kick every queue (and one past them), read every register, pump.
fn exercise<D: Harness + 'static>(dev: D, ctx: &Ctx, rings: &[Scenario]) {
    if let Some(mem) = &ctx.mem {
        for (q, s) in rings.iter().enumerate() {
            let mut placed = s.clone();
            placed.rings = queue_rings(q as u32, s.rings.size.clamp(1, 256));
            lay_out(mem, &placed);
        }
    }
    let dev = Arc::new(dev);
    let mut bus = MmioBus::new();
    bus.insert(MmioRange::new(BASE, WINDOW), Box::new(dev.clone()))
        .unwrap();
    let mut kicks: Vec<Op> = (0..=D::QUEUES)
        .map(|q| Op::Write {
            off: reg::QUEUE_NOTIFY,
            val: u64::from(q),
            len: 4,
        })
        .collect();
    kicks.extend((0..0x110).step_by(4).map(|off| Op::Read { off, len: 4 }));
    drive(&bus, &kicks);
    dev.after();
    let _ = dev.save();
}

fn restore_and_exercise<D: Harness + 'static>(state: D::State, rings: &[Scenario]) {
    let (mut dev, ctx) = D::make();
    if dev.restore(state).is_ok() {
        exercise(dev, &ctx, rings);
    }
}

/// A saved state from a device driven through random register writes.
/// `None` when the guest left the device FAILED / NEEDS_RESET, which makes
/// it refuse to save (snapshots fail closed until the guest resets it).
fn saved_state<D: Harness + 'static>(
    setup: Option<(u32, Vec<Scenario>)>,
    ops: &[Op],
) -> Option<D::State> {
    let (dev, ctx) = D::make();
    if let Some((features, scenarios)) = &setup {
        crate::blk::negotiate(&dev, *features, 1);
        for (q, s) in scenarios.iter().enumerate().take(D::QUEUES as usize) {
            let rings = queue_rings(q as u32, s.rings.size.clamp(1, 256));
            crate::blk::configure_queue(&dev, q as u32, &rings);
        }
        crate::blk::activate(&dev);
    }
    let dev = Arc::new(dev);
    let mut bus = MmioBus::new();
    bus.insert(MmioRange::new(BASE, WINDOW), Box::new(dev.clone()))
        .unwrap();
    drive(&bus, ops);
    drop(ctx);
    dev.save()
}

fn hostile_queue(q: u32) -> impl Strategy<Value = Value> {
    let rings = queue_rings(q, 8);
    let addr = move |fixed: u64| prop_oneof![3 => Just(fixed), 2 => guest_addr()];
    (
        prop_oneof![queue_size(), Just(0u16)],
        addr(rings.desc),
        addr(rings.avail),
        addr(rings.used),
        prop::bool::weighted(0.8),
        any::<u16>(),
        any::<u16>(),
    )
        .prop_map(|(size, desc, avail, used, ready, last_avail, last_used)| {
            json!({
                "size": size,
                "desc_table_addr": desc,
                "avail_ring_addr": avail,
                "used_ring_addr": used,
                "ready": ready,
                "last_avail_idx": last_avail,
                "last_used_idx": last_used,
            })
        })
}

fn cursor() -> impl Strategy<Value = Value> {
    prop::option::of((any::<u16>(), any::<u16>())).prop_map(|c| match c {
        Some((a, u)) => serde_json::to_value(VirtQueueProcessorState {
            last_avail_idx: a,
            last_used_idx: u,
        })
        .unwrap(),
        None => Value::Null,
    })
}

#[derive(Debug, Clone)]
struct Edits {
    queues: Option<Vec<Value>>,
    queue_sel: Option<u32>,
    cursors: Vec<Value>,
    processors_len: Option<usize>,
    activated: Option<bool>,
}

fn edits() -> impl Strategy<Value = Edits> {
    (
        prop::option::weighted(0.8, prop::collection::vec(hostile_queue(0), 0..=4)),
        prop::option::weighted(0.3, interesting_u32()),
        prop::collection::vec(cursor(), 2),
        prop::option::weighted(0.5, 0usize..=3),
        prop::option::of(any::<bool>()),
    )
        .prop_map(
            |(queues, queue_sel, cursors, processors_len, activated)| Edits {
                queues,
                queue_sel,
                cursors,
                processors_len,
                activated,
            },
        )
}

/// Apply `edits` to whichever of these fields the device's state has.
fn edit_state<S: serde::Serialize + serde::de::DeserializeOwned>(
    state: &S,
    edits: &Edits,
) -> Option<S> {
    let mut value = serde_json::to_value(state).ok()?;
    let object = value.as_object_mut()?;
    if let Some(queues) = &edits.queues {
        object.insert("queues".into(), Value::Array(queues.clone()));
    }
    if let Some(sel) = edits.queue_sel {
        object.insert("queue_sel".into(), json!(sel));
    }
    if let Some(active) = edits.activated {
        object.insert("activated".into(), json!(active));
    }
    for (key, cursor) in ["processor", "rx_processor"].iter().zip(&edits.cursors) {
        if object.contains_key(*key) {
            object.insert((*key).into(), cursor.clone());
        }
    }
    if object.contains_key("tx_processor") {
        object.insert("tx_processor".into(), edits.cursors[1].clone());
    }
    if let (Some(len), true) = (edits.processors_len, object.contains_key("processors")) {
        let cursors: Vec<Value> = edits.cursors.iter().cycle().take(len).cloned().collect();
        object.insert("processors".into(), Value::Array(cursors));
    }
    serde_json::from_value(value).ok()
}

fn three_scenarios() -> impl Strategy<Value = Vec<Scenario>> {
    prop::collection::vec(crate::vqueue::scenario(), 3)
}

macro_rules! restore_properties {
    ($($module:ident: $device:ty, $cases:expr;)*) => {$(
        mod $module {
            use super::*;
            type D = $device;
            type S = <D as Harness>::State;

            proptest! {
                #![proptest_config(config($cases))]

                #[test]
                fn arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..256), rings in three_scenarios()) {
                    let (decoded, largest) = largest_allocation(|| postcard::from_bytes::<S>(&bytes));
                    // postcard pre-allocates at most what serde's cautious
                    // size hint allows (1 MiB) per sequence.
                    prop_assert!(largest <= (1 << 20) + 64 * bytes.len(), "largest allocation {}", largest);
                    if let Ok(state) = decoded {
                        restore_and_exercise::<D>(state, &rings);
                    }
                }

                #[test]
                fn mutated_saved_state(
                    setup in setup(),
                    ops in ops(),
                    mutations in prop::collection::vec(mutation(), 1..6),
                    rings in three_scenarios(),
                ) {
                    let Some(state) = saved_state::<D>(setup, &ops) else { return Ok(()) };
                    let mut bytes = postcard::to_allocvec(&state).unwrap();
                    apply_mutations(&mut bytes, &mutations);
                    if let Ok(state) = postcard::from_bytes::<S>(&bytes) {
                        restore_and_exercise::<D>(state, &rings);
                    }
                }

                /// The edits reach the state (the property is not vacuous).
                #[test]
                fn edits_apply(_unused in Just(())) {
                    let state = saved_state::<D>(None, &[]).unwrap();
                    let rings = queue_rings(0, 8);
                    let edits = Edits {
                        queues: Some(vec![json!({
                            "size": 3, "desc_table_addr": rings.desc, "avail_ring_addr": rings.avail,
                            "used_ring_addr": rings.used, "ready": true,
                            "last_avail_idx": 0, "last_used_idx": 0,
                        })]),
                        queue_sel: Some(7),
                        cursors: vec![Value::Null, Value::Null],
                        processors_len: Some(0),
                        activated: Some(true),
                    };
                    let edited = edit_state(&state, &edits).expect("edits apply to this state type");
                    prop_assert_ne!(edited, state);
                }

                #[test]
                fn edited_saved_state(
                    setup in setup(),
                    ops in ops(),
                    edits in edits(),
                    rings in three_scenarios(),
                ) {
                    let Some(state) = saved_state::<D>(setup, &ops) else { return Ok(()) };
                    if let Some(state) = edit_state(&state, &edits) {
                        // The edited state must also survive postcard.
                        let bytes = postcard::to_allocvec(&state).unwrap();
                        let state: S = postcard::from_bytes(&bytes).unwrap();
                        restore_and_exercise::<D>(state, &rings);
                    }
                }
            }
        }
    )*};
}

restore_properties! {
    blk: VirtioBlkMmio, 64;
    net: VirtioNetMmio, 64;
    vsock: VirtioVsockMmio, 64;
    rng: VirtioRngMmio, 64;
    balloon: VirtioBalloonMmio, 64;
    mem: VirtioMemMmio, 16;
}

// ---------------------------------------------------------------------------
// 16550 UART: guest port I/O and restore of saved register/runtime state.
// ---------------------------------------------------------------------------

fn serial_state() -> impl Strategy<Value = SerialState> {
    (any::<[u8; 7]>()).prop_map(|b| SerialState {
        ier: b[0],
        fcr: b[1],
        lcr: b[2],
        mcr: b[3],
        scr: b[4],
        dll: b[5],
        dlm: b[6],
    })
}

fn serial_runtime() -> impl Strategy<Value = SerialRuntimeState> {
    (
        any::<u8>(),
        any::<u8>(),
        any::<u8>(),
        prop_oneof![
            prop::collection::vec(any::<u8>(), 0..=64),
            prop::collection::vec(any::<u8>(), 65..300),
        ],
    )
        .prop_map(
            |(interrupt_identification, line_status, modem_status, in_buffer)| SerialRuntimeState {
                interrupt_identification,
                line_status,
                modem_status,
                in_buffer,
            },
        )
}

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn serial_restore_and_port_io(
        state in serial_state(),
        runtime in prop::option::of(serial_runtime()),
        io in prop::collection::vec((any::<u8>(), any::<u8>(), any::<bool>()), 0..256),
    ) {
        let mut serial = Serial::new(EventFd::new(0).unwrap());
        let restored = serial.try_restore_snapshot(state.clone(), runtime.as_ref());
        if let Some(runtime) = &runtime {
            if runtime.in_buffer.len() > 64 {
                prop_assert!(restored.is_err(), "an over-full RX FIFO was accepted");
            }
        }
        for &(offset, value, write) in &io {
            if write {
                serial.write(offset, value);
            } else {
                let _ = serial.read(offset);
            }
        }
        // Console capture stays bounded (SerialOut also echoes to stdout,
        // so this does not write enough to reach the 256 KiB cap).
        prop_assert!(serial.drain_output().len() <= 256 * 1024);
        if restored.is_ok() {
            let _ = serial.runtime_state();
        }
    }
}
