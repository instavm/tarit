//! (d) virtio-mmio register writes for every transport: feature
//! negotiation, queue setup values and kicks, in any order, at any offset in
//! the 4 KiB window and any width KVM can deliver (1, 2, 4, 8 bytes).
//!
//! Checks: no panic; MAGIC still reads "virt"; a queue never reports a size
//! that is not a power of two within QUEUE_NUM_MAX; a queue never reports
//! ready with an invalid size; saved state round-trips through postcard and
//! through a fresh device's production restore path.

use crate::blk::{activate, configure_queue, negotiate};
use crate::devices::Harness;
use crate::support::*;
use crate::vqueue::{lay_out, Scenario};
use proptest::prelude::*;
use vmm_devices::bus::{MmioBus, MmioRange};
use vmm_devices::virtio::balloon::VirtioBalloonMmio;
use vmm_devices::virtio::blk_transport::VirtioBlkMmio;
use vmm_devices::virtio::mem::VirtioMemMmio;
use vmm_devices::virtio::net_transport::VirtioNetMmio;
use vmm_devices::virtio::regs::{reg, MAGIC};
use vmm_devices::virtio::rng_transport::VirtioRngMmio;
use vmm_devices::virtio::vsock::VirtioVsockMmio;

pub const BASE: u64 = 0xd000_0000;
pub const WINDOW: u64 = 0x1000;

#[derive(Debug, Clone)]
pub enum Op {
    Write { off: u64, val: u64, len: u8 },
    Read { off: u64, len: u8 },
}

const REGISTERS: [u64; 22] = [
    reg::MAGIC_VALUE,
    reg::VERSION,
    reg::DEVICE_ID,
    reg::VENDOR_ID,
    reg::HOST_FEATURES,
    reg::HOST_FEATURES_SEL,
    reg::GUEST_FEATURES,
    reg::GUEST_FEATURES_SEL,
    reg::QUEUE_SEL,
    reg::QUEUE_NUM_MAX,
    reg::QUEUE_NUM,
    reg::QUEUE_READY,
    reg::QUEUE_NOTIFY,
    reg::INTERRUPT_STATUS,
    reg::INTERRUPT_ACK,
    reg::STATUS,
    reg::QUEUE_DESC_LOW,
    reg::QUEUE_DESC_HIGH,
    reg::QUEUE_DRIVER_LOW,
    reg::QUEUE_DRIVER_HIGH,
    reg::QUEUE_DEVICE_LOW,
    reg::QUEUE_DEVICE_HIGH,
];

fn offset() -> impl Strategy<Value = u64> {
    prop_oneof![
        8 => prop::sample::select(REGISTERS.to_vec()),
        2 => (0u64..0x40).prop_map(|k| reg::CONFIG + k),
        1 => prop::sample::select(REGISTERS.to_vec()).prop_flat_map(|r| (1u64..4).prop_map(move |d| r + d)),
        1 => 0..WINDOW,
    ]
}

fn value() -> impl Strategy<Value = u64> {
    prop_oneof![
        3 => interesting_u32().prop_map(u64::from),
        2 => queue_size().prop_map(u64::from),
        // STATUS progressions, including reset (0) and FAILED (0x80).
        2 => prop::sample::select(vec![0u64, 1, 3, 7, 11, 15, 0x40, 0x80, 0xFF]),
        2 => guest_addr().prop_flat_map(|a| prop::sample::select(vec![a & 0xFFFF_FFFF, a >> 32])),
        1 => any::<u64>(),
    ]
}

fn width() -> impl Strategy<Value = u8> {
    prop_oneof![8 => Just(4u8), 1 => prop::sample::select(vec![1u8, 2, 8]), 1 => any::<u8>()]
}

pub fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        5 => (offset(), value(), width()).prop_map(|(off, val, len)| Op::Write { off, val, len }),
        // Kicks for queues 0..3 and beyond.
        2 => prop_oneof![0u64..4, any::<u32>().prop_map(u64::from)]
            .prop_map(|val| Op::Write { off: reg::QUEUE_NOTIFY, val, len: 4 }),
        2 => (offset(), width()).prop_map(|(off, len)| Op::Read { off, len }),
    ]
}

pub fn ops() -> impl Strategy<Value = Vec<Op>> {
    prop::collection::vec(op(), 0..48)
}

/// Run `ops` through an MMIO bus, as vCPU exits would deliver them.
pub fn drive(bus: &MmioBus, ops: &[Op]) {
    for op in ops {
        match *op {
            Op::Write { off, val, len } => {
                let _ = bus.write(BASE + off, val, len);
            }
            Op::Read { off, len } => {
                let _ = bus.read(BASE + off, len);
            }
        }
    }
}

/// Rings for queue `q` of a device, side by side in R0 (size <= 256).
pub fn queue_rings(q: u32, size: u16) -> Rings {
    let base = 0x1000 + u64::from(q) * 0x3000;
    Rings {
        size,
        desc: base,
        avail: base + 0x1000,
        used: base + 0x1800,
    }
}

pub fn check_registers(bus: &MmioBus, queues: u32, queue_num_max: u32) {
    let read = |off| bus.read(BASE + off, 4).expect("register read");
    assert_eq!(read(reg::MAGIC_VALUE) as u32, MAGIC, "MAGIC changed");
    for q in 0..=queues {
        let _ = bus.write(BASE + reg::QUEUE_SEL, u64::from(q), 4);
        let num = read(reg::QUEUE_NUM) as u32;
        assert!(
            num == 0 || (num.is_power_of_two() && num <= queue_num_max),
            "queue {q} reports size {num}"
        );
        if read(reg::QUEUE_READY) == 1 {
            assert!(num != 0, "queue {q} reports ready with size 0");
        }
    }
}

/// Saved state survives postcard exactly, and the production restore into
/// a fresh device accepts it. Restore may normalise (it drops the cursor of
/// a queue that is not ready), so restore-then-save must be a fixed point
/// after one round rather than equal to the original.
pub fn check_round_trip<D: Harness>(dev: &D) {
    let Some(state) = dev.save() else { return };
    let bytes = postcard::to_allocvec(&state).unwrap();
    let decoded: D::State = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, state, "{}: postcard round trip", D::NAME);
    let once = restore_then_save::<D>(state);
    let twice = restore_then_save::<D>(once.clone());
    assert_eq!(twice, once, "{}: restore then save is not stable", D::NAME);
}

fn restore_then_save<D: Harness>(state: D::State) -> D::State {
    let (mut fresh, _ctx) = D::make();
    fresh
        .restore(state)
        .unwrap_or_else(|e| panic!("{}: restore of its own saved state failed: {e}", D::NAME));
    fresh.save().expect("a restored device saves")
}

pub fn run<D: Harness + 'static>(setup: Option<(u32, Vec<Scenario>)>, ops: &[Op]) {
    let (dev, ctx) = D::make();
    if let Some((features, scenarios)) = &setup {
        negotiate(&dev, *features, 1);
        for (q, s) in scenarios.iter().enumerate().take(D::QUEUES as usize) {
            let rings = queue_rings(q as u32, s.rings.size.clamp(1, 256));
            if let Some(mem) = &ctx.mem {
                let mut placed = s.clone();
                placed.rings = rings;
                lay_out(mem, &placed);
            }
            configure_queue(&dev, q as u32, &rings);
        }
        activate(&dev);
    }
    let mut bus = MmioBus::new();
    let dev = std::sync::Arc::new(dev);
    bus.insert(MmioRange::new(BASE, WINDOW), Box::new(dev.clone()))
        .unwrap();
    drive(&bus, ops);
    dev.after();
    check_registers(&bus, D::QUEUES, D::QUEUE_NUM_MAX);
    check_round_trip(dev.as_ref());
}

pub fn setup() -> impl Strategy<Value = Option<(u32, Vec<Scenario>)>> {
    prop::option::weighted(
        0.6,
        (
            interesting_u32(),
            prop::collection::vec(crate::vqueue::scenario(), 3),
        ),
    )
}

macro_rules! register_properties {
    ($($name:ident: $device:ty, $cases:expr;)*) => {$(
        proptest! {
            #![proptest_config(config($cases))]
            #[test]
            fn $name(setup in setup(), ops in ops()) {
                run::<$device>(setup, &ops);
            }
        }
    )*};
}

register_properties! {
    blk_registers: VirtioBlkMmio, 128;
    net_registers: VirtioNetMmio, 128;
    vsock_registers: VirtioVsockMmio, 128;
    rng_registers: VirtioRngMmio, 128;
    balloon_registers: VirtioBalloonMmio, 128;
    mem_registers: VirtioMemMmio, 32;
}
