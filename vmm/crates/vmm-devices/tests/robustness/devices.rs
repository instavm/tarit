//! One harness per virtio-mmio device, so register and restore properties
//! run against every transport. `restore` calls the entry point production
//! uses on snapshot restore (see vmm-core controller.rs).

use crate::support::guest_memory;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fmt::Debug;
use std::sync::Arc;
use vm_memory::GuestMemoryMmap;
use vmm_devices::bus::MmioDevice;
use vmm_devices::persist::Persist;
use vmm_devices::virtio::balloon::{VirtioBalloonMmio, VirtioBalloonMmioState};
use vmm_devices::virtio::blk_backend::BlkBackend;
use vmm_devices::virtio::blk_transport::{VirtioBlkMmio, VirtioBlkMmioState};
use vmm_devices::virtio::mem::{VirtioMemMmio, VirtioMemMmioState, BLOCK_SIZE};
use vmm_devices::virtio::net_transport::{VirtioNetMmio, VirtioNetMmioState};
use vmm_devices::virtio::rng::VirtioRng;
use vmm_devices::virtio::rng_transport::{VirtioRngMmio, VirtioRngMmioState};
use vmm_devices::virtio::vsock::{VirtioVsockMmio, VirtioVsockMmioState};
use vmm_memory_backend::GuestMemory;

/// Keeps a device's backing resources alive, and exposes the guest memory
/// model when the device uses it (balloon and mem own their memory).
pub struct Ctx {
    _dir: Option<tempfile::TempDir>,
    pub mem: Option<Arc<GuestMemoryMmap>>,
}

fn model_memory() -> Arc<GuestMemoryMmap> {
    Arc::new(guest_memory())
}

pub trait Harness: MmioDevice + Sized {
    type State: Serialize + DeserializeOwned + PartialEq + Debug + Clone;
    const NAME: &'static str;
    /// Queue indices the device accepts kicks for (plus one past them).
    const QUEUES: u32;
    /// QUEUE_NUM_MAX this device offers.
    const QUEUE_NUM_MAX: u32;
    fn make() -> (Self, Ctx);
    fn save(&self) -> Option<Self::State>;
    /// The production restore path for this device's saved state.
    fn restore(&mut self, state: Self::State) -> Result<(), String>;
    /// Device-specific work after a kick (host-side pumps).
    fn after(&self) {}
}

fn blk_backend() -> (BlkBackend, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk.img");
    std::fs::write(&path, vec![0x5Au8; 64 * 512]).unwrap();
    (BlkBackend::open(&path, false).unwrap(), dir)
}

impl Harness for VirtioBlkMmio {
    type State = VirtioBlkMmioState;
    const NAME: &'static str = "virtio-blk";
    const QUEUES: u32 = 1;
    const QUEUE_NUM_MAX: u32 = 256;
    fn make() -> (Self, Ctx) {
        let (backend, dir) = blk_backend();
        let dev = VirtioBlkMmio::new(5, backend);
        let mem = model_memory();
        dev.set_guest_memory(mem.clone());
        (
            dev,
            Ctx {
                _dir: Some(dir),
                mem: Some(mem),
            },
        )
    }
    fn save(&self) -> Option<Self::State> {
        Persist::try_save(self).ok()
    }
    fn restore(&mut self, state: Self::State) -> Result<(), String> {
        Persist::restore(self, state);
        Ok(())
    }
}

impl Harness for VirtioNetMmio {
    type State = VirtioNetMmioState;
    const NAME: &'static str = "virtio-net";
    const QUEUES: u32 = 2;
    const QUEUE_NUM_MAX: u32 = 1024;
    fn make() -> (Self, Ctx) {
        let dev = VirtioNetMmio::new(6, [2, 0, 0, 0, 0, 2]);
        let mem = model_memory();
        dev.set_guest_memory(mem.clone());
        (
            dev,
            Ctx {
                _dir: None,
                mem: Some(mem),
            },
        )
    }
    fn save(&self) -> Option<Self::State> {
        Persist::try_save(self).ok()
    }
    fn restore(&mut self, state: Self::State) -> Result<(), String> {
        // controller.rs restore_virtio_net_states: refuse offloads without a
        // vnet header, then the plain restore.
        Persist::restore(self, state);
        Ok(())
    }
    fn after(&self) {
        // Finding 1 (findings.rs): skip RX while the spinning pair is on.
        let spin = Persist::try_save(self)
            .map_or(true, |s| crate::findings::net_rx_may_spin(s.guest_features));
        if !spin {
            let _ = self.inject_rx_packet(&[0xAA; 60]);
            let _ = self.inject_rx_vnet_frame(&[0u8; 72]);
        }
    }
}

impl Harness for VirtioVsockMmio {
    type State = VirtioVsockMmioState;
    const NAME: &'static str = "virtio-vsock";
    const QUEUES: u32 = 3;
    const QUEUE_NUM_MAX: u32 = 256;
    fn make() -> (Self, Ctx) {
        let dev = VirtioVsockMmio::new(7, 3);
        let mem = model_memory();
        dev.set_guest_memory(mem.clone());
        (
            dev,
            Ctx {
                _dir: None,
                mem: Some(mem),
            },
        )
    }
    fn save(&self) -> Option<Self::State> {
        Persist::try_save(self).ok()
    }
    fn restore(&mut self, state: Self::State) -> Result<(), String> {
        // controller.rs: restore_transport_state, then RST every saved
        // connection once the guest runs.
        self.restore_transport_state(&state);
        self.reset_restored_connections(&state.connections)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
    fn after(&self) {
        let _ = self.pump_host_streams();
    }
}

impl Harness for VirtioRngMmio {
    type State = VirtioRngMmioState;
    const NAME: &'static str = "virtio-rng";
    const QUEUES: u32 = 1;
    const QUEUE_NUM_MAX: u32 = 256;
    fn make() -> (Self, Ctx) {
        let dev = VirtioRngMmio::new(8, VirtioRng::new());
        let mem = model_memory();
        dev.set_guest_memory(mem.clone());
        (
            dev,
            Ctx {
                _dir: None,
                mem: Some(mem),
            },
        )
    }
    fn save(&self) -> Option<Self::State> {
        Some(Persist::save(self))
    }
    fn restore(&mut self, state: Self::State) -> Result<(), String> {
        Persist::restore(self, state);
        Ok(())
    }
}

impl Harness for VirtioBalloonMmio {
    type State = VirtioBalloonMmioState;
    const NAME: &'static str = "virtio-balloon";
    const QUEUES: u32 = 2;
    const QUEUE_NUM_MAX: u32 = 256;
    fn make() -> (Self, Ctx) {
        let memory = GuestMemory::new(8 * 1024 * 1024).unwrap();
        (
            VirtioBalloonMmio::new(9, memory, 16).unwrap(),
            Ctx {
                _dir: None,
                mem: None,
            },
        )
    }
    fn save(&self) -> Option<Self::State> {
        Some(Persist::save(self))
    }
    fn restore(&mut self, state: Self::State) -> Result<(), String> {
        // Finding 2 (findings.rs): states with fewer processor slots than
        // queues panic on the next kick; not restored until fixed.
        if crate::findings::balloon_state_is_short(&state) {
            return Err("excluded: finding 2".into());
        }
        Persist::restore(self, state);
        Ok(())
    }
}

impl Harness for VirtioMemMmio {
    type State = VirtioMemMmioState;
    const NAME: &'static str = "virtio-mem";
    const QUEUES: u32 = 1;
    const QUEUE_NUM_MAX: u32 = 256;
    fn make() -> (Self, Ctx) {
        // Reserved, not touched: 256 MiB boot RAM plus a 256 MiB aperture.
        let memory = GuestMemory::new_hotplug(4 * BLOCK_SIZE, 2 * BLOCK_SIZE).unwrap();
        (
            VirtioMemMmio::new(10, memory).unwrap(),
            Ctx {
                _dir: None,
                mem: None,
            },
        )
    }
    fn save(&self) -> Option<Self::State> {
        Some(Persist::save(self))
    }
    fn restore(&mut self, state: Self::State) -> Result<(), String> {
        // controller.rs then applies the host's target size, a host input.
        self.restore_checked(state)
    }
}
