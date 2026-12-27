//! VMM controller — manages the single VM lifecycle (1:1 model).
//!
//! One VMM process = one microVM. The controller owns at most one VM at a
//! time. Lifecycle: boot → (pause/resume)* → snapshot/restore → stop.

use crate::config::VmConfig;
use crate::error::{Result, VmmError};
use crate::gc::OwnedScratchFile;
use crate::state::VmState;
use std::path::Path;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tarit_proto::ScratchIdentity;

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const EXEC_OUTPUT_CAP: usize = 16 * 1024 * 1024;
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const EXEC_OUTPUT_TRUNCATED: &[u8] = b"\n[VMM exec output truncated]\n";
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const EXEC_OUTPUT_PAYLOAD_CAP: usize = EXEC_OUTPUT_CAP - EXEC_OUTPUT_TRUNCATED.len();
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const EXEC_ACC_TAIL_CAP: usize = 64 * 1024;

/// Privileged exec transport the guest agent must report in its readiness
/// reply. A snapshot whose RAM holds an agent of another transport cannot be
/// used with this VMM, whatever its file format.
pub const AGENT_TRANSPORT_VERSION: u32 = 2;

/// A nonce binds transport compatibility to the currently executing agent,
/// including after a RAM snapshot restore. Serial is a trusted control channel;
/// this gate diagnoses version mismatches, not guest-root impersonation.
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn privileged_agent_probe_reply(line: &[u8], token: &str) -> Result<bool> {
    let legacy = format!("VMM_PROBE_OK:{token}");
    let current = format!("{legacy}:TRANSPORT={AGENT_TRANSPORT_VERSION}");
    if line == current.as_bytes() {
        return Ok(true);
    }
    if line == legacy.as_bytes() || line.starts_with(format!("{legacy}:TRANSPORT=").as_bytes()) {
        return Err(VmmError::Device(
            "AGENT_TRANSPORT_INCOMPATIBLE: privileged transport v2 required; rebuild the guest agent/rootfs and recapture golden, warm, and hibernation snapshots (updating the disk does not update an agent restored from RAM)".into(),
        ));
    }
    Ok(false)
}

/// First line the guest agent writes on each of its channels. On the serial
/// port it comes once the agent has the port open and is about to read from it.
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
pub(crate) const AGENT_READY_LINE: &str = "VMM_AGENT_READY";

/// Wait until `deadline` for the answer to the readiness question `token`,
/// which the caller has just sent. `Ok(false)` means there was none.
///
/// Whatever reaches a booting guest before its agent has the serial port open
/// is lost: the console takes it. The caller would then sit out the whole
/// timeout although the guest is up. So `ask_again` is called when the agent's
/// ready line shows that it reads the port now, at most once for each wait: a
/// guest may print that line as often as it likes.
///
/// Both questions carry the same token. The agent answers in order, so an
/// answer left over comes before that of anything sent later, where no other
/// token matches it.
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn await_probe_reply(
    token: &str,
    deadline: std::time::Instant,
    mut read_output: impl FnMut() -> Vec<u8>,
    mut ask_again: impl FnMut(),
) -> Result<bool> {
    let mut asked_again = false;
    let mut acc = Vec::new();
    while std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(2));
        acc.extend_from_slice(&read_output());
        while let Some(pos) = acc.iter().position(|&byte| byte == b'\n') {
            let mut line: Vec<u8> = acc.drain(..=pos).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if privileged_agent_probe_reply(&line, token)? {
                return Ok(true);
            }
            if !asked_again && line == AGENT_READY_LINE.as_bytes() {
                asked_again = true;
                ask_again();
            }
        }
        if acc.len() > 4096 {
            acc.drain(..acc.len() - 4096);
        }
    }
    Ok(false)
}

/// State backing a VM whose vCPU is actively executing in a background thread.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
pub struct RunningVm {
    pub kvm_vm: crate::kvm::KvmVm,
    pub vcpu_thread: crate::vcpu_thread::VcpuThread,
    /// Application-processor (AP) vCPU threads for SMP (`vcpus.count > 1`).
    /// Empty for a uniprocessor VM. They share the BSP's `Serial` and MMIO bus,
    /// and are paused/resumed/stopped together with the BSP.
    pub ap_threads: Vec<crate::vcpu_thread::VcpuThread>,
    pub loaded_entry: u64,
    /// Per-volume queue workers. Declared before their device/eventfd owners so
    /// they are stopped and joined before those resources are dropped.
    pub blk_io_loops: Vec<vmm_devices::virtio::blk_io_loop::BlkIoLoop>,
    /// virtio-net host<->tap I/O loops. Each is dropped (which stops+joins the
    /// thread) before `keep_alive_fds`, whose EventFds the loops reference as
    /// their TX kick fd — so declaration order here is load-bearing.
    pub net_io_loops: Vec<vmm_devices::virtio::net_io_loop::NetIoLoop>,
    pub blk_devices: Vec<Arc<vmm_devices::virtio::blk_transport::VirtioBlkMmio>>,
    pub net_devices: Vec<Arc<vmm_devices::virtio::net_transport::VirtioNetMmio>>,
    pub memory_device: Option<Arc<vmm_devices::virtio::mem::VirtioMemMmio>>,
    pub memory_irq_resample: Option<LevelIrqResample>,
    pub balloon_device: Option<Arc<vmm_devices::virtio::balloon::VirtioBalloonMmio>>,
    /// virtio-rng transport, kept so snapshots carry its queue state.
    pub rng_device: Option<Arc<vmm_devices::virtio::rng_transport::VirtioRngMmio>>,
    /// Reasserts the balloon's level IRQ after guest EOI when another virtio
    /// cause arrived during the interrupt-service window.
    pub balloon_irq_resample: Option<LevelIrqResample>,
    /// TAP devices backing the virtio-net loops; closed after the loops stop.
    pub taps: Vec<vmm_net::tap::Tap>,
    /// virtio-vsock host pump thread (host→guest RX). Dropped before the irqfds.
    pub vsock_pump: Option<vmm_devices::virtio::vsock_io_loop::VsockPump>,
    /// Host side of the vsock exec channel (accepts the guest agent's dial).
    pub vsock_exec: Option<std::sync::Arc<crate::vsock_exec::VsockExecChannel>>,
    /// Host side of the interactive PTY channel (connects to guest port 1022).
    pub vsock_pty: Option<std::sync::Arc<crate::vsock_pty::VsockPtyChannel>>,
    /// irqfd EventFds that must stay open for the VM's lifetime. Owned here so
    /// they are closed when the VM stops — create/stop cycles must not leak fds
    /// (a PaaS churns through many thousands of VMs per host).
    pub keep_alive_fds: Vec<vmm_sys_util::eventfd::EventFd>,
    /// KVM dirty logging was enabled before any vCPU ran, so every guest
    /// write since this VM started is tracked.
    pub dirty_logging_from_start: bool,
}

/// A VM instance with its memory available for snapshot.
pub struct VmInstance {
    pub state: VmState,
    /// Monotonic, process-unique id for this instance. Long-running operations
    /// that must release the controller lock (live snapshot) record it before
    /// and re-check it after, so a concurrent stop + create cannot get an old
    /// VM's `RunningVm` grafted onto the new instance in the slot.
    pub generation: u64,
    /// When this instance was created in-process, for uptime reporting.
    pub created_at: std::time::Instant,
    /// Path of the most recent snapshot of this VM (the parent for the next
    /// incremental diff). `None` until the first snapshot. Enables diff chains:
    /// each diff references its parent so restore can replay base + diffs.
    pub last_snapshot: Option<String>,
    /// Header of the full snapshot whose moment the dirty log is counted from,
    /// set only right after a full snapshot is written or restored. A caller
    /// that hands back a file with exactly this header (see
    /// [`VmmController::snapshot_with_options`]) gets a full snapshot whose
    /// pause covers only the pages dirtied since. Cleared by anything else that
    /// consumes the dirty log (diff and live snapshots, suspend).
    pub base_identity: Option<[u8; 32]>,
    /// The snapshot this VM was restored from, held open while it is still the
    /// dirty log's reference, so a checkpoint can use it as its base without
    /// the caller naming (or keeping) the file. Only lazy and mapped restores
    /// hold it, since those keep the file open for the VM's life anyway.
    pub restore_base: Option<Arc<std::fs::File>>,
    /// VMM-owned scratch files removed when this VM stops or is dropped.
    pub transient_files: VmTransientFiles,
    /// True once KVM dirty-page logging has been enabled for this VM (after the
    /// first snapshot), so subsequent diff snapshots capture only changed pages.
    pub dirty_logging: bool,
    pub config: VmConfig,
    pub guest_mem: Option<vmm_memory_backend::GuestMemory>,
    pub state_blob: Option<Vec<u8>>,
    pub mem_dump: Option<Vec<u8>>,
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub lazy_restore: Option<vmm_memory_backend::LazyRestore>,
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub running: Option<RunningVm>,
    /// Keeps the process's private runtime directory in place while this VM
    /// exists. Declared last, so it is released after everything above.
    pub runtime_dir: RuntimeDirUse,
}

impl Drop for VmInstance {
    fn drop(&mut self) {
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        stop_running_vm(self);
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        {
            self.lazy_restore = None;
        }
        self.transient_files.cleanup();
    }
}

/// VMs in this process (built or being built) that keep files in its private
/// runtime directory. The directory is removed when the last one goes, under
/// the same lock that registers a new one, so one VM's teardown cannot remove
/// it while another VM is staging a socket or file there.
static RUNTIME_DIR_USERS: Mutex<usize> = Mutex::new(0);

#[derive(Debug)]
pub struct RuntimeDirUse(());

impl RuntimeDirUse {
    pub(crate) fn acquire() -> Self {
        *RUNTIME_DIR_USERS.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        Self(())
    }
}

impl Drop for RuntimeDirUse {
    fn drop(&mut self) {
        let mut users = RUNTIME_DIR_USERS.lock().unwrap_or_else(|e| e.into_inner());
        *users = users.saturating_sub(1);
        if *users == 0 {
            cleanup_private_runtime_dir();
        }
    }
}

/// Scratch files owned by one VM instance.
#[derive(Debug, Default)]
pub struct VmTransientFiles {
    /// Live snapshots taken of this VM. Each one is kept until the VM stops or
    /// its ownership is transferred, so taking a second live snapshot never
    /// deletes the path an earlier call already handed to a caller.
    live_snapshots: Vec<OwnedScratchFile>,
    suspend_snapshot: Option<OwnedScratchFile>,
    snapshots: Vec<OwnedScratchFile>,
    owned_overlays: Vec<OwnedScratchFile>,
}

impl VmTransientFiles {
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn from_owned_overlays(owned_overlays: Vec<OwnedScratchFile>) -> Self {
        Self {
            owned_overlays,
            ..Self::default()
        }
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn add_live_snapshot_owned(&mut self, path: OwnedScratchFile) {
        self.live_snapshots.push(path);
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn set_suspend_snapshot(&mut self, path: OwnedScratchFile) {
        if let Some(old) = self.suspend_snapshot.replace(path) {
            remove_owned_scratch_file(&old);
        }
    }

    fn add_snapshot(&mut self, snapshot: OwnedScratchFile) {
        self.snapshots.push(snapshot);
    }

    /// A disk upper that lives in `dir`, this process's runtime directory.
    /// The directory is removed with the process, so such an upper cannot
    /// move to another one.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn overlay_in(&self, dir: &Path) -> Option<&Path> {
        self.owned_overlays
            .iter()
            .map(OwnedScratchFile::path)
            .find(|path| path.starts_with(dir))
    }

    /// The uppers this VM's stop would remove, by path and inode.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn owned_overlay_inodes(&self) -> Vec<(PathBuf, u64, u64)> {
        self.owned_overlays
            .iter()
            .filter_map(|owned| {
                let identity = owned.identity()?;
                Some((owned.path().to_path_buf(), identity.device, identity.inode))
            })
            .collect()
    }

    /// Stop owning these uppers without removing them: a migration handed
    /// the right to remove them to the destination.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn hand_over_overlays(&mut self, paths: &[PathBuf]) {
        // Dropping an OwnedScratchFile leaves its file in place.
        self.owned_overlays
            .retain(|owned| !paths.iter().any(|path| owned.path() == path));
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn adopt_overlays(&mut self, overlays: Vec<OwnedScratchFile>) {
        self.owned_overlays.extend(overlays);
    }

    fn release(&mut self, path: &str, identity: &ScratchIdentity) -> bool {
        let path = Path::new(path);
        let Some((kind, index)) = self.find_owned(path, identity) else {
            return false;
        };
        match kind {
            OwnedScratchKind::LiveSnapshot => {
                self.live_snapshots.remove(index);
            }
            OwnedScratchKind::SuspendSnapshot => {
                self.suspend_snapshot.take();
            }
            OwnedScratchKind::Snapshot => {
                self.snapshots.remove(index);
            }
            OwnedScratchKind::Overlay => {
                self.owned_overlays.remove(index);
            }
        }
        true
    }

    fn find_owned(
        &self,
        path: &Path,
        identity: &ScratchIdentity,
    ) -> Option<(OwnedScratchKind, usize)> {
        if let Some(index) = self
            .live_snapshots
            .iter()
            .position(|file| file.path() == path && file.matches_identity(identity))
        {
            return Some((OwnedScratchKind::LiveSnapshot, index));
        }
        if self
            .suspend_snapshot
            .as_ref()
            .is_some_and(|file| file.path() == path && file.matches_identity(identity))
        {
            return Some((OwnedScratchKind::SuspendSnapshot, 0));
        }
        if let Some(index) = self
            .snapshots
            .iter()
            .position(|file| file.path() == path && file.matches_identity(identity))
        {
            return Some((OwnedScratchKind::Snapshot, index));
        }
        self.owned_overlays
            .iter()
            .position(|file| file.path() == path && file.matches_identity(identity))
            .map(|index| (OwnedScratchKind::Overlay, index))
    }

    fn cleanup(&mut self) {
        for path in self.live_snapshots.drain(..) {
            remove_owned_scratch_file(&path);
        }
        if let Some(path) = self.suspend_snapshot.take() {
            remove_owned_scratch_file(&path);
        }
        for path in self.snapshots.drain(..) {
            remove_owned_scratch_file(&path);
        }
        for path in self.owned_overlays.drain(..) {
            remove_owned_scratch_file(&path);
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum OwnedScratchKind {
    LiveSnapshot,
    SuspendSnapshot,
    Snapshot,
    Overlay,
}

/// Allocate the next process-unique VM generation.
fn next_vm_generation() -> u64 {
    static VM_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    VM_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn remove_owned_scratch_file(file: &OwnedScratchFile) {
    match file.remove() {
        Ok(true) => log::info!("removed VM scratch file {}", file.path().display()),
        Ok(false) => {}
        Err(e) => log::warn!("remove VM scratch file {}: {e}", file.path().display()),
    }
}

fn replay_consumed_dirty(vm: &VmInstance, dirty: Option<&vmm_memory_backend::dirty::DirtyBitmap>) {
    let (Some(guest_mem), Some(dirty)) = (vm.guest_mem.as_ref(), dirty) else {
        return;
    };
    for pfn in dirty.dirty_pfns() {
        guest_mem.mark_host_dirty(pfn.saturating_mul(4096), 4096);
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn replay_live_snapshot_dirty(
    controller: &VmmController,
    generation: u64,
    dirty: &vmm_memory_backend::dirty::DirtyBitmap,
) {
    let slot = controller.lock();
    if let Some(vm) = slot.as_ref().filter(|vm| vm.generation == generation) {
        replay_consumed_dirty(vm, Some(dirty));
    }
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
struct OwnedOverlayGuard {
    files: Vec<OwnedScratchFile>,
    armed: bool,
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
impl OwnedOverlayGuard {
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn create(config: &VmConfig) -> Result<Self> {
        let mut files = Vec::new();
        for path in config
            .volumes
            .iter()
            .filter_map(|volume| volume.overlay.as_deref())
            .map(PathBuf::from)
        {
            match OwnedScratchFile::create_new(&path) {
                Ok(file) => files.push(file),
                Err(error) => {
                    for file in files.drain(..) {
                        remove_owned_scratch_file(&file);
                    }
                    return Err(VmmError::Snapshot(format!(
                        "create private overlay {}: {error}",
                        path.display()
                    )));
                }
            }
        }
        Ok(Self { files, armed: true })
    }

    fn from_created(files: Vec<OwnedScratchFile>) -> Self {
        Self { files, armed: true }
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn adopt(&mut self, files: Vec<OwnedScratchFile>) {
        self.files.extend(files);
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn disarm(mut self) -> Vec<OwnedScratchFile> {
        self.armed = false;
        std::mem::take(&mut self.files)
    }
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
impl Drop for OwnedOverlayGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        for file in &self.files {
            remove_owned_scratch_file(file);
        }
    }
}

/// The VMM controller — owns at most one VM (1:1 process model).
/// See [`VmmController::net_counters`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetCounters {
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub vcpu_kicks: u64,
}

pub struct VmmController {
    vm: Arc<Mutex<Option<VmInstance>>>,
    lifecycle: Mutex<Option<LifecycleOp>>,
    /// Serialize every guest-agent request across both the framed vsock path
    /// and UART fallback.  The vsock channel has its own gate, but that alone
    /// does not prevent two callers from racing into UART while vsock is
    /// disconnected or reconnecting and splicing shell input in its 64-byte
    /// FIFO.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    guest_agent: Mutex<()>,
    /// Where a live migration in or out of this VMM stands, for status and
    /// for refusing an unsafe resume.
    migration: Mutex<MigrationMark>,
}

/// A live migration's standing on this side.
#[cfg_attr(
    not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")),
    allow(dead_code)
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MigrationMark {
    None,
    /// Destination: receiving migration `id` (0 until its hello is read);
    /// no vCPU has run here.
    Receiving {
        id: u64,
        secret: [u8; 16],
    },
    /// Destination: the vCPUs of migration `id` were released here (or about
    /// to be), so the VM ran here even if it no longer does. Published before
    /// the release, by the same lock that refuses a fenced migration.
    StartedHere {
        id: u64,
    },
    /// Destination: migration `id` crossed cutover and the VM runs here.
    Completed {
        id: u64,
    },
    /// Destination: migration `id` was fenced before it started here and
    /// never will. Its secret is the source's proof of that.
    Aborted {
        id: u64,
        secret: [u8; 16],
    },
    /// Source: the state of migration `id` was sent and no answer came. The
    /// VM is paused here and may have run on the destination.
    OutcomeUnknown {
        id: u64,
        secret: [u8; 16],
    },
}

#[cfg_attr(
    not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")),
    allow(dead_code)
)]
fn hex16(bytes: &[u8; 16]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg_attr(
    not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")),
    allow(dead_code)
)]
fn parse_hex16(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg_attr(
    not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")),
    allow(dead_code)
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LifecycleOp {
    Create,
    Snapshot,
    LiveSnapshot,
    Migrate,
    Restore,
    Suspend,
    Pause,
    Resume,
    Stop,
}

impl LifecycleOp {
    fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Snapshot => "snapshot",
            Self::LiveSnapshot => "live_snapshot",
            Self::Migrate => "migrate",
            Self::Restore => "restore",
            Self::Suspend => "suspend",
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::Stop => "stop",
        }
    }
}

#[derive(Debug)]
struct LifecycleGuard<'a> {
    state: &'a Mutex<Option<LifecycleOp>>,
    op: LifecycleOp,
}

impl Drop for LifecycleGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.as_ref() == Some(&self.op) {
            *state = None;
        }
    }
}

impl VmmController {
    /// Configure deterministic per-volume storage latency for Linux/KVM
    /// integration tests. This API is absent from production builds.
    #[cfg(all(
        target_arch = "x86_64",
        target_os = "linux",
        feature = "boot",
        feature = "test-failpoints"
    ))]
    pub fn set_test_block_service_delay(
        &self,
        volume_index: usize,
        delay: std::time::Duration,
    ) -> Result<()> {
        let slot = self.lock();
        let running = slot
            .as_ref()
            .and_then(|vm| vm.running.as_ref())
            .ok_or_else(|| VmmError::InvalidConfig("no running VM".into()))?;
        let device = running.blk_devices.get(volume_index).ok_or_else(|| {
            VmmError::InvalidConfig(format!("volume index {volume_index} is out of range"))
        })?;
        device
            .set_test_service_delay(delay)
            .map_err(|error| VmmError::Device(format!("set block service delay: {error}")))
    }

    /// Return the number of requests currently held in one block device's
    /// test-only latency injection point.
    #[cfg(all(
        target_arch = "x86_64",
        target_os = "linux",
        feature = "boot",
        feature = "test-failpoints"
    ))]
    pub fn test_block_delayed_services(&self, volume_index: usize) -> Result<usize> {
        let slot = self.lock();
        let running = slot
            .as_ref()
            .and_then(|vm| vm.running.as_ref())
            .ok_or_else(|| VmmError::InvalidConfig("no running VM".into()))?;
        let device = running.blk_devices.get(volume_index).ok_or_else(|| {
            VmmError::InvalidConfig(format!("volume index {volume_index} is out of range"))
        })?;
        Ok(device.test_delayed_services())
    }

    #[cfg(all(
        target_arch = "x86_64",
        target_os = "linux",
        feature = "boot",
        feature = "test-failpoints"
    ))]
    pub fn test_block_device(&self, index: usize) -> Arc<vmm_devices::virtio::VirtioBlkMmio> {
        self.lock()
            .as_ref()
            .unwrap()
            .running
            .as_ref()
            .unwrap()
            .blk_devices[index]
            .clone()
    }

    /// Pause and immediately resume only the vCPUs. Used to prove that a slow
    /// storage backend cannot occupy the KVM execution/control thread.
    #[cfg(all(
        target_arch = "x86_64",
        target_os = "linux",
        feature = "boot",
        feature = "test-failpoints"
    ))]
    pub fn test_vcpu_pause_round_trip(&self) -> Result<()> {
        let mut slot = self.lock();
        let vm = slot
            .as_mut()
            .ok_or_else(|| VmmError::InvalidConfig("no running VM".into()))?;
        if pause_running_vcpus(vm)? {
            resume_running_vcpus(vm)?;
        }
        Ok(())
    }

    pub fn new() -> Self {
        Self {
            vm: Arc::new(Mutex::new(None)),
            lifecycle: Mutex::new(None),
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            guest_agent: Mutex::new(()),
            migration: Mutex::new(MigrationMark::None),
        }
    }

    fn migration_mark(&self) -> MigrationMark {
        *self.migration.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg_attr(
        not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")),
        allow(dead_code)
    )]
    fn set_migration_mark(&self, mark: MigrationMark) {
        *self.migration.lock().unwrap_or_else(|e| e.into_inner()) = mark;
    }

    /// Lock the VM slot, recovering from a poisoned mutex. API handlers are
    /// panic-isolated by `catch_unwind` in the RPC layer, but a panic while the
    /// lock is held would otherwise poison it and turn every subsequent request
    /// into a `PoisonError` panic — bricking the whole VM process. Recovering
    /// the inner value keeps the process serviceable.
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<VmInstance>> {
        self.vm.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn begin_lifecycle(&self, op: LifecycleOp) -> Result<LifecycleGuard<'_>> {
        let mut state = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(active) = *state {
            return Err(VmmError::InvalidConfig(format!(
                "lifecycle operation already in progress: {}",
                active.as_str()
            )));
        }
        *state = Some(op);
        drop(state);
        Ok(LifecycleGuard {
            state: &self.lifecycle,
            op,
        })
    }

    fn begin_empty_restore(&self) -> Result<LifecycleGuard<'_>> {
        // The lifecycle guard excludes create/stop/another restore until the
        // replacement is installed. Check before opening snapshots or adopting
        // descriptors so a rejected restore cannot disturb the existing VM.
        let guard = self.begin_lifecycle(LifecycleOp::Restore)?;
        if self.lock().is_some() {
            return Err(VmmError::InvalidConfig(
                "VM already exists (1:1 model — stop first)".into(),
            ));
        }
        Ok(guard)
    }

    /// Boot the single VM. Error if one already exists.
    pub fn create(&self, config: VmConfig) -> Result<()> {
        let _lifecycle = self.begin_lifecycle(LifecycleOp::Create)?;
        config.validate()?;
        let mut slot = self.lock();
        if slot.is_some() {
            return Err(VmmError::InvalidConfig(
                "VM already exists (1:1 model — stop first)".into(),
            ));
        }

        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        {
            let (guest_mem, state_blob) = self.boot_vm(&config)?;
            *slot = Some(VmInstance {
                generation: next_vm_generation(),
                state: VmState::Paused,
                created_at: std::time::Instant::now(),
                last_snapshot: None,
                base_identity: None,
                restore_base: None,
                transient_files: VmTransientFiles::default(),
                dirty_logging: false,
                config,
                guest_mem: Some(guest_mem),
                state_blob: Some(state_blob),
                mem_dump: None,
                lazy_restore: None,
                running: None,
                runtime_dir: RuntimeDirUse::acquire(),
            });
        }

        #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
        {
            *slot = Some(VmInstance {
                generation: next_vm_generation(),
                state: VmState::Created,
                created_at: std::time::Instant::now(),
                last_snapshot: None,
                base_identity: None,
                restore_base: None,
                transient_files: VmTransientFiles::default(),
                dirty_logging: false,
                config,
                guest_mem: None,
                state_blob: None,
                mem_dump: None,
                #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
                lazy_restore: None,
                #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
                running: None,
                runtime_dir: RuntimeDirUse::acquire(),
            });
        }

        log::info!("VM created");
        Ok(())
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn boot_vm(&self, config: &VmConfig) -> Result<(vmm_memory_backend::GuestMemory, Vec<u8>)> {
        if config.memory.boot_size_mib.is_some() {
            return Err(VmmError::InvalidConfig("hotplug requires live boot".into()));
        }
        use std::time::Instant;
        use vmm_loader::load;
        use vmm_memory_backend::GuestMemory;

        let t0 = Instant::now();
        let mem_size = config.memory.size_bytes()?;
        let mem = GuestMemory::new(mem_size).map_err(|e| VmmError::Memory(e.to_string()))?;
        let t_mem = t0.elapsed();

        let t1 = Instant::now();
        let cmdline = if config.kernel.cmdline.is_empty() {
            vmm_loader::default_cmdline()
        } else {
            config.kernel.cmdline.clone()
        };
        let kernel_path = PathBuf::from(&config.kernel.path);
        let initramfs_path = config.kernel.initramfs.as_ref().map(PathBuf::from);
        let loaded = load(
            &mem.inner,
            &kernel_path,
            &cmdline,
            initramfs_path.as_ref(),
            mem.size_bytes,
        )
        .map_err(|e| VmmError::Loader(e.to_string()))?;
        let t_load = t1.elapsed();

        let t2 = Instant::now();
        crate::vcpu_setup::write_gdt(&mem).map_err(|e| VmmError::Device(e.to_string()))?;
        let template = crate::cpu_template::CpuTemplate::bare();
        let vm = crate::kvm::KvmVm::new_with_options(mem.clone(), vec![], template, false)?;
        let mut vcpu = vm.create_vcpu(0)?;
        vm.setup_vcpu_for_bzimage_boot_full(&vcpu, &loaded, false)?;
        let t_setup = t2.elapsed();

        let t3 = Instant::now();
        vm.run_vcpu(&mut vcpu)?;
        let t_run = t3.elapsed();

        let vcpu_state = save_vcpu_state(&vcpu)?;
        let total = t0.elapsed();
        log::info!(
            "VM: boot perf — mem={:?} load={:?} setup={:?} run={:?} total={:?}",
            t_mem,
            t_load,
            t_setup,
            t_run,
            total
        );

        let state_blob = serialize_state_blob(loaded.entry, mem.size_bytes, &vcpu_state, config);
        Ok((mem, state_blob))
    }

    pub fn snapshot(&self, diff: bool) -> Result<String> {
        self.snapshot_with_disks(diff, false).map(|(path, _)| path)
    }

    /// Take a full or diff snapshot. With `capture_disks`, also capture every
    /// writable disk in the same pause: a CoW overlay is copied as an overlay
    /// template, a disk written directly is copied as a disk template. The
    /// snapshot's saved config points at the captures, so it can be restored
    /// later, or forked many times, with each VM's disks seeded from the state
    /// that matches the memory image. Returns the snapshot path and the
    /// captured disks; all are VMM-owned scratch files until released.
    pub fn snapshot_with_disks(
        &self,
        diff: bool,
        capture_disks: bool,
    ) -> Result<(String, Vec<String>)> {
        self.snapshot_with_options(diff, capture_disks, None, false)
    }

    /// [`Self::snapshot_with_disks`] with an optional `base`: a full snapshot
    /// file the caller kept from this VM's previous checkpoint. When it is
    /// exactly the snapshot the dirty log is counted from, a full snapshot
    /// writes only the pages dirtied since during the pause and copies the
    /// rest from `base` after the guest resumes. Any other `base` (or none)
    /// takes an ordinary full snapshot; the result is the same file either way.
    /// With `resume_paused`, a VM the caller paused is resumed as soon as RAM
    /// is captured, so the copy from `base` runs while the guest does.
    pub fn snapshot_with_options(
        &self,
        diff: bool,
        capture_disks: bool,
        base: Option<&str>,
        resume_paused: bool,
    ) -> Result<(String, Vec<String>)> {
        let _lifecycle = self.begin_lifecycle(LifecycleOp::Snapshot)?;
        let started = std::time::Instant::now();
        let mut slot = self.lock();
        let vm = slot
            .as_mut()
            .ok_or_else(|| VmmError::InvalidConfig("no VM (boot first)".into()))?;
        settle_guest_stop(vm);

        if vm.state == VmState::Stopped {
            return Err(VmmError::InvalidConfig(
                "cannot snapshot a stopped VM".into(),
            ));
        }

        let path_buf = unique_scratch_snapshot_path("vmm-snap")?;
        let path = path_buf.to_string_lossy().into_owned();
        let mut owned_snapshot = staged_owned_output(&path_buf)?;

        let state_before = vm.state;

        // Stop every producer of guest-memory writes while we capture device state
        // and RAM. Pause vCPUs first so the guest cannot enqueue new net/vsock work
        // after an I/O pump has acknowledged its pause. The pumps are then parked
        // before capture begins. Resume the pumps before vCPUs so a rapid
        // subsequent pause cannot observe a stale worker acknowledgement from
        // this snapshot.
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        let paused_here = if state_before == VmState::Running {
            match pause_running_vcpus(vm) {
                Ok(paused) => paused,
                Err(error) => {
                    remove_owned_scratch_file(&owned_snapshot);
                    return Err(error);
                }
            }
        } else {
            false
        };
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        // A Paused VM already has its I/O workers parked by pause(). Only a
        // Running VM is quiesced here, and only that transition is undone
        // below. This preserves Paused semantics across snapshot success and
        // failure paths.
        let io_paused_here = if state_before == VmState::Running {
            match pause_running_io(vm) {
                Ok(paused) => paused,
                Err(error) => {
                    let resume_error = if paused_here && error.vcpus_may_resume_after_io_error() {
                        resume_running_vcpus_or_stop(vm).err()
                    } else {
                        None
                    };
                    if !error.vcpus_may_resume_after_io_error() {
                        vm.state = VmState::Paused;
                    }
                    remove_owned_scratch_file(&owned_snapshot);
                    return Err(match resume_error {
                        Some(resume) => VmmError::Snapshot(format!(
                            "{error}; failed to resume vCPUs after I/O quiescence failure: {resume}"
                        )),
                        None => error,
                    });
                }
            }
        } else {
            false
        };

        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        let mut consumed_dirty = None;
        #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
        let consumed_dirty = None;
        #[cfg_attr(
            not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")),
            allow(unused_mut)
        )]
        let mut captured_disks: Vec<OwnedScratchFile> = Vec::new();
        #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
        let _ = capture_disks;
        // Set when the untouched pages of file-backed RAM are copied from
        // their backing files after the guest resumes.
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        let mut deferred_full: Option<DeferredFullSnapshot> = None;
        // Whether this snapshot is an incremental diff (which moves the dirty
        // log's reference point to a file that cannot serve as a base).
        let mut wrote_diff = false;
        #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
        let _ = base;
        let paused_at = started.elapsed();
        let mut disks_at = paused_at;
        let snapshot_result = (|| -> Result<usize> {
            // A VM that stays paused (to be hibernated, say) waits for nothing, so
            // its RAM is written back in steps. One that is to run again after this
            // is not made to wait for the disk.
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            let mut write_back = (state_before == VmState::Paused && !resume_paused)
                .then(|| crate::live_snapshot::write_back_in_steps(owned_snapshot.file()));
            #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
            let mut write_back: Option<fn(u64) -> std::io::Result<()>> = None;
            let mut wrote = |bytes: u64| write_back.as_mut().map_or(Ok(()), |step| step(bytes));
            // Fold the vCPU state each thread captured during the pause above into
            // the stored state blob, so this snapshot is faithfully resumable (not
            // just a memory image). The boot-time blob already carries entry/
            // mem_size/kernel/cmdline/vcpus/volumes/net; we only attach the live
            // vCPU register+MSR+LAPIC state (BSP + each AP for SMP). If nothing was
            // captured (e.g. a VM that never ran), the blob is written unchanged.
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            capture_live_state(vm)?;

            // Capture every writable disk in the same pause as memory.
            // Read-only volumes never change, and inherited (orchestrator
            // persistent) volumes deliberately live outside snapshots.
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            let mut volume_rewrites: Vec<(usize, CapturedDisk)> = Vec::new();
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            if capture_disks && vm.running.is_some() {
                for (index, volume) in vm.config.volumes.iter().enumerate() {
                    if volume.read_only || volume.inherited_fd.is_some() {
                        continue;
                    }
                    let (captured, kind) = match volume.overlay.as_deref() {
                        Some(upper) => (
                            capture_snapshot_overlay(Path::new(upper))?,
                            CapturedDisk::Overlay as fn(String) -> CapturedDisk,
                        ),
                        None => (
                            capture_snapshot_disk(Path::new(&volume.path))?,
                            CapturedDisk::Disk as fn(String) -> CapturedDisk,
                        ),
                    };
                    volume_rewrites
                        .push((index, kind(captured.path().to_string_lossy().into_owned())));
                    captured_disks.push(captured);
                }
            }

            disks_at = started.elapsed();
            // Write guest memory. When `diff` is requested and we have a parent
            // snapshot + KVM dirty logging on, write an INCREMENTAL snapshot: only
            // the pages dirtied since the parent, plus a pointer to the parent so
            // restore can replay base + diffs. Otherwise write a full snapshot and
            // turn dirty logging on so the NEXT snapshot can be a small diff. Using a
            // raw pointer to the guest mapping avoids borrowing `vm` so the chain
            // fields can be updated afterwards.
            let (mem_ptr, mem_bytes): (*const u8, usize) = match vm.guest_mem.as_ref() {
                Some(g) => {
                    let mem_bytes = usize::try_from(g.size_bytes)
                        .map_err(|_| VmmError::Memory("guest memory too large".into()))?;
                    (g.as_ptr(), mem_bytes)
                }
                None => match vm.mem_dump.as_ref() {
                    Some(d) => (d.as_ptr(), d.len()),
                    None => (std::ptr::null(), 0),
                },
            };
            let mem_slice: &[u8] = if mem_ptr.is_null() {
                &[]
            } else {
                // SAFETY: ptr+len describe a live mapping/Vec owned by `vm` for this
                // whole function; we only read it, and we mutate only other `vm` fields.
                unsafe { std::slice::from_raw_parts(mem_ptr, mem_bytes) }
            };
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            let lazy_reader = vm
                .guest_mem
                .as_ref()
                .and_then(crate::snapshot_memory::LazySnapshotReader::new);
            let state_blob: Vec<u8> = vm.state_blob.clone().unwrap_or_default();
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            let state_blob = if volume_rewrites.is_empty() {
                state_blob
            } else {
                with_snapshot_volumes(&state_blob, &volume_rewrites)?
            };

            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            let want_diff = diff && vm.last_snapshot.is_some() && vm.dirty_logging;
            #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
            let want_diff = false;

            wrote_diff = want_diff;
            // A caller-supplied base that is exactly the snapshot the dirty
            // log counts from lets a full snapshot skip every clean page.
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            // Pages the guest has not dirtied since then equal the base, so they
            // are never read here, even while a lazy (UFFD) restore is still
            // filling them in.
            let base_plan = if want_diff || !vm.dirty_logging {
                None
            } else if vm.base_identity.is_none() {
                log::debug!("snapshot: no base (the dirty log has no full-snapshot reference)");
                None
            } else {
                vm.base_identity.as_ref().and_then(|identity| {
                    base.and_then(|path| open_snapshot_base(path, identity, mem_slice.len()))
                        .or_else(|| {
                            let file = Arc::clone(vm.restore_base.as_ref()?);
                            check_snapshot_base(
                                file,
                                identity,
                                mem_slice.len(),
                                "restored snapshot",
                            )
                        })
                })
            };
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            if let (Some((base_file, base_mem_offset, base_mem_crc)), Some(running)) =
                (base_plan, vm.running.as_ref())
            {
                let mut dirty = running.kvm_vm.read_dirty()?;
                let kvm_pages = dirty.len();
                if let Some(guest_mem) = vm.guest_mem.as_ref() {
                    dirty.merge(&guest_mem.drain_host_dirty());
                }
                consumed_dirty = Some(dirty.clone());
                log::debug!(
                    "snapshot: {} pages dirty since the base ({kvm_pages} by the guest), \
                     the rest copied after resume",
                    dirty.len()
                );
                deferred_full = Some(write_snapshot_memory_from_base(
                    owned_snapshot.file(),
                    &state_blob,
                    mem_slice,
                    &dirty,
                    base_file,
                    base_mem_offset,
                    base_mem_crc,
                    lazy_reader.as_ref(),
                    &mut wrote,
                )?);
                return Ok(mem_slice.len());
            }

            if want_diff {
                #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
                {
                    let Some(running) = vm.running.as_ref() else {
                        return Err(VmmError::Snapshot(
                            "diff snapshot requested without a running KVM VM".into(),
                        ));
                    };
                    let mut dirty = running.kvm_vm.read_dirty()?;
                    if let Some(guest_mem) = vm.guest_mem.as_ref() {
                        let host_dirty = guest_mem.drain_host_dirty();
                        dirty.merge(&host_dirty);
                    }
                    consumed_dirty = Some(dirty.clone());
                    let parent = vm.last_snapshot.clone().unwrap_or_default();
                    write_scratch_diff_snapshot_file(
                        &owned_snapshot,
                        &parent,
                        &state_blob,
                        mem_slice,
                        &dirty,
                        lazy_reader.as_ref(),
                    )
                }
                #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
                {
                    Ok(0)
                }
            } else {
                // Untouched pages of anonymous guest RAM are zero, and those of
                // file-backed (mapped restore) RAM still hold their backing
                // file's bytes, so neither is read during the pause. Lazily
                // (UFFD) restored RAM, or RAM whose pagemap cannot be read, is
                // read in full.
                #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
                let populated = vm
                    .lazy_restore
                    .is_none()
                    .then(|| populated_pages(mem_slice.as_ptr(), mem_slice.len()))
                    .flatten();
                #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
                let populated: Option<Vec<bool>> = None;
                #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
                let file_ranges = vm
                    .guest_mem
                    .as_ref()
                    .filter(|guest_mem| guest_mem.is_file_backed())
                    .map(|guest_mem| guest_mem.file_backed_ranges());
                #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
                if let Some(reader) = lazy_reader.as_ref() {
                    write_lazy_snapshot_to_file(
                        owned_snapshot.file(),
                        &state_blob,
                        mem_slice,
                        reader,
                        &mut wrote,
                    )?;
                } else {
                    match (file_ranges, populated.as_deref()) {
                        (Some(ranges), Some(populated)) => {
                            deferred_full = Some(write_snapshot_memory_deferred(
                                owned_snapshot.file(),
                                &state_blob,
                                mem_slice,
                                populated,
                                &ranges,
                                &mut wrote,
                            )?);
                        }
                        // File-backed RAM without a pagemap must be read in full.
                        (Some(_), None) => write_scratch_snapshot_file(
                            &owned_snapshot,
                            &state_blob,
                            mem_slice,
                            None,
                            false,
                            &mut wrote,
                        )?,
                        (None, populated) => write_scratch_snapshot_file(
                            &owned_snapshot,
                            &state_blob,
                            mem_slice,
                            populated,
                            false,
                            &mut wrote,
                        )?,
                    }
                }
                #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
                write_scratch_snapshot_file(
                    &owned_snapshot,
                    &state_blob,
                    mem_slice,
                    populated.as_deref(),
                    false,
                    &mut wrote,
                )?;
                // Enable dirty logging (idempotent) + drain the initial bitmap so the
                // next snapshot can diff against this full baseline.
                #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
                {
                    let enabled = match vm.running.as_ref() {
                        Some(r) => {
                            let ok = r.kvm_vm.enable_dirty_logging().is_ok();
                            if ok {
                                if let Ok(mut dirty) = r.kvm_vm.read_dirty() {
                                    if let Some(guest_mem) = vm.guest_mem.as_ref() {
                                        let host_dirty = guest_mem.drain_host_dirty();
                                        dirty.merge(&host_dirty);
                                    }
                                    match consumed_dirty.as_mut() {
                                        Some(consumed) => consumed.merge(&dirty),
                                        None => consumed_dirty = Some(dirty),
                                    }
                                }
                            }
                            ok
                        }
                        None => false,
                    };
                    if enabled {
                        vm.dirty_logging = true;
                    }
                }
                Ok(mem_slice.len())
            }
        })();

        let written_at = started.elapsed();
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        let io_resume_result = if io_paused_here {
            resume_running_io(vm)
        } else {
            Ok(())
        };
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        let resume_result = match io_resume_result {
            Ok(()) if paused_here && state_before == VmState::Running => {
                resume_running_vcpus_or_stop(vm)
            }
            Ok(()) => Ok(()),
            Err(error) => Err(error),
        };

        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        {
            // An unconfirmed vCPU resume has already stopped the VM. An I/O
            // release failure leaves every vCPU held at this snapshot's pause.
            if vm.state != VmState::Stopped {
                vm.state = if resume_result.is_ok() {
                    state_before
                } else {
                    VmState::Paused
                };
            }
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
        {
            vm.state = state_before;
        }
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        let snapshot_result = match (resume_result, snapshot_result) {
            (Ok(()), Ok(mem_len)) if resume_paused && state_before == VmState::Paused => {
                resume_paused_vm(vm).map(|()| mem_len)
            }
            (Ok(()), snapshot_result) => snapshot_result,
            (Err(error), _) => Err(error),
        };
        #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
        let _ = resume_paused;
        let mem_len = match snapshot_result {
            Ok(mem_len) => mem_len,
            Err(error) => {
                replay_consumed_dirty(vm, consumed_dirty.as_ref());
                remove_owned_scratch_file(&owned_snapshot);
                for disk in &captured_disks {
                    remove_owned_scratch_file(disk);
                }
                return Err(error);
            }
        };
        let resumed_at = started.elapsed();
        // The guest is running again; finish a deferred snapshot from its
        // immutable backing files before the file is published.
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        if let Some(pending) = deferred_full.take() {
            let used_base = pending.verify_base.is_some();
            let file = owned_snapshot.file();
            let mut wrote = crate::live_snapshot::write_back_in_steps(file);
            if let Err(error) = finish_deferred_snapshot(file, pending, &mut wrote) {
                replay_consumed_dirty(vm, consumed_dirty.as_ref());
                // A base that failed (say, its CRC no longer matches) is not
                // offered again: the next snapshot is an ordinary full one.
                if used_base {
                    vm.base_identity = None;
                    vm.restore_base = None;
                }
                remove_owned_scratch_file(&owned_snapshot);
                for disk in &captured_disks {
                    remove_owned_scratch_file(disk);
                }
                return Err(error);
            }
        }
        if let Err(error) = persist_owned_output(&mut owned_snapshot, &path_buf) {
            replay_consumed_dirty(vm, consumed_dirty.as_ref());
            remove_owned_scratch_file(&owned_snapshot);
            for disk in &captured_disks {
                remove_owned_scratch_file(disk);
            }
            return Err(error);
        }
        vm.last_snapshot = Some(path.clone());
        // The dirty log now counts from this snapshot. Only a full snapshot
        // can serve as a later base.
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        {
            vm.restore_base = None;
            vm.base_identity = if wrote_diff || !vm.dirty_logging {
                None
            } else {
                full_snapshot_identity_of(owned_snapshot.file())
            };
        }
        let _ = wrote_diff;
        vm.transient_files.add_snapshot(owned_snapshot);
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        let disk_paths = captured_disks
            .into_iter()
            .map(|disk| {
                let disk_path = disk.path().to_string_lossy().into_owned();
                vm.transient_files.add_live_snapshot_owned(disk);
                disk_path
            })
            .collect::<Vec<_>>();
        // Disk capture needs a running KVM VM, so other builds never fill it.
        #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
        let disk_paths: Vec<String> = captured_disks.into_iter().map(|_| unreachable!()).collect();
        log::info!(
            "VM: snapshot saved to {path} ({mem_len} bytes mem, diff={diff}, {} disk(s) captured)",
            disk_paths.len()
        );
        log::debug!(
            "snapshot phases: paused {paused_at:?}, disks {disks_at:?}, memory {written_at:?}, \
             resumed {resumed_at:?}, persisted {:?}",
            started.elapsed()
        );
        Ok((path, disk_paths))
    }

    /// Transfer an exact, currently-owned scratch artifact to the caller.
    pub fn release_scratch(&self, path: &str, identity: ScratchIdentity) -> Result<()> {
        let mut slot = self.lock();
        let vm = slot
            .as_mut()
            .ok_or_else(|| VmmError::InvalidConfig("no VM (boot first)".into()))?;
        if vm.transient_files.release(path, &identity) {
            log::info!("released VM scratch file {path}");
            Ok(())
        } else {
            Err(VmmError::InvalidConfig(format!(
                "scratch artifact is not owned by this VM: {path}"
            )))
        }
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn create_live(&self, config: VmConfig) -> Result<()> {
        let _lifecycle = self.begin_lifecycle(LifecycleOp::Create)?;
        // Taken before the first runtime file (the vsock socket) is staged.
        let runtime_dir = RuntimeDirUse::acquire();
        use crate::vcpu_thread::VcpuThread;
        use vmm_loader::load;
        use vmm_memory_backend::GuestMemory;

        config.validate()?;
        let mut slot = self.lock();
        if slot.is_some() {
            return Err(VmmError::InvalidConfig(
                "VM already exists (1:1 model — stop first)".into(),
            ));
        }

        let mem_size = config.memory.size_bytes()?;
        let mem = if config.memory.boot_size_mib.is_some() {
            GuestMemory::new_hotplug(mem_size, config.memory.boot_bytes()?)
        } else {
            GuestMemory::new(mem_size)
        }
        .map_err(|e| VmmError::Memory(e.to_string()))?;
        let mut cmdline = if config.kernel.cmdline.is_empty() {
            vmm_loader::default_cmdline()
        } else {
            config.kernel.cmdline.clone()
        };
        // Configure the guest's eth0 at boot from the NIC's guest_ip unless the
        // caller (for example the orchestrator) already passes `ip=`.
        if !cmdline
            .split_whitespace()
            .any(|word| word.starts_with("ip="))
        {
            if let Some(fragment) = config.net.first().and_then(guest_ip_boot_fragment) {
                log::info!("net: configuring guest eth0 with {fragment}");
                cmdline.push(' ');
                cmdline.push_str(&fragment);
            }
        }

        // Auto-online plugged virtio-mem blocks unless the caller chose a
        // policy (e.g. `online_movable`, which makes later unplug reliable).
        if config.memory.boot_size_mib.is_some()
            && !cmdline
                .split_whitespace()
                .any(|arg| arg.starts_with("memhp_default_state="))
        {
            cmdline.push_str(" memhp_default_state=online");
        }
        // Running VMs always need an in-kernel IRQCHIP + PIT. Without it KVM has
        // no LAPIC to service the guest timer, so HLT exits to userspace and the
        // vCPU thread busy-spins at 100% CPU instead of blocking while idle
        // (confirmed against the KVM API docs §4.24/§4.38/§4.46: the irqchip
        // must exist before the guest relies on TSC-deadline timers).
        let full_boot = true;
        let overlay_guard = OwnedOverlayGuard::create(&config)?;

        // Build virtio-blk (+ virtio-net) devices via the shared helper so the
        // create path and the restore path (build_running_vm) can never drift
        // on the device / IRQ / MMIO / ACPI layout. virtio devices are
        // discovered via the ACPI DSDT only (a single `_CRS` Interrupt
        // descriptor), NOT the cmdline `virtio_mmio.device=`: the ACPI path
        // gives the guest a proper interrupt mapping so request_irq() succeeds
        // (a raw cmdline IRQ is not a mapped virq → request_irq -22; and
        // advertising via both makes the guest bind twice → -16 EBUSY).
        let WiredDevices {
            devices,
            acpi_devices,
            blks,
            blk_irq_evts,
            blk_io_evts,
            blk_mmio_bases,
            nets,
            rng,
            rng_irq,
            vsock,
            balloon,
            memory,
        } = build_devices(&config, &mem, None, None)?;
        let mut irq_evts: Vec<vmm_sys_util::eventfd::EventFd> = blk_irq_evts;

        let kernel_path = PathBuf::from(&config.kernel.path);
        if !kernel_path.exists() {
            return Err(VmmError::InvalidConfig(format!(
                "kernel not found: {}",
                kernel_path.display()
            )));
        }
        back_kernel_with_huge_pages(&mem, &kernel_path);
        let loaded = load(
            &mem.inner,
            &kernel_path,
            &cmdline,
            config.kernel.initramfs.as_ref().map(PathBuf::from).as_ref(),
            config.memory.boot_bytes()?,
        )
        .map_err(|e| VmmError::Loader(e.to_string()))?;
        crate::vcpu_setup::write_gdt(&mem).map_err(|e| VmmError::Device(e.to_string()))?;

        // Write ACPI tables (MADT + FADT + DSDT with virtio-mmio device entries).
        if full_boot {
            crate::vcpu_setup::write_acpi_tables_with_devices(
                &mem,
                config.vcpus.count,
                &acpi_devices,
            )?;
        }

        let template = crate::cpu_template::CpuTemplate::bare();
        let kvm_vm =
            crate::kvm::KvmVm::new_with_options(mem.clone(), devices, template, full_boot)?;
        // Overlap the slow resampler registration with the rest of the wiring.
        let balloon_irqfd = balloon
            .as_ref()
            .map(|wired| {
                kvm_vm.begin_irqfd_with_resample(&wired.irq_evt, &wired.resample_evt, wired.irq)
            })
            .transpose()?;
        let memory_irqfd = memory
            .as_ref()
            .map(|wired| {
                kvm_vm.begin_irqfd_with_resample(&wired.irq_evt, &wired.resample_evt, wired.irq)
            })
            .transpose()?;
        // Install the remaining devices' interrupt routes in one update.
        kvm_vm.defer_gsi_routing();

        // Expose a fresh generation value from the first boot. The eventfd is
        // registered now and kept alive for the VM lifetime; it is triggered
        // only when a snapshot is restored into a new VM incarnation.
        let vmgenid = crate::vmgenid::VmGenId::new(&mem)?;
        kvm_vm.register_irqfd(vmgenid.eventfd(), crate::vmgenid::VMGENID_GSI)?;
        let vmgenid_evt = vmgenid.into_eventfd();

        // Route each block queue kick away from the vCPU and into its dedicated
        // storage worker. Failure is fatal: silently falling back to blocking
        // file I/O on the vCPU would violate control-plane latency isolation.
        for (i, evt) in irq_evts.iter().enumerate() {
            let irq = 5 + i as u32;
            kvm_vm.register_irqfd(evt, irq)?;
        }
        let mut blk_io_loops = Vec::with_capacity(blks.len());
        for (i, ((device, io_evt), mmio_base)) in
            blks.iter().zip(blk_io_evts).zip(blk_mmio_bases).enumerate()
        {
            kvm_vm.register_ioeventfd_datamatch(mmio_base + 0x50, &io_evt, 0)?;
            use std::os::fd::AsRawFd;
            let io_loop = vmm_devices::virtio::blk_io_loop::start_blk_io_loop(
                Arc::clone(device),
                io_evt.as_raw_fd(),
            )
            .map_err(|error| {
                VmmError::Device(format!("spawn block I/O worker for volume {i}: {error}"))
            })?;
            blk_io_loops.push(io_loop);
            irq_evts.push(io_evt);
        }
        // Keep the VM Generation ID eventfd alive, but only after the block
        // loop above. It has its own fixed GSI and must never be enumerated as
        // a volume interrupt.
        irq_evts.push(vmgenid_evt);

        // i8042 irqfd for full boot. Kept alive in RunningVm.keep_alive_fds so
        // it survives for the VM's lifetime and is closed when the VM stops.
        if full_boot {
            let i8042_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
                .map_err(|e| VmmError::Kvm(format!("EventFd: {e}")))?;
            let _ = kvm_vm.register_irqfd(&i8042_evt, 1);
            irq_evts.push(i8042_evt);
        }

        let serial_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
            .map_err(|e| VmmError::Kvm(format!("EventFd: {e}")))?;
        kvm_vm.register_irqfd(&serial_evt, 4)?;
        let serial = Arc::new(vmm_devices::serial::Serial::new(
            serial_evt
                .try_clone()
                .map_err(|e| VmmError::Kvm(format!("EventFd clone: {e}")))?,
        ));
        irq_evts.push(serial_evt);

        // virtio-net: register an irqfd and the receive and transmit queue
        // kicks per device, and spawn its host<->tap I/O loop. Both kicks land
        // on the I/O thread instead of exiting the vCPU. NetIoLoop + Tap are
        // kept alive in RunningVm and dropped (loop first) on stop.
        let mut net_io_loops = Vec::new();
        let mut net_devices = Vec::new();
        let mut taps = Vec::new();
        for net in nets {
            let WiredNet {
                dev,
                tap,
                irq_evt,
                io_evt,
                irq,
                mmio_base,
            } = net;
            kvm_vm.register_irqfd(&irq_evt, irq)?;
            kvm_vm.register_queue_notify(mmio_base + 0x50, &io_evt, 2)?;
            let tap_fd = tap.fd;
            let kick_fd = {
                use std::os::fd::AsRawFd;
                io_evt.as_raw_fd()
            };
            let io_loop = vmm_devices::virtio::net_io_loop::start_net_io_loop(
                dev.clone(),
                tap_fd,
                kick_fd,
            )
            .map_err(|error| VmmError::Device(format!("spawn network I/O worker: {error}")))?;
            net_io_loops.push(io_loop);
            net_devices.push(dev);
            irq_evts.push(irq_evt);
            irq_evts.push(io_evt);
            taps.push(tap);
        }

        // Register the virtio-rng completion irqfd (kept alive with the rest).
        if let Some((irq, evt)) = rng_irq {
            if let Err(e) = kvm_vm.register_irqfd(&evt, irq) {
                log::warn!("rng irqfd (gsi={irq}): {e}");
            }
            irq_evts.push(evt);
        }

        let memory_device = memory.as_ref().map(|wired| wired.device.clone());
        let mut memory_irq_resample = match memory {
            Some(wired) => {
                let evt = wired
                    .irq_evt
                    .try_clone()
                    .map_err(|e| VmmError::Kvm(e.to_string()))?;
                let loop_handle = LevelIrqResample::spawn(
                    memory_irqfd,
                    move || wired.device.has_pending_interrupt(),
                    evt,
                    wired.resample_evt,
                )?;
                irq_evts.push(wired.irq_evt);
                Some(loop_handle)
            }
            None => None,
        };
        let balloon_device = balloon.as_ref().map(|wired| wired.device.clone());
        let mut balloon_irq_resample = match balloon {
            Some(wired) => {
                let loop_handle = LevelIrqResample::spawn(
                    balloon_irqfd,
                    move || wired.device.has_pending_interrupt(),
                    wired
                        .irq_evt
                        .try_clone()
                        .map_err(|error| VmmError::Kvm(format!("balloon irq clone: {error}")))?,
                    wired.resample_evt,
                )?;
                irq_evts.push(wired.irq_evt);
                Some(loop_handle)
            }
            None => None,
        };

        // Wire the virtio-vsock exec channel: register its irqfd, bind the
        // control socket the guest agent dials into, and start the host→guest
        // pump. A configured vsock device is an admitted control channel, so
        // worker or socket setup failure must fail creation rather than publish
        // a VM whose PTY/SSH/exec behavior differs from its configuration.
        let (mut vsock_pump, vsock_exec, vsock_pty) = match vsock {
            Some(wv) => {
                kvm_vm.register_irqfd(&wv.irq_evt, wv.irq)?;
                irq_evts.push(wv.irq_evt);
                // TX QUEUE_NOTIFY → ioeventfd, so the guest's kick runs the TX
                // path (host socket connect/write) on the pump thread rather than
                // the seccomped vCPU thread (which would SIGSYS on connect()).
                // datamatch=1 = QUEUE_TX: only the TX kick routes here; RX/EVENT
                // (values 0/2) still trap to the vCPU, where they do no host I/O.
                kvm_vm.register_ioeventfd_datamatch(wv.mmio_base + 0x50, &wv.io_evt, 1)?;
                use std::os::fd::AsRawFd;
                let tx_kick_fd = wv.io_evt.as_raw_fd();
                let device = wv.device;
                let pump = vmm_devices::virtio::vsock_io_loop::start_vsock_pump(
                    device.clone(),
                    tx_kick_fd,
                )
                .map_err(|error| VmmError::Device(format!("spawn vsock worker: {error}")))?;
                let pump_wake = Some(
                    pump.wake_evt()
                        .map_err(|error| VmmError::Device(format!("clone vsock wake: {error}")))?,
                );
                let pty_wake = Some(
                    pump.wake_evt()
                        .map_err(|error| VmmError::Device(format!("clone PTY wake: {error}")))?,
                );
                irq_evts.push(wv.io_evt);
                let exec = Some(
                    crate::vsock_exec::VsockExecChannel::bind_with_pump_wake(
                        &wv.control_socket,
                        pump_wake,
                    )
                    .map_err(|error| {
                        VmmError::Device(format!(
                            "bind vsock exec socket {}: {error}",
                            wv.control_socket.display()
                        ))
                    })?,
                );
                let pty = Some(crate::vsock_pty::VsockPtyChannel::new(device, pty_wake));
                (Some(pump), exec, pty)
            }
            None => (None, None, None),
        };

        // The workers above started in parallel; each must have its sandbox
        // in place before the guest runs.
        wait_for_device_workers(&mut blk_io_loops, &mut net_io_loops, vsock_pump.as_mut())?;
        kvm_vm.commit_gsi_routing()?;
        let vcpu = kvm_vm.create_vcpu(0)?;
        kvm_vm.setup_vcpu_for_bzimage_boot_full(&vcpu, &loaded, full_boot)?;
        let vcpu_thread = VcpuThread::spawn(
            crate::vcpu::VcpuId(0),
            vcpu,
            kvm_vm.mmio_bus.clone(),
            serial.clone(),
        )?;

        // SMP: create the application processors (vCPU ids 1..count). Each AP
        // gets CPUID (with its APIC id) + MP_STATE=UNINITIALIZED and its own
        // thread sharing the BSP's serial + MMIO bus; the guest BSP brings them
        // online via INIT/SIPI (handled by the in-kernel LAPIC).
        let mut ap_threads = Vec::new();
        for id in 1..config.vcpus.count {
            let ap = kvm_vm.create_vcpu(id)?;
            kvm_vm.setup_ap_vcpu(&ap, id)?;
            ap_threads.push(VcpuThread::spawn(
                crate::vcpu::VcpuId(id),
                ap,
                kvm_vm.mmio_bus.clone(),
                serial.clone(),
            )?);
            log::info!("SMP: AP vCPU {id} created (UNINITIALIZED, awaiting SIPI)");
        }

        for resample in [memory_irq_resample.as_mut(), balloon_irq_resample.as_mut()]
            .into_iter()
            .flatten()
        {
            resample.finish_registration()?;
        }

        let state_blob = serialize_state_blob(
            loaded.entry,
            mem.size_bytes,
            &VcpuStateSave::default(),
            &config,
        );

        *slot = Some(VmInstance {
            generation: next_vm_generation(),
            state: VmState::Running,
            created_at: std::time::Instant::now(),
            last_snapshot: None,
            base_identity: None,
            restore_base: None,
            transient_files: VmTransientFiles::from_owned_overlays(overlay_guard.disarm()),
            dirty_logging: false,
            config,
            guest_mem: Some(mem),
            state_blob: Some(state_blob),
            mem_dump: None,
            lazy_restore: None,
            running: Some(RunningVm {
                kvm_vm,
                vcpu_thread,
                ap_threads,
                loaded_entry: loaded.entry,
                blk_io_loops,
                net_io_loops,
                blk_devices: blks,
                net_devices,
                memory_device,
                memory_irq_resample,
                balloon_device,
                rng_device: Some(rng),
                balloon_irq_resample,
                taps,
                vsock_pump,
                vsock_exec,
                vsock_pty,
                // Own the irqfd EventFds so they're closed on stop (no fd leak).
                keep_alive_fds: irq_evts,
                dirty_logging_from_start: false,
            }),
            runtime_dir,
        });

        log::info!("VM: created (live, full_boot={full_boot}) — vCPU executing in background");
        Ok(())
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    pub fn create_live(&self, _config: VmConfig) -> Result<()> {
        let _lifecycle = self.begin_lifecycle(LifecycleOp::Create)?;
        Err(VmmError::Kvm("create_live needs Linux+KVM+boot".into()))
    }

    /// Move the running VM to another VMM process on this host, waiting in
    /// [`Self::migrate_in`] at `socket_path`. See `docs/LIVE_MIGRATION.md`.
    ///
    /// On success the VM runs there and this instance is Stopped. On
    /// [`MigrateOutError::Recovered`](crate::live_migrate::MigrateOutError)
    /// the VM is this side's: Running as before, or fenced Paused when its
    /// pause could not be undone. On `Unknown` it is Paused here with its
    /// devices parked: resume it only once the destination is known not to
    /// run it.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn migrate_out(
        &self,
        socket_path: &str,
        options: &crate::live_migrate::MigrateOutOptions,
    ) -> std::result::Result<
        crate::live_migrate::MigrationReport,
        crate::live_migrate::MigrateOutError,
    > {
        use crate::live_migrate::MigrateOutError::{self, Recovered};
        use std::os::fd::AsFd;

        let _lifecycle = self
            .begin_lifecycle(LifecycleOp::Migrate)
            .map_err(Recovered)?;
        let (running, mem, base_blob, generation, config, owned_uppers) = {
            let mut slot = self.lock();
            let vm = slot
                .as_mut()
                .ok_or_else(|| Recovered(VmmError::InvalidConfig("no VM".into())))?;
            settle_guest_stop(vm);
            if vm.state != VmState::Running {
                return Err(Recovered(VmmError::InvalidConfig(
                    "live migration requires a running VM".into(),
                )));
            }
            // Such an upper is removed with this process's runtime
            // directory, under the destination's VM.
            let runtime_dir = private_runtime_dir().map_err(Recovered)?;
            if let Some(path) = vm.transient_files.overlay_in(&runtime_dir) {
                return Err(Recovered(VmmError::InvalidConfig(format!(
                    "disk upper {} is private to this VMM process; restore the VM with an \
                     overlay the caller places to migrate it",
                    path.display()
                ))));
            }
            let mem = vm
                .guest_mem
                .clone()
                .ok_or_else(|| Recovered(VmmError::Memory("no guest memory".into())))?;
            let running = vm
                .running
                .take()
                .ok_or_else(|| Recovered(VmmError::InvalidConfig("VM not running".into())))?;
            // Migration consumes the dirty log, as a live snapshot does.
            vm.base_identity = None;
            vm.restore_base = None;
            (
                running,
                mem,
                vm.state_blob.clone().unwrap_or_default(),
                vm.generation,
                vm.config.clone(),
                vm.transient_files.owned_overlay_inodes(),
            )
        };
        // Uppers whose cleanup this side hands over, filled in below.
        let mut handed_uppers: Vec<PathBuf> = Vec::new();

        // Names this migration, and proves later, if the outcome is unknown,
        // that the destination fenced it before starting the VM.
        let mut secret = [0u8; 16];
        let mut id_bytes = [0u8; 8];
        let identity = crate::vmgenid::fill_random(&mut secret)
            .and_then(|()| crate::vmgenid::fill_random(&mut id_bytes));
        let migration_id = u64::from_le_bytes(id_bytes).max(1);

        // Connect and hand the devices over while the guest runs.
        let prepared = (|| -> Result<_> {
            identity?;
            let hello = vmm_migration::negotiation::NegotiationRequest {
                protocol_version: vmm_migration::negotiation::SUPPORTED_PROTOCOL_VERSION,
                vmm_version: env!("CARGO_PKG_VERSION").into(),
                cpu_template: "bare".into(),
                ram_mib: mem.size_bytes / crate::config::MIB,
                vcpu_count: config.vcpus.count,
                // Device compatibility is checked on the destination against
                // the state's compatibility manifest, as for a restore.
                device_model_hash: [0; 32],
                volume_ids: config
                    .volumes
                    .iter()
                    .map(|volume| {
                        Path::new(&volume.path)
                            .file_name()
                            .map(|name| name.to_string_lossy().into_owned())
                            .unwrap_or_default()
                    })
                    .collect(),
                memory_bytes: mem.size_bytes,
                hotplug_boot_bytes: config
                    .memory
                    .boot_size_mib
                    .map(|mib| mib * crate::config::MIB),
                migration_id,
                resume_secret: hex16(&secret),
            };
            let mut files = Vec::new();
            let mut volumes = Vec::new();
            let mut cleanup = Vec::new();
            for (device, volume) in running.blk_devices.iter().zip(&config.volumes) {
                let (handed, _) = device
                    .handoff_files()
                    .map_err(|error| VmmError::Device(format!("hand over a disk: {error}")))?;
                // The right to remove an upper goes with it only if this side
                // holds it for this very file: a caller that took the upper's
                // cleanup back keeps it.
                let owned = match (handed.get(1), volume.overlay.as_deref()) {
                    (Some(upper), Some(path)) => {
                        use std::os::unix::fs::MetadataExt;
                        let meta = upper.metadata().map_err(|error| {
                            VmmError::Device(format!("inspect a disk upper: {error}"))
                        })?;
                        owned_uppers.iter().any(|(owned, device, inode)| {
                            owned == Path::new(path)
                                && (*device, *inode) == (meta.dev(), meta.ino())
                        })
                    }
                    _ => false,
                };
                if owned {
                    handed_uppers
                        .push(PathBuf::from(volume.overlay.as_deref().unwrap_or_default()));
                }
                cleanup.push(owned);
                volumes.push(handed.len() as u8);
                files.extend(handed);
            }
            let layout = vmm_migration::handoff::Layout {
                taps: config.net.iter().map(|net| net.tap.clone()).collect(),
                volumes,
                owned_uppers: cleanup,
            };
            // SAFETY: each TAP descriptor stays open while `running` lives,
            // which outlives these borrows.
            let mut fds: Vec<std::os::fd::BorrowedFd<'_>> = running
                .taps
                .iter()
                .map(|tap| unsafe { std::os::fd::BorrowedFd::borrow_raw(tap.fd) })
                .collect();
            fds.extend(files.iter().map(|file| file.as_fd()));
            let stream = crate::live_migrate::connect(socket_path, options.connect_timeout)?;
            vmm_migration::handoff::send(&stream, &layout, &fds)
                .map_err(|error| VmmError::Snapshot(format!("migration {error}")))?;
            Ok((hello, stream))
        })();

        let result = match prepared {
            Ok((hello, stream)) => {
                let quiesce = |pause: bool| set_running_io_paused(&running, pause);
                let vcpu_threads = std::iter::once(&running.vcpu_thread)
                    .chain(running.ap_threads.iter())
                    .collect::<Vec<_>>();
                crate::live_migrate::migrate_out(
                    &running.kvm_vm,
                    &mem,
                    &vcpu_threads,
                    options,
                    &stream,
                    &hello,
                    &quiesce,
                    || capture_live_state_blob(&running, &base_blob),
                )
            }
            Err(error) => Err(Recovered(error)),
        };
        let source_vcpus = live_source_vcpus(
            std::iter::once(&running.vcpu_thread)
                .chain(running.ap_threads.iter())
                .map(|thread| {
                    (
                        thread.control.load(std::sync::atomic::Ordering::Acquire),
                        thread.paused.load(std::sync::atomic::Ordering::Acquire),
                        thread.is_exited(),
                    )
                }),
        );

        let mut reclaimed = Some(running);
        {
            let mut slot = self.lock();
            match slot.as_mut() {
                Some(vm) if vm.generation == generation && vm.running.is_none() => {
                    vm.running = reclaimed.take();
                    match &result {
                        // The VM runs on the destination. Stopping a parked
                        // vCPU never enters the guest again.
                        Ok(_) => {
                            vm.transient_files.hand_over_overlays(&handed_uppers);
                            stop_running_vm(vm);
                            vm.state = VmState::Stopped;
                        }
                        Err(MigrateOutError::Recovered(_)) => {
                            settle_live_snapshot_source(vm, source_vcpus);
                        }
                        // The destination may run the VM on these uppers:
                        // stopping this side must not remove them. A VM
                        // resumed here later leaves them behind on its stop.
                        Err(MigrateOutError::Unknown(_)) => {
                            vm.transient_files.hand_over_overlays(&handed_uppers);
                            match source_vcpus {
                                LiveSourceVcpus::Held => vm.state = VmState::Paused,
                                _ => stop_after_uncertain_pause(vm),
                            }
                        }
                    }
                }
                _ => log::warn!("migrate: VM replaced during the migration; discarding it"),
            }
        }
        // Dropping a stale `RunningVm` stops its vCPU and I/O threads.
        drop(reclaimed);
        if matches!(result, Err(MigrateOutError::Unknown(_))) {
            // Only resolve_migration may run this VM again, and only on the
            // destination's proof that it never started it.
            self.set_migration_mark(MigrationMark::OutcomeUnknown {
                id: migration_id,
                secret,
            });
        }
        result
    }

    /// Receive a VM migrating from another VMM process on this host: listen
    /// at `socket_path`, take one source within `accept_timeout`, and run the
    /// VM here. Returns once it runs here; on an error nothing runs here.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn migrate_in(
        &self,
        socket_path: &str,
        accept_timeout: std::time::Duration,
    ) -> Result<crate::live_migrate::MigrateInReport> {
        let _lifecycle = self.begin_lifecycle(LifecycleOp::Migrate)?;
        if self.lock().is_some() {
            return Err(VmmError::InvalidConfig(
                "VM already exists (1:1 model — stop first)".into(),
            ));
        }
        self.set_migration_mark(MigrationMark::Receiving {
            id: 0,
            secret: [0; 16],
        });
        let result = self.receive_migration(socket_path, accept_timeout);
        // Failed before any vCPU ran here: nothing of the VM ever was. A
        // fenced migration keeps its record, so the fence can be asked again.
        if result.is_err() && matches!(self.migration_mark(), MigrationMark::Receiving { .. }) {
            self.set_migration_mark(MigrationMark::None);
        }
        result
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn receive_migration(
        &self,
        socket_path: &str,
        accept_timeout: std::time::Duration,
    ) -> Result<crate::live_migrate::MigrateInReport> {
        use std::time::{Duration, Instant};
        use vmm_migration::wire::Outcome;
        /// Longest silence from the source while it sends.
        const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

        let runtime_dir = RuntimeDirUse::acquire();
        let stream = crate::live_migrate::Listener::bind(socket_path)?.accept(accept_timeout)?;
        let start = Instant::now();
        let mut prepared = None;
        let crate::live_migrate::Incoming {
            hello,
            devices,
            mem,
            received,
            mut answer,
        } = crate::live_migrate::receive(&stream, IDLE_TIMEOUT, |hello| {
            // From here the migration has a name a fence can match.
            self.set_migration_mark(MigrationMark::Receiving {
                id: hello.migration_id,
                secret: parse_hex16(&hello.resume_secret).unwrap_or([0; 16]),
            });
            let size = match hello.memory_bytes {
                0 => hello.ram_mib * crate::config::MIB,
                bytes => bytes,
            };
            let mem = match hello.hotplug_boot_bytes {
                Some(boot) => vmm_memory_backend::GuestMemory::new_hotplug(size, boot),
                None => vmm_memory_backend::GuestMemory::new(size),
            }
            .map_err(|error| VmmError::Memory(error.to_string()))?;
            // Built now, while the source still runs the guest, so the
            // blackout only attaches devices and applies state.
            prepared = Some(PreparedRestore::new(&mem)?);
            Ok(mem)
        })?;
        let receive = start.elapsed();
        let refuse =
            |answer: &mut vmm_migration::wire::FrameWriter<&std::os::unix::net::UnixStream>,
             error: VmmError| {
                let _ = answer.outcome(&Outcome::Failed(error.to_string()));
                error
            };

        // The memory was laid out from the hello; the state must agree.
        let hotplug = decode_state_blob(&received.state).and_then(|(blob, _, _)| blob.virtio_mem);
        let layout_matches = match (hotplug.as_ref(), hello.hotplug_boot_bytes) {
            (Some(hotplug), Some(boot)) => {
                hotplug.boot_bytes == boot && hotplug.validate_layout(mem.size_bytes).is_ok()
            }
            (None, None) => true,
            _ => false,
        };
        if !layout_matches {
            return Err(refuse(
                &mut answer,
                VmmError::Snapshot(
                    "migrated state disagrees with the announced memory layout".into(),
                ),
            ));
        }

        // The inode of each upper whose cleanup the source handed over, to
        // adopt its path once the VM runs. Others stay the caller's.
        let uppers = devices
            .volumes
            .iter()
            .zip(&devices.owned_uppers)
            .map(|(files, owned)| {
                use std::os::unix::fs::MetadataExt;
                if !owned {
                    return None;
                }
                files.get(1).and_then(|upper| {
                    let file = std::fs::File::from(upper.try_clone().ok()?);
                    file.metadata().ok().map(|meta| (meta.dev(), meta.ino()))
                })
            })
            .collect::<Vec<_>>();
        let migration = MigrationStart {
            mark: &self.migration,
            resumed_at_ns: std::cell::Cell::new(None),
        };
        let rebuilt = rebuild_vm(
            &mem,
            &received.state,
            SNAPSHOT_VERSION,
            RebuildInputs {
                snapshot_path: None,
                overlay: None,
                net_override: None,
                volume_override: None,
                target_memory_mib: None,
                repair: None,
                migration: Some(MigrationInputs {
                    taps: devices.taps,
                    volumes: devices.volumes,
                    capture_times: received.times,
                    prepared,
                }),
            },
            start,
            Some(&migration),
        );
        let started_here = matches!(self.migration_mark(), MigrationMark::StartedHere { .. });
        let Rebuilt {
            config,
            state_blob,
            running,
            overlay_guard,
            ..
        } = match rebuilt {
            Ok(rebuilt) => rebuilt,
            Err(error) if !started_here => return Err(refuse(&mut answer, error)),
            // Guest code ran here and may have written the shared disk, so the
            // source must not take the VM back on its own: no answer leaves it
            // paused with the outcome unknown, and status here says it ran.
            Err(error) => {
                return Err(VmmError::MigrationRanHere(format!(
                    "the migrated VM failed after it started here; the source stays paused: {error}"
                )))
            }
        };
        if crate::live_migrate::inject_failure("after_start") {
            // Let the guest run, and write its disk, before failing.
            if let Some(ms) = std::env::var("TARIT_TEST_MIGRATION_FAIL_AFTER_MS")
                .ok()
                .and_then(|ms| ms.parse().ok())
            {
                std::thread::sleep(Duration::from_millis(ms));
            }
            // Dropping `running` stops the VM that ran here.
            drop(running);
            return Err(VmmError::MigrationRanHere(
                "injected failure after the vCPUs were released".into(),
            ));
        }
        let resumed_at_ns = migration
            .resumed_at_ns
            .get()
            .ok_or_else(|| VmmError::Snapshot("migrated VM did not start".into()))?;
        let build = start.elapsed().saturating_sub(receive);
        let dirty_logging = running
            .as_ref()
            .is_some_and(|running| running.dirty_logging_from_start);

        // In the slot at once: the VM runs here, and status must say so.
        *self.lock() = Some(VmInstance {
            generation: next_vm_generation(),
            state: VmState::Running,
            created_at: Instant::now(),
            last_snapshot: None,
            base_identity: None,
            restore_base: None,
            transient_files: VmTransientFiles::from_owned_overlays(overlay_guard.disarm()),
            dirty_logging,
            config,
            guest_mem: Some(mem),
            state_blob: Some(state_blob),
            mem_dump: None,
            lazy_restore: None,
            running,
            runtime_dir,
        });
        if let Err(error) = self.finish_irq_registration() {
            // Stop it; the mark still says it ran here, and no answer goes
            // out, so the source stays paused.
            drop(self.lock().take());
            return Err(VmmError::MigrationRanHere(format!(
                "the migrated VM started here and then failed; it is stopped and the source stays paused: {error}"
            )));
        }
        if crate::live_migrate::inject_failure("drop_answer") {
            log::warn!("migrate: injected: not answering the source");
        } else if let Err(error) = answer.outcome(&Outcome::Running { resumed_at_ns }) {
            log::warn!(
                "migrate: the source did not take the answer ({error}); it stays paused while the VM runs here"
            );
        }
        // An ordinary running VM from here; a fence for this migration is
        // still told it ran here.
        if let MigrationMark::StartedHere { id } = self.migration_mark() {
            self.set_migration_mark(MigrationMark::Completed { id });
        }
        // The uppers whose cleanup was handed over are this side's to remove
        // when the VM stops. A path that no longer names the file handed over
        // is left alone.
        if let Some(vm) = self.lock().as_mut() {
            let adopted = adopt_migrated_overlays(&vm.config, &uppers);
            vm.transient_files.adopt_overlays(adopted);
        }
        let report = crate::live_migrate::MigrateInReport {
            rounds: received.rounds,
            bytes_received: received.bytes,
            resumed_at_ns,
            receive,
            build,
        };
        log::info!("migrate: VM running here: {report:?}");
        Ok(report)
    }

    /// Settle a source whose migration ended with an unknown outcome, once
    /// the caller knows whether the destination runs the VM: `keep_here`
    /// resumes it here (the destination does not run it); otherwise it is
    /// stopped here for good (the destination does).
    ///
    /// Resuming here needs `proof`: what [`Self::fence_migration`] on the
    /// destination returned for this migration. It is a secret only the two
    /// VMMs know, which the destination gives out only after fencing a
    /// migration that never started there. A destination that ran the VM,
    /// even briefly, may have written its disk, so the old RAM here no longer
    /// matches it; without the proof the VM can only be stopped.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn resolve_migration(&self, keep_here: bool, proof: Option<&str>) -> Result<()> {
        let _lifecycle = self.begin_lifecycle(if keep_here {
            LifecycleOp::Resume
        } else {
            LifecycleOp::Stop
        })?;
        let MigrationMark::OutcomeUnknown { id, secret } = self.migration_mark() else {
            return Err(VmmError::InvalidConfig(
                "no migration with an unknown outcome to resolve".into(),
            ));
        };
        if keep_here {
            let proven = proof
                .and_then(parse_hex16)
                .is_some_and(|proof| constant_time_ascii_eq(&proof, &secret));
            if !proven {
                return Err(VmmError::MigrationOutcomeUnknown(format!(
                    "resuming here needs the destination's proof that migration {id} never \
                     started there (fence_migration on the destination); without it the VM \
                     can only be stopped here"
                )));
            }
        }
        let mut slot = self.lock();
        let vm = slot
            .as_mut()
            .ok_or_else(|| VmmError::InvalidConfig("no VM".into()))?;
        if keep_here {
            resume_paused_vm(vm)?;
        } else {
            stop_running_vm(vm);
            vm.state = VmState::Stopped;
        }
        drop(slot);
        self.set_migration_mark(MigrationMark::None);
        log::info!(
            "migrate: unknown outcome of migration {id} resolved: the VM {} here",
            if keep_here { "runs" } else { "stopped" }
        );
        Ok(())
    }

    /// On a destination: make sure migration `id` never starts here, and
    /// return the proof the source needs to resume it in place. Refused when
    /// the VM already started here, and when this VMM has no record of the
    /// migration (for one, if it restarted): then nothing proves it never ran.
    /// Answered at once, even while the migration is still being received.
    pub fn fence_migration(&self, id: u64) -> Result<String> {
        let mut mark = self.migration.lock().unwrap_or_else(|e| e.into_inner());
        match *mark {
            MigrationMark::Receiving {
                id: current,
                secret,
            } if current == id && id != 0 => {
                *mark = MigrationMark::Aborted { id, secret };
                log::warn!("migrate: migration {id} fenced before it started here");
                Ok(hex16(&secret))
            }
            MigrationMark::Aborted {
                id: current,
                secret,
            } if current == id => Ok(hex16(&secret)),
            MigrationMark::StartedHere { id: current }
            | MigrationMark::Completed { id: current }
                if current == id =>
            {
                Err(VmmError::MigrationRanHere(format!(
                    "migration {id} started here; its source must not resume"
                )))
            }
            _ => Err(VmmError::InvalidConfig(format!(
                "this VMM has no record of migration {id}, so nothing proves it never ran here"
            ))),
        }
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn live_snapshot(
        &self,
        snapshot_config: crate::live_snapshot::LiveSnapshotConfig,
    ) -> Result<crate::live_snapshot::LiveSnapshotResult> {
        let _lifecycle = self.begin_lifecycle(LifecycleOp::LiveSnapshot)?;
        let (running, mem, base_blob, generation, overlay_source) = {
            let mut slot = self.lock();
            let vm = slot
                .as_mut()
                .ok_or_else(|| VmmError::InvalidConfig("no VM".into()))?;
            settle_guest_stop(vm);
            if vm.state != VmState::Running {
                return Err(VmmError::InvalidConfig(
                    "live snapshot requires a running VM".into(),
                ));
            }
            // A live snapshot consumes the dirty log.
            vm.base_identity = None;
            vm.restore_base = None;
            let mem = vm
                .guest_mem
                .clone()
                .ok_or_else(|| VmmError::Memory("no guest memory".into()))?;
            let base_blob = vm.state_blob.clone().unwrap_or_default();
            let running = vm
                .running
                .take()
                .ok_or_else(|| VmmError::InvalidConfig("VM not running".into()))?;
            let overlay_sources = vm
                .config
                .volumes
                .iter()
                .filter_map(|volume| volume.overlay.clone())
                .collect::<Vec<_>>();
            if overlay_sources.len() > 1 {
                vm.running = Some(running);
                return Err(VmmError::Snapshot(
                    "atomic live snapshot currently supports at most one writable disk overlay"
                        .into(),
                ));
            }
            (
                running,
                mem,
                base_blob,
                vm.generation,
                overlay_sources.into_iter().next(),
            )
        };

        // The controller lock is released for the whole pre-copy loop so other
        // operations are not blocked for seconds. `capture_state` runs inside
        // the final all-vCPU pause, which makes the state blob coherent
        // with the memory image (a blob captured before the loop would carry
        // boot-time registers against post-boot memory).
        //
        // `quiesce` parks every host device worker that can write guest memory
        // (block, network, and vsock) for the final stop, so no page can go
        // stale between the residual copy and device-state capture.
        let quiesce = |pause: bool| set_running_io_paused(&running, pause);
        let memory_stage_path = match unique_scratch_snapshot_path("vmm-live-memory") {
            Ok(path) => path,
            Err(error) => {
                let mut slot = self.lock();
                if let Some(vm) = slot
                    .as_mut()
                    .filter(|vm| vm.generation == generation && vm.running.is_none())
                {
                    vm.running = Some(running);
                }
                return Err(error);
            }
        };
        let memory_stage = match staged_owned_output(&memory_stage_path) {
            Ok(stage) => stage,
            Err(error) => {
                let mut slot = self.lock();
                if let Some(vm) = slot
                    .as_mut()
                    .filter(|vm| vm.generation == generation && vm.running.is_none())
                {
                    vm.running = Some(running);
                }
                return Err(error);
            }
        };
        if let Err(error) = prepare_live_snapshot_stage(memory_stage.file()) {
            remove_owned_scratch_file(&memory_stage);
            let mut slot = self.lock();
            if let Some(vm) = slot
                .as_mut()
                .filter(|vm| vm.generation == generation && vm.running.is_none())
            {
                vm.running = Some(running);
            }
            return Err(error);
        }
        let mut live_overlay = None;
        let vcpu_threads = std::iter::once(&running.vcpu_thread)
            .chain(running.ap_threads.iter())
            .collect::<Vec<_>>();
        let snap_result = crate::live_snapshot::live_snapshot(
            &running.kvm_vm,
            &mem,
            &vcpu_threads,
            &snapshot_config,
            memory_stage.file(),
            &quiesce,
            || {
                if let Some(source) = overlay_source.as_deref() {
                    live_overlay = Some(capture_live_overlay(Path::new(source))?);
                }
                capture_live_state_blob(&running, &base_blob)
            },
        );
        let source_vcpus = live_source_vcpus(
            std::iter::once(&running.vcpu_thread)
                .chain(running.ap_threads.iter())
                .map(|thread| {
                    (
                        thread.control.load(std::sync::atomic::Ordering::Acquire),
                        thread.paused.load(std::sync::atomic::Ordering::Acquire),
                        thread.is_exited(),
                    )
                }),
        );

        // Put the VM back only if the slot still holds the same instance. A
        // concurrent stop + create would otherwise get this VM's threads and
        // devices grafted onto an unrelated instance.
        let mut reclaimed = Some(running);
        {
            let mut slot = self.lock();
            match slot.as_mut() {
                Some(vm) if vm.generation == generation && vm.running.is_none() => {
                    vm.running = reclaimed.take();
                    settle_live_snapshot_source(vm, source_vcpus);
                }
                _ => {
                    log::warn!("live_snapshot: VM replaced during the snapshot; discarding it");
                }
            }
        }
        // Dropping the stale `RunningVm` stops its vCPU and I/O threads.
        drop(reclaimed);

        let output = match snap_result {
            Ok(output) => output,
            Err(error) => {
                remove_owned_scratch_file(&memory_stage);
                if let Some(overlay) = live_overlay.as_ref() {
                    remove_owned_scratch_file(overlay);
                }
                return Err(error);
            }
        };
        if let Err(error) = inject_live_snapshot_controller_failure("precopy_complete") {
            replay_live_snapshot_dirty(self, generation, &output.consumed_dirty);
            remove_owned_scratch_file(&memory_stage);
            if let Some(overlay) = live_overlay.as_ref() {
                remove_owned_scratch_file(overlay);
            }
            return Err(error);
        }
        let mut result = output.result;
        result.overlay_path = live_overlay
            .as_ref()
            .map(|overlay| overlay.path().to_string_lossy().into_owned());

        // Pre-copy has already staged guest RAM. Roll it back even when
        // allocation/preparation of the final output fails before the writer.
        let (live_path, mut owned_live_path) = (|| {
            let live_path = unique_scratch_snapshot_path("vmm-live")?;
            inject_live_snapshot_controller_failure("output_allocate")?;
            let owned_live_path = staged_owned_output(&live_path)?;
            inject_live_snapshot_controller_failure("output_prepare")
                .and_then(|()| prepare_live_snapshot_stage(owned_live_path.file()))
                .inspect_err(|_| remove_owned_scratch_file(&owned_live_path))?;
            Ok::<_, VmmError>((live_path, owned_live_path))
        })()
        .inspect_err(|_| {
            replay_live_snapshot_dirty(self, generation, &output.consumed_dirty);
            remove_owned_scratch_file(&memory_stage);
            if let Some(overlay) = live_overlay.as_ref() {
                remove_owned_scratch_file(overlay);
            }
        })?;
        let live_path_s = live_path.to_string_lossy().into_owned();
        let write = write_scratch_snapshot_file_from_memory_file(
            &owned_live_path,
            &output.state_blob,
            memory_stage.file(),
            result.mem_bytes,
            false,
        )
        .and_then(|manifest| {
            inject_live_snapshot_controller_failure("snapshot_written")?;
            Ok(manifest)
        });
        remove_owned_scratch_file(&memory_stage);
        let mut manifest = match write {
            Ok(manifest) => manifest,
            Err(error) => {
                replay_live_snapshot_dirty(self, generation, &output.consumed_dirty);
                remove_owned_scratch_file(&owned_live_path);
                if let Some(overlay) = live_overlay.as_ref() {
                    remove_owned_scratch_file(overlay);
                }
                return Err(error);
            }
        };
        // The working set is only a hint for restores of this snapshot; keep
        // the chunks that exist in its RAM and never fail a snapshot over it.
        let ram_chunks = manifest
            .artifact(tarit_proto::ArtifactKind::Ram)
            .map_or(0, |ram| ram.chunk_hashes.len());
        manifest.working_set = output
            .working_set
            .iter()
            .copied()
            .filter(|&chunk| (chunk as usize) < ram_chunks)
            .collect();
        if let Err(error) = persist_owned_output(&mut owned_live_path, &live_path) {
            replay_live_snapshot_dirty(self, generation, &output.consumed_dirty);
            remove_owned_scratch_file(&owned_live_path);
            if let Some(overlay) = live_overlay.as_ref() {
                remove_owned_scratch_file(overlay);
            }
            return Err(error);
        }
        if let Err(error) = inject_live_snapshot_controller_failure("snapshot_published") {
            replay_live_snapshot_dirty(self, generation, &output.consumed_dirty);
            remove_owned_scratch_file(&owned_live_path);
            if let Some(overlay) = live_overlay.as_ref() {
                remove_owned_scratch_file(overlay);
            }
            return Err(error);
        }
        result.snapshot_path.clone_from(&live_path_s);

        let integrity_path = match unique_scratch_snapshot_path("vmm-live-integrity") {
            Ok(path) => path,
            Err(error) => {
                replay_live_snapshot_dirty(self, generation, &output.consumed_dirty);
                remove_owned_scratch_file(&owned_live_path);
                if let Some(overlay) = live_overlay.as_ref() {
                    remove_owned_scratch_file(overlay);
                }
                return Err(error);
            }
        };
        let mut owned_integrity_path = match staged_owned_output(&integrity_path) {
            Ok(path) => path,
            Err(error) => {
                replay_live_snapshot_dirty(self, generation, &output.consumed_dirty);
                remove_owned_scratch_file(&owned_live_path);
                if let Some(overlay) = live_overlay.as_ref() {
                    remove_owned_scratch_file(overlay);
                }
                return Err(error);
            }
        };
        let encoded_manifest = manifest.encode().map_err(|error| {
            VmmError::Snapshot(format!("encode live snapshot integrity: {error}"))
        });
        let write_integrity = encoded_manifest.and_then(|encoded| {
            use std::io::Write as _;
            owned_integrity_path
                .file()
                .try_clone()
                .and_then(|mut file| file.write_all(&encoded).and_then(|()| file.sync_all()))
                .map_err(|error| {
                    VmmError::Snapshot(format!("write live snapshot integrity: {error}"))
                })?;
            inject_live_snapshot_controller_failure("integrity_written")
        });
        if let Err(error) = write_integrity
            .and_then(|()| persist_owned_output(&mut owned_integrity_path, &integrity_path))
        {
            replay_live_snapshot_dirty(self, generation, &output.consumed_dirty);
            remove_owned_scratch_file(&owned_integrity_path);
            remove_owned_scratch_file(&owned_live_path);
            if let Some(overlay) = live_overlay.as_ref() {
                remove_owned_scratch_file(overlay);
            }
            return Err(error);
        }
        if let Err(error) = inject_live_snapshot_controller_failure("integrity_published") {
            replay_live_snapshot_dirty(self, generation, &output.consumed_dirty);
            remove_owned_scratch_file(&owned_integrity_path);
            remove_owned_scratch_file(&owned_live_path);
            if let Some(overlay) = live_overlay.as_ref() {
                remove_owned_scratch_file(overlay);
            }
            return Err(error);
        }
        result.integrity_path = Some(integrity_path.to_string_lossy().into_owned());

        let mut owned_live_path = Some(owned_live_path);
        let mut owned_integrity_path = Some(owned_integrity_path);
        {
            let mut slot = self.lock();
            if let Some(vm) = slot.as_mut().filter(|vm| vm.generation == generation) {
                let owned_live_path = owned_live_path.take().ok_or_else(|| {
                    VmmError::Snapshot(
                        "live snapshot ownership disappeared before registration".into(),
                    )
                })?;
                vm.transient_files.add_live_snapshot_owned(owned_live_path);
                let owned_integrity_path = owned_integrity_path.take().ok_or_else(|| {
                    VmmError::Snapshot(
                        "live snapshot integrity ownership disappeared before registration".into(),
                    )
                })?;
                vm.transient_files
                    .add_live_snapshot_owned(owned_integrity_path);
                if let Some(overlay) = live_overlay.take() {
                    vm.transient_files.add_live_snapshot_owned(overlay);
                }
                // KVM_GET_DIRTY_LOG cleared every bit this snapshot consumed.
                // Replay them into the host-dirty tracker, which snapshot()
                // merges into the KVM dirty set, so a later diff snapshot still
                // carries the pages the live snapshot observed.
                if let Some(guest_mem) = vm.guest_mem.as_ref() {
                    for pfn in output.consumed_dirty.dirty_pfns() {
                        guest_mem.mark_host_dirty(
                            pfn.saturating_mul(crate::live_snapshot::PAGE_SIZE),
                            crate::live_snapshot::PAGE_SIZE,
                        );
                    }
                }
                // Dirty logging stays enabled after a live snapshot, exactly as
                // it does after a full snapshot. Record it so diff snapshots and
                // teardown see the real state of the VM.
                vm.dirty_logging = true;
            }
        }
        if let Some(owned_live_path) = owned_live_path {
            remove_owned_scratch_file(&owned_live_path);
        }
        if let Some(owned_integrity_path) = owned_integrity_path {
            remove_owned_scratch_file(&owned_integrity_path);
        }
        if let Some(overlay) = live_overlay.as_ref() {
            remove_owned_scratch_file(overlay);
        }
        log::info!(
            "VM: live snapshot — {} rounds, {} pages copied, {} residual, {:?} termination, {:?} downtime, {:?} total",
            result.rounds,
            result.pages_copied,
            result.final_dirty_pages,
            result.termination,
            result.downtime,
            result.elapsed
        );
        Ok(result)
    }

    /// API-facing live snapshot: run with the default config and return the
    /// on-disk snapshot path, mirroring what `snapshot()` returns.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn live_snapshot_to_path(&self) -> Result<String> {
        self.live_snapshot(crate::live_snapshot::LiveSnapshotConfig::default())
            .map(|result| result.snapshot_path)
    }

    /// API-facing atomic live snapshot paths. When the VM has a writable disk
    /// upper it is reflinked during the same final stop as RAM and device state.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn live_snapshot_to_paths(&self) -> Result<(String, Option<String>, Option<String>)> {
        self.live_snapshot(crate::live_snapshot::LiveSnapshotConfig::default())
            .map(|result| {
                (
                    result.snapshot_path,
                    result.overlay_path,
                    result.integrity_path,
                )
            })
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    pub fn live_snapshot_to_path(&self) -> Result<String> {
        Err(VmmError::Kvm("live snapshot needs Linux+KVM+boot".into()))
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    pub fn live_snapshot_to_paths(&self) -> Result<(String, Option<String>, Option<String>)> {
        Err(VmmError::Kvm("live snapshot needs Linux+KVM+boot".into()))
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn restore(&self, snapshot_path: &str, overlay: Option<String>) -> Result<()> {
        self.restore_with_overrides(
            snapshot_path,
            overlay,
            None,
            tarit_proto::RestoreMemoryPolicy::Auto,
        )
    }

    /// Restore a snapshot while explicitly replacing host-bound resources.
    /// Network bindings are never inferred or merged: a networked snapshot
    /// requires a same-cardinality replacement so stale tap/IP assignments
    /// cannot be reused on a different host.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn restore_with_overrides(
        &self,
        snapshot_path: &str,
        overlay: Option<String>,
        net_override: Option<Vec<crate::config::NetConfig>>,
        memory_policy: tarit_proto::RestoreMemoryPolicy,
    ) -> Result<()> {
        self.restore_with_integrity(snapshot_path, overlay, net_override, memory_policy, None)
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn restore_with_integrity(
        &self,
        snapshot_path: &str,
        overlay: Option<String>,
        net_override: Option<Vec<crate::config::NetConfig>>,
        memory_policy: tarit_proto::RestoreMemoryPolicy,
        memory_integrity: Option<tarit_proto::MemoryIntegrity>,
    ) -> Result<()> {
        self.restore_with_resource_overrides(
            snapshot_path,
            overlay,
            net_override,
            None,
            memory_policy,
            memory_integrity,
        )
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn restore_with_resource_overrides(
        &self,
        snapshot_path: &str,
        overlay: Option<String>,
        net_override: Option<Vec<crate::config::NetConfig>>,
        volume_override: Option<Vec<crate::config::VolumeConfig>>,
        memory_policy: tarit_proto::RestoreMemoryPolicy,
        memory_integrity: Option<tarit_proto::MemoryIntegrity>,
    ) -> Result<()> {
        self.restore_with_memory_target(
            snapshot_path,
            overlay,
            net_override,
            volume_override,
            memory_policy,
            memory_integrity,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)] // Preserve the existing restore resource-override API.
    pub fn restore_with_memory_target(
        &self,
        snapshot_path: &str,
        overlay: Option<String>,
        net_override: Option<Vec<crate::config::NetConfig>>,
        volume_override: Option<Vec<crate::config::VolumeConfig>>,
        memory_policy: tarit_proto::RestoreMemoryPolicy,
        memory_integrity: Option<tarit_proto::MemoryIntegrity>,
        target_memory_mib: Option<u64>,
    ) -> Result<()> {
        self.restore_with_repair_policy(
            snapshot_path,
            overlay,
            net_override,
            volume_override,
            memory_policy,
            memory_integrity,
            target_memory_mib,
            None,
        )
        .map(|_| ())
    }

    /// Returns the clone id the restored guest acknowledged, or `None` for a
    /// guest that stays paused.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[allow(clippy::too_many_arguments)] // Preserve the existing restore resource-override API.
    pub fn restore_with_repair_policy(
        &self,
        snapshot_path: &str,
        overlay: Option<String>,
        net_override: Option<Vec<crate::config::NetConfig>>,
        volume_override: Option<Vec<crate::config::VolumeConfig>>,
        memory_policy: tarit_proto::RestoreMemoryPolicy,
        memory_integrity: Option<tarit_proto::MemoryIntegrity>,
        target_memory_mib: Option<u64>,
        repair: Option<tarit_proto::CloneRepairPolicy>,
    ) -> Result<Option<String>> {
        use std::time::Instant;

        let _lifecycle = self.begin_empty_restore()?;
        let runtime_dir = RuntimeDirUse::acquire();
        let start = Instant::now();
        let restored =
            restore_snapshot_with_policy(snapshot_path, memory_policy, memory_integrity.as_ref())?;
        let memory_loaded = start.elapsed();
        let RestoredSnapshot {
            mem,
            state_blob,
            snapshot_version,
            lazy_restore,
        } = restored;
        let Rebuilt {
            config,
            state_blob,
            running,
            overlay_guard,
            config_ready,
        } = rebuild_vm(
            &mem,
            &state_blob,
            snapshot_version,
            RebuildInputs {
                snapshot_path: Some(snapshot_path),
                overlay,
                net_override,
                volume_override,
                target_memory_mib,
                repair,
                migration: None,
            },
            start,
            None,
        )?;
        let state = if running.is_some() {
            VmState::Running
        } else {
            VmState::Paused
        };
        let resumed = running.is_some();
        let vm_built = start.elapsed();
        // With every guest write tracked since restore, the snapshot restored
        // here is the parent of the next diff snapshot: restore, run, and
        // checkpoint again writes only the pages the run touched.
        let dirty_logging = running
            .as_ref()
            .is_some_and(|running| running.dirty_logging_from_start);
        let last_snapshot = dirty_logging.then(|| {
            std::fs::canonicalize(snapshot_path)
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_else(|_| snapshot_path.to_string())
        });
        let restored_source = dirty_logging
            .then(|| open_snapshot_input(Path::new(snapshot_path)).ok())
            .flatten();
        let base_identity = restored_source.as_ref().and_then(full_snapshot_identity_of);
        let restore_base = restored_source
            .filter(|_| base_identity.is_some() && (lazy_restore.is_some() || mem.is_file_backed()))
            .map(Arc::new);
        log::debug!(
            "restore: dirty logging {dirty_logging}, base identity {}, holding source {}",
            base_identity.is_some(),
            restore_base.is_some()
        );

        // The RPC server handles exec and PTY concurrently with restore. Keep
        // the resumed instance private until every guest readiness check passes.
        drop(self.lock().take());
        let staging = VmmController::new();
        *staging.lock() = Some(VmInstance {
            generation: next_vm_generation(),
            state,
            created_at: std::time::Instant::now(),
            last_snapshot,
            base_identity,
            restore_base,
            transient_files: VmTransientFiles::from_owned_overlays(overlay_guard.disarm()),
            dirty_logging,
            config,
            guest_mem: Some(mem),
            state_blob: Some(state_blob),
            mem_dump: None,
            lazy_restore,
            running,
            runtime_dir,
        });
        let mut clone_id = None;
        if resumed {
            clone_id = Some(await_clone_repair_barrier(
                &staging,
                repair == Some(tarit_proto::CloneRepairPolicy::RequireHook),
            )?);
            staging.finish_irq_registration()?;
            await_memory_online(&staging)?;
        }
        *self.lock() = staging.lock().take();
        log::info!(
            "VM restored in {:?} ({})",
            start.elapsed(),
            if resumed { "running" } else { "paused" }
        );
        log::debug!(
            "restore phases: memory {memory_loaded:?}, config {config_ready:?}, \
             vm built {vm_built:?}, guest repaired {:?}",
            start.elapsed()
        );
        Ok(clone_id)
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    pub fn restore(&self, _snapshot_path: &str, _overlay: Option<String>) -> Result<()> {
        Err(VmmError::Snapshot("restore needs Linux+KVM+boot".into()))
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    pub fn restore_with_resource_overrides(
        &self,
        _snapshot_path: &str,
        _overlay: Option<String>,
        _net_override: Option<Vec<crate::config::NetConfig>>,
        _volume_override: Option<Vec<crate::config::VolumeConfig>>,
        _memory_policy: tarit_proto::RestoreMemoryPolicy,
        _memory_integrity: Option<tarit_proto::MemoryIntegrity>,
    ) -> Result<()> {
        Err(VmmError::Snapshot("restore needs Linux+KVM+boot".into()))
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    #[allow(clippy::too_many_arguments)] // Preserve the existing restore resource-override API.
    pub fn restore_with_repair_policy(
        &self,
        _snapshot_path: &str,
        _overlay: Option<String>,
        _net_override: Option<Vec<crate::config::NetConfig>>,
        _volume_override: Option<Vec<crate::config::VolumeConfig>>,
        _memory_policy: tarit_proto::RestoreMemoryPolicy,
        _memory_integrity: Option<tarit_proto::MemoryIntegrity>,
        _target_memory_mib: Option<u64>,
        _repair: Option<tarit_proto::CloneRepairPolicy>,
    ) -> Result<Option<String>> {
        let _lifecycle = self.begin_empty_restore()?;
        Err(VmmError::Snapshot("restore needs Linux+KVM+boot".into()))
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    pub fn restore_with_overrides(
        &self,
        _snapshot_path: &str,
        _overlay: Option<String>,
        _net_override: Option<Vec<crate::config::NetConfig>>,
        _memory_policy: tarit_proto::RestoreMemoryPolicy,
    ) -> Result<()> {
        Err(VmmError::Snapshot("restore needs Linux+KVM+boot".into()))
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    pub fn restore_with_integrity(
        &self,
        _snapshot_path: &str,
        _overlay: Option<String>,
        _net_override: Option<Vec<crate::config::NetConfig>>,
        _memory_policy: tarit_proto::RestoreMemoryPolicy,
        _memory_integrity: Option<tarit_proto::MemoryIntegrity>,
    ) -> Result<()> {
        Err(VmmError::Snapshot("restore needs Linux+KVM+boot".into()))
    }

    pub fn suspend(&self) -> Result<()> {
        let _lifecycle = self.begin_lifecycle(LifecycleOp::Suspend)?;
        let mut slot = self.lock();
        let vm = slot
            .as_mut()
            .ok_or_else(|| VmmError::InvalidConfig("no VM".into()))?;
        settle_guest_stop(vm);
        if vm.state == VmState::Stopped {
            return Err(VmmError::InvalidConfig(
                "cannot suspend a stopped VM".into(),
            ));
        }
        vm.base_identity = None;
        vm.restore_base = None;

        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        {
            suspend_vm_in_place(vm)?;
            log::info!("VM suspended");
            Ok(())
        }

        #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
        {
            let _ = vm;
            Err(VmmError::Snapshot("suspend needs Linux+KVM+boot".into()))
        }
    }

    pub fn pause(&self) -> Result<()> {
        let _lifecycle = self.begin_lifecycle(LifecycleOp::Pause)?;
        let mut slot = self.lock();
        let vm = slot
            .as_mut()
            .ok_or_else(|| VmmError::InvalidConfig("no VM".into()))?;
        settle_guest_stop(vm);
        if vm.state == VmState::Paused {
            return Ok(());
        }
        if vm.state != VmState::Running {
            return Err(VmmError::InvalidConfig(format!(
                "cannot pause a VM in {:?} state",
                vm.state
            )));
        }
        // Actually stop the guest vCPU, not just flip the state enum — a paused
        // VM must stop consuming host CPU (a PaaS pauses idle VMs by the
        // thousand). snapshot() drives the thread directly; the API must too.
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        pause_running_vcpus(vm)?;
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        if let Err(error) = pause_running_io(vm) {
            if !error.vcpus_may_resume_after_io_error() {
                vm.state = VmState::Paused;
                return Err(error);
            }
            return match resume_running_vcpus_or_stop(vm) {
                Ok(()) => Err(error),
                Err(resume) => Err(VmmError::Device(format!(
                    "{error}; failed to resume vCPUs after I/O quiescence failure: {resume}"
                ))),
            };
        }
        vm.state = VmState::Paused;
        log::info!("VM paused");
        Ok(())
    }

    pub fn resume(&self) -> Result<()> {
        let _lifecycle = self.begin_lifecycle(LifecycleOp::Resume)?;
        if matches!(self.migration_mark(), MigrationMark::OutcomeUnknown { .. }) {
            return Err(VmmError::MigrationOutcomeUnknown(
                "this VM's state went to a migration destination that did not answer; it may run \
                 there. Find out, then resolve the migration to resume it here or stop it"
                    .into(),
            ));
        }
        let mut slot = self.lock();
        let vm = slot
            .as_mut()
            .ok_or_else(|| VmmError::InvalidConfig("no VM".into()))?;
        settle_guest_stop(vm);
        if vm.state == VmState::Running {
            return Ok(());
        }
        let state_before = vm.state;
        if !matches!(state_before, VmState::Paused | VmState::Suspended) {
            return Err(VmmError::InvalidConfig(format!(
                "cannot resume a VM in {:?} state",
                vm.state
            )));
        }
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        resume_paused_vm(vm)?;
        #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
        {
            vm.state = VmState::Running;
        }
        log::info!("VM resumed");
        Ok(())
    }

    /// Return a cheap health/info snapshot of the VM (no guest interaction).
    /// Errors if no VM exists — that error is itself a valid response proving
    /// the serve process is alive to the orchestrator's health check. A VM
    /// whose guest has stopped itself is recorded as stopped first (see
    /// [`settle_guest_stop`]), so the status reports it.
    pub fn status(&self) -> Result<crate::state::VmStatus> {
        let mark = self.migration_mark();
        let mut slot = self.lock();
        let vm = slot.as_mut().ok_or_else(|| match mark {
            MigrationMark::Receiving { id, .. } => VmmError::MigrationInProgress(format!(
                "migration {id} is arriving; none of its vCPUs has run here"
            )),
            MigrationMark::StartedHere { id } | MigrationMark::Completed { id } => {
                VmmError::MigrationRanHere(format!(
                    "migration {id}'s vCPUs were released here; it ran here even if it no longer does"
                ))
            }
            MigrationMark::Aborted { id, .. } => VmmError::InvalidConfig(format!(
                "no VM; migration {id} was fenced before it started here"
            )),
            _ => VmmError::InvalidConfig("no VM (boot first)".into()),
        })?;
        settle_guest_stop(vm);

        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        let vcpu_alive = vm
            .running
            .as_ref()
            .map(|r| !r.vcpu_thread.is_exited() && r.ap_threads.iter().all(|ap| !ap.is_exited()))
            .unwrap_or(false);
        #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
        let vcpu_alive = false;

        Ok(crate::state::VmStatus {
            state: vm.state,
            uptime_ms: vm.created_at.elapsed().as_millis() as u64,
            vcpus: vm.config.vcpus.count,
            mem_mib: vm.config.memory.size_mib,
            volumes: vm.config.volumes.len(),
            nets: vm.config.net.len(),
            kernel: vm.config.kernel.path.clone(),
            vcpu_alive,
            migration_outcome_unknown: matches!(mark, MigrationMark::OutcomeUnknown { .. }),
            migration_id: match mark {
                MigrationMark::OutcomeUnknown { id, .. } => Some(id),
                _ => None,
            },
        })
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn set_balloon_target_mib(&self, target_mib: u64) -> Result<(u32, u32)> {
        let pages = target_mib
            .checked_mul(crate::config::MIB / 4096)
            .and_then(|pages| u32::try_from(pages).ok())
            .ok_or_else(|| VmmError::InvalidConfig("balloon target overflows u32 pages".into()))?;
        let slot = self.lock();
        let vm = slot
            .as_ref()
            .ok_or_else(|| VmmError::InvalidConfig("no VM".into()))?;
        let device = vm
            .running
            .as_ref()
            .and_then(|running| running.balloon_device.as_ref())
            .ok_or_else(|| VmmError::InvalidConfig("VM has no active balloon device".into()))?;
        device
            .set_target_pages(pages)
            .map_err(VmmError::InvalidConfig)?;
        Ok((device.target_pages(), device.actual_pages()))
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    pub fn set_balloon_target_mib(&self, _target_mib: u64) -> Result<(u32, u32)> {
        Err(VmmError::Device(
            "virtio-balloon needs Linux+KVM+boot".into(),
        ))
    }

    /// Live virtio-mem sizes of a hotplug-ready VM.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn memory_hotplug_status(&self) -> Result<tarit_proto::MemoryHotplugStatus> {
        let (device, _) = self.memory_hotplug_device()?;
        Ok(crate::memory_hotplug::status(&device))
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    pub fn memory_hotplug_status(&self) -> Result<tarit_proto::MemoryHotplugStatus> {
        Err(VmmError::Device("virtio-mem needs Linux+KVM+boot".into()))
    }

    /// Set the requested hotplug size (MiB, excluding boot RAM) of a live VM;
    /// see [`crate::memory_hotplug::set_requested`]. The controller lock is
    /// released before any wait, so vCPU MMIO and other readers proceed.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn set_memory_hotplug(
        &self,
        requested_size_mib: u64,
        wait_timeout_ms: Option<u64>,
    ) -> Result<tarit_proto::MemoryHotplugStatus> {
        let (device, state) = self.memory_hotplug_device()?;
        if wait_timeout_ms.is_some() && state != VmState::Running {
            return Err(VmmError::InvalidConfig(format!(
                "waiting for the guest requires a running VM (state: {state:?})"
            )));
        }
        crate::memory_hotplug::set_requested(
            &device,
            requested_size_mib,
            wait_timeout_ms.map(std::time::Duration::from_millis),
        )
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    pub fn set_memory_hotplug(
        &self,
        _requested_size_mib: u64,
        _wait_timeout_ms: Option<u64>,
    ) -> Result<tarit_proto::MemoryHotplugStatus> {
        Err(VmmError::Device("virtio-mem needs Linux+KVM+boot".into()))
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn memory_hotplug_device(
        &self,
    ) -> Result<(Arc<vmm_devices::virtio::mem::VirtioMemMmio>, VmState)> {
        let slot = self.lock();
        let vm = slot
            .as_ref()
            .ok_or_else(|| VmmError::InvalidConfig("no VM".into()))?;
        let device = vm
            .running
            .as_ref()
            .and_then(|running| running.memory_device.clone())
            .ok_or_else(|| {
                VmmError::InvalidConfig(
                    "VM has no active virtio-mem device (create it with memory.boot_size_mib)"
                        .into(),
                )
            })?;
        Ok((device, vm.state))
    }

    pub fn balloon_state(&self) -> Result<(u32, u32)> {
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        {
            let slot = self.lock();
            let vm = slot
                .as_ref()
                .ok_or_else(|| VmmError::InvalidConfig("no VM".into()))?;
            let device = vm
                .running
                .as_ref()
                .and_then(|running| running.balloon_device.as_ref())
                .ok_or_else(|| VmmError::InvalidConfig("VM has no active balloon device".into()))?;
            Ok((device.target_pages(), device.actual_pages()))
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
        Err(VmmError::Device(
            "virtio-balloon needs Linux+KVM+boot".into(),
        ))
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn attach_pty(
        &self,
        host_stream: std::os::unix::net::UnixStream,
        cols: u16,
        rows: u16,
        shell: Option<String>,
    ) -> Result<()> {
        // Direct VMM users may bypass orchestrator boot readiness. Check the
        // live agent before connecting to its privileged PTY listener too.
        self.exec("", 5_000)?;
        let pty = {
            let slot = self.lock();
            slot.as_ref()
                .and_then(|vm| vm.running.as_ref())
                .and_then(|r| r.vsock_pty.clone())
        }
        .ok_or_else(|| VmmError::Device("vsock PTY channel unavailable".into()))?;

        pty.attach(host_stream, cols, rows, shell)
            .map_err(VmmError::Device)
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    pub fn attach_pty(
        &self,
        _host_stream: std::os::unix::net::UnixStream,
        _cols: u16,
        _rows: u16,
        _shell: Option<String>,
    ) -> Result<()> {
        Err(VmmError::Kvm("AttachPty needs Linux+KVM+boot".into()))
    }

    /// Relay one guest agent session between `host_stream` and the agent's
    /// session listener. Unlike [`Self::attach_pty`] this does not probe the
    /// agent through the serialized exec channel first: a session must be
    /// able to start while a command occupies that channel. A guest without
    /// the listener refuses the connection and the caller reads end of file.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn attach_agent(&self, host_stream: std::os::unix::net::UnixStream) -> Result<()> {
        let channel = {
            let slot = self.lock();
            let vm = slot
                .as_ref()
                .ok_or_else(|| VmmError::InvalidConfig("no VM (boot first)".into()))?;
            if vm.state != VmState::Running {
                return Err(VmmError::NotRunning(format!("state {:?}", vm.state)));
            }
            vm.running.as_ref().and_then(|r| r.vsock_pty.clone())
        }
        .ok_or_else(|| VmmError::Device("vsock agent channel unavailable".into()))?;

        channel.attach_agent(host_stream).map_err(VmmError::Device)
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    pub fn attach_agent(&self, _host_stream: std::os::unix::net::UnixStream) -> Result<()> {
        Err(VmmError::Kvm("AttachAgent needs Linux+KVM+boot".into()))
    }

    /// Packet counters of each virtio-net device, in configuration order.
    /// `vcpu_kicks` counts queue notifications the guest's vCPU had to hand
    /// to the VMM itself; with every queue's kick routed to the device's I/O
    /// thread it stays zero.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn net_counters(&self) -> Vec<NetCounters> {
        let slot = self.lock();
        slot.as_ref()
            .and_then(|vm| vm.running.as_ref())
            .map(|running| {
                running
                    .net_devices
                    .iter()
                    .map(|dev| NetCounters {
                        tx_packets: dev.tx_packets.load(std::sync::atomic::Ordering::Relaxed),
                        rx_packets: dev.rx_packets.load(std::sync::atomic::Ordering::Relaxed),
                        vcpu_kicks: dev.notify_count.load(std::sync::atomic::Ordering::Relaxed),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn repair_guest_network(&self, network: tarit_proto::GuestNetworkRepair) -> Result<()> {
        use std::net::Ipv4Addr;
        use std::time::{Duration, Instant};

        if network.dns_servers.len() > 4 {
            return Err(VmmError::InvalidConfig(
                "guest network repair supports at most 4 DNS servers".into(),
            ));
        }
        network.addr.parse::<Ipv4Addr>().map_err(|error| {
            VmmError::InvalidConfig(format!("invalid guest network address: {error}"))
        })?;
        network.gateway.parse::<Ipv4Addr>().map_err(|error| {
            VmmError::InvalidConfig(format!("invalid guest network gateway: {error}"))
        })?;
        if network.prefix > 32 {
            return Err(VmmError::InvalidConfig(
                "guest IPv4 network prefix must be at most 32".into(),
            ));
        }
        for dns in &network.dns_servers {
            dns.parse::<Ipv4Addr>().map_err(|error| {
                VmmError::InvalidConfig(format!("invalid guest DNS server: {error}"))
            })?;
        }
        let _guest_agent_guard = self.guest_agent.lock().unwrap_or_else(|e| e.into_inner());
        let start = Instant::now();
        let timeout = Duration::from_secs(5);
        let serial = {
            let slot = self.lock();
            slot.as_ref()
                .filter(|vm| vm.state == VmState::Running)
                .and_then(|vm| vm.running.as_ref())
                .map(|running| running.vcpu_thread.serial.clone())
        }
        .ok_or_else(|| VmmError::Device("guest network repair requires a running VM".into()))?;

        let _ = serial.drain_output();
        let payload = serde_json::to_string(&network)
            .map_err(|error| VmmError::Device(format!("encode guest network repair: {error}")))?;
        let request = format!("\nVMM_REPAIR_NET:{payload}");
        if !serial.send_within(request.as_bytes(), start + timeout) {
            return Err(VmmError::Kvm(
                "guest network repair request stalled on serial input".into(),
            ));
        }

        let mut acc = Vec::new();
        let mut output = Vec::new();
        let mut truncated = false;
        let mut started = false;
        while start.elapsed() < timeout {
            std::thread::sleep(Duration::from_millis(2));
            let chunk = serial.drain_output();
            if chunk.is_empty() {
                continue;
            }
            acc.extend_from_slice(&chunk);
            while let Some(pos) = acc.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = acc.drain(..=pos).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                let line = String::from_utf8_lossy(&line);
                if line == "VMM_REPAIR_NET_START" {
                    started = true;
                    continue;
                }
                if started {
                    if let Some(code) = line.strip_prefix("VMM_REPAIR_NET_EXIT=") {
                        let exit_code: i32 = code.trim().parse().unwrap_or(1);
                        if exit_code == 0 {
                            return Ok(());
                        }
                        return Err(VmmError::Device(format!(
                            "guest network repair failed ({exit_code}): {}",
                            finish_exec_output(output, truncated)
                        )));
                    }
                }
                if started {
                    append_exec_output(&mut output, line.as_bytes(), &mut truncated);
                    append_exec_output(&mut output, b"\n", &mut truncated);
                }
            }
            trim_exec_accumulator(&mut acc, started, &mut output, &mut truncated);
        }

        Err(VmmError::Device(format!(
            "guest network repair timed out: {}",
            finish_exec_output(output, truncated)
        )))
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    pub fn repair_guest_network(&self, _network: tarit_proto::GuestNetworkRepair) -> Result<()> {
        Err(VmmError::Kvm(
            "RepairGuestNetwork needs Linux+KVM+boot".into(),
        ))
    }

    ///
    /// The VM must have been created with a rootfs that runs the VMM guest
    /// agent (which reads from /dev/ttyS0). The controller sends the command
    /// via the serial channel and waits for the `VMM_EXEC_EXIT=` marker.
    ///
    /// If the VM is not running (no background vCPU thread), falls back to
    /// booting a fresh VM with the command in the cmdline.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    pub fn exec(&self, command: &str, timeout_ms: u64) -> Result<(i32, String, String, u64)> {
        use std::time::{Duration, Instant};

        let _guest_agent_guard = self.guest_agent.lock().unwrap_or_else(|e| e.into_inner());
        let start = Instant::now();
        let timeout = Duration::from_millis(if timeout_ms > 0 { timeout_ms } else { 30000 });

        // Prefer the vsock exec channel when the guest agent has dialed in: it's
        // a dedicated framed stream, so exec never desyncs against ttyS0 console
        // output the way serial does under concurrent IRQ load (validated: 25/25
        // rapid execs + multi-line output clean over vsock). Falls back to serial
        // only when the guest hasn't dialed vsock (older agent / no device) or
        // when the command provably never reached the guest — exec is not
        // replay-safe, so anything ambiguous is surfaced as an error instead of
        // being re-sent on serial where it could run twice. Opt out with
        // VMM_VSOCK_EXEC=0. Clone the Arc and drop the controller lock before
        // the (blocking) exec so other API calls aren't stalled.
        if !command.is_empty() && std::env::var("VMM_VSOCK_EXEC").as_deref() != Ok("0") {
            let vsock_channel = {
                let slot = self.lock();
                slot.as_ref()
                    .and_then(|vm| vm.running.as_ref())
                    .and_then(|r| r.vsock_exec.clone())
            };
            if let Some(vx) = vsock_channel {
                // A fresh guest announces serial readiness before its virtio
                // worker necessarily finishes dialing the framed vsock exec
                // channel. For the first real command only, allow that channel
                // a short bounded grace period. Empty commands are readiness
                // probes and deliberately keep using the short UART protocol.
                let remaining = timeout.saturating_sub(start.elapsed());
                let _ = vx.wait_for_initial_connection(remaining.min(Duration::from_secs(2)));
                let remaining = timeout.saturating_sub(start.elapsed());
                match vx.exec(command, remaining) {
                    Some(Ok(r)) => {
                        log::info!("exec via vsock → exit={}", r.0);
                        return Ok(r);
                    }
                    Some(Err(crate::vsock_exec::VsockExecError::NotDelivered(e))) => {
                        log::debug!(
                            target: vmm_devices::virtio::vsock_io_loop::PERF_DIAG_TARGET,
                            "perfdiag exec transport=serial reason=vsock_not_delivered"
                        );
                        log::warn!("vsock exec not delivered ({e}); falling back to serial");
                    }
                    Some(Err(e @ crate::vsock_exec::VsockExecError::Ambiguous(_))) => {
                        log::warn!("vsock exec failed: {e}");
                        return Err(VmmError::Device(format!("vsock exec failed: {e}")));
                    }
                    None => {
                        log::debug!(
                            target: vmm_devices::virtio::vsock_io_loop::PERF_DIAG_TARGET,
                            "perfdiag exec transport=serial reason=no_vsock_connection"
                        );
                        log::info!("exec falling back to serial: no vsock guest connection")
                    }
                }
            } else {
                log::debug!(
                    target: vmm_devices::virtio::vsock_io_loop::PERF_DIAG_TARGET,
                    "perfdiag exec transport=serial reason=no_vsock_channel"
                );
                log::info!("exec falling back to serial: no vsock exec channel");
            }
        } else if !command.is_empty() {
            log::debug!(
                target: vmm_devices::virtio::vsock_io_loop::PERF_DIAG_TARGET,
                "perfdiag exec transport=serial reason=vsock_disabled"
            );
            log::info!("exec using serial: vsock disabled by VMM_VSOCK_EXEC");
        }

        // Check if we have a running VM with a serial channel.
        let (serial_handle, state) = {
            let slot = self.lock();
            let vm = slot
                .as_ref()
                .ok_or_else(|| VmmError::InvalidConfig("no VM (create first)".into()))?;
            (
                vm.running.as_ref().map(|r| r.vcpu_thread.serial.clone()),
                vm.state,
            )
        };

        if let Some(serial) = serial_handle {
            // Discard any stale output left in the channel by a previous exec
            // (e.g. one that timed out) so it can't be misread as this command's
            // response.
            let _ = serial.drain_output();

            // A readiness probe must not depend on `/bin/sh` and must stay
            // short enough to cross the UART while a freshly booted 8250
            // driver switches modes. The nonce prevents a stale reply from a
            // prior timed-out probe from being accepted as current readiness.
            if command.is_empty() {
                static PROBE_SEQ: std::sync::atomic::AtomicU64 =
                    std::sync::atomic::AtomicU64::new(0);
                let token = format!(
                    "{:08x}{:08x}",
                    std::process::id(),
                    PROBE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as u32
                );
                let probe = format!("\n\n\n\nVMM_PROBE:{token}\n");
                if !serial.send_within(probe.as_bytes(), start + timeout) {
                    return Err(VmmError::Kvm(
                        "readiness probe: guest serial input stalled".into(),
                    ));
                }
                let answered = await_probe_reply(
                    &token,
                    start + timeout,
                    || serial.drain_output(),
                    // Never waits: input that is still full holds an earlier question.
                    || {
                        serial.send_within(probe.as_bytes(), Instant::now());
                    },
                )?;
                if answered {
                    return Ok((
                        0,
                        String::new(),
                        String::new(),
                        start.elapsed().as_millis() as u64,
                    ));
                }
                return Err(VmmError::Kvm(format!(
                    "readiness probe timed out after {timeout:?}"
                )));
            }

            // Tag the exec with a nonce echoed by the guest shell before the
            // command runs. A previously timed-out exec keeps running in the
            // guest and emits VMM_EXEC_START/VMM_EXEC_EXIT= markers later;
            // without the nonce those stale markers get attributed to this
            // exec (bogus instant completions with the wrong exit code) and
            // this exec's own markers to the next one, cascading. The leading
            // '\n' terminates any partially delivered stale line; the agent
            // ignores empty lines.
            static EXEC_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let nonce = format!(
                "VMM_EXEC_NONCE={}_{:x}",
                std::process::id(),
                EXEC_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            );
            // Run the user command in its own `sh -c` so the nonce echo cannot
            // be swallowed by a parse error in the command itself; exit code
            // and output semantics are unchanged.
            let quoted = command.replace('\'', "'\\''");
            // A freshly opened Linux 8250 consumer can absorb a few pending RX
            // bytes while switching the tty to raw mode. Pad with ignored empty
            // lines so that startup loss cannot eat the protocol prefix (seen
            // on c8i as `M_EXEC:` and a guaranteed first-command timeout).
            let cmd = format!("\n\n\n\n\n\n\n\nVMM_EXEC:echo {nonce}; sh -c '{quoted}'");

            // The emulated UART RX FIFO holds 64 bytes; a one-shot enqueue
            // silently truncates longer commands (the un-terminated fragment
            // then splices with the next exec's bytes). Feed the FIFO as the
            // guest drains it, bounded by the exec deadline.
            if !serial.send_within(cmd.as_bytes(), start + timeout) {
                let err = "exec: guest did not accept the command (serial input stalled)";
                log::warn!("{err}");
                return Err(VmmError::Kvm(err.into()));
            }

            // Wait for VMM_EXEC_START, then capture until VMM_EXEC_EXIT=.
            //
            // Accumulate raw bytes and only parse *complete* lines (up to the
            // last newline), keeping any partial trailing line for the next
            // iteration. drain_output() returns whatever bytes are buffered, so
            // for a slow or chatty command the VMM_EXEC_EXIT= marker can be
            // split across two drains; parsing each chunk independently would
            // miss it and hang until timeout.
            let mut acc: Vec<u8> = Vec::new();
            let mut output = Vec::new();
            let mut truncated = false;
            // Only lines after our nonce belong to this exec; anything before
            // it (including EXIT markers) is leftovers from an earlier exec.
            let mut confirmed = false;

            while start.elapsed() < timeout {
                // Poll the serial output buffer frequently while an exec is in
                // flight so the VMM_EXEC_EXIT= marker is detected promptly. This
                // loop only runs during an active serial-fallback exec, so the
                // tighter interval does not affect idle CPU.
                std::thread::sleep(Duration::from_millis(2));
                let chunk = serial.drain_output();
                if chunk.is_empty() {
                    continue;
                }
                acc.extend_from_slice(&chunk);
                while let Some(pos) = acc.iter().position(|&b| b == b'\n') {
                    let mut line: Vec<u8> = acc.drain(..=pos).collect();
                    line.pop(); // drop the '\n'
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    let line_str = String::from_utf8_lossy(&line);
                    if line_str == "VMM_EXEC_START" {
                        continue;
                    }
                    if line_str == nonce {
                        confirmed = true;
                        continue;
                    }
                    if let Some(code) = line_str.strip_prefix("VMM_EXEC_EXIT=") {
                        if !confirmed {
                            log::warn!(
                                "exec: ignoring stale completion (exit={}) from an earlier timed-out exec",
                                code.trim()
                            );
                            continue;
                        }
                        let exit_code: i32 = code.trim().parse().unwrap_or(0);
                        let duration_ms = start.elapsed().as_millis() as u64;
                        let output_str = finish_exec_output(output, truncated);
                        log::info!("exec → exit={exit_code} {duration_ms}ms");
                        return Ok((exit_code, output_str, String::new(), duration_ms));
                    }
                    if confirmed {
                        append_exec_output(&mut output, &line, &mut truncated);
                        append_exec_output(&mut output, b"\n", &mut truncated);
                    }
                }
                trim_exec_accumulator(&mut acc, confirmed, &mut output, &mut truncated);
            }

            let duration_ms = start.elapsed().as_millis() as u64;
            let output_str = finish_exec_output(output, truncated);
            if confirmed {
                log::warn!("exec: timed out after {duration_ms}ms");
                return Ok((-1, output_str, String::new(), duration_ms));
            }
            log::warn!("exec got no response from guest agent after {duration_ms}ms");
            return Err(VmmError::Kvm(format!(
                "exec timed out after {timeout:?} — no response from guest agent"
            )));
        }

        if Self::fresh_boot_exec_allowed(state) {
            self.exec_fresh_boot(command, timeout_ms)
        } else {
            Err(VmmError::Kvm(format!(
                "exec unavailable without a live guest channel while VM is {state:?}"
            )))
        }
    }

    #[cfg(any(
        test,
        all(target_arch = "x86_64", target_os = "linux", feature = "boot")
    ))]
    fn fresh_boot_exec_allowed(state: VmState) -> bool {
        state == VmState::Created
    }

    #[cfg(any(
        test,
        all(target_arch = "x86_64", target_os = "linux", feature = "boot")
    ))]
    fn fresh_boot_timeout_secs(timeout_ms: u64) -> u64 {
        if timeout_ms == 0 {
            10
        } else {
            timeout_ms.div_ceil(1_000)
        }
    }

    /// Fallback exec: boot a fresh VM with the command baked into cmdline.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn exec_fresh_boot(
        &self,
        command: &str,
        timeout_ms: u64,
    ) -> Result<(i32, String, String, u64)> {
        use std::time::Instant;
        use vmm_loader::load;
        use vmm_memory_backend::GuestMemory;

        let config = {
            let slot = self.lock();
            slot.as_ref()
                .map(|vm| vm.config.clone())
                .ok_or_else(|| VmmError::InvalidConfig("no VM (create first)".into()))?
        };
        config.validate()?;

        let start = Instant::now();
        let timeout_secs = Self::fresh_boot_timeout_secs(timeout_ms);
        std::env::set_var("VMM_BOOT_TIMEOUT", timeout_secs.to_string());

        let mem_size = config.memory.size_bytes()?;
        let mem = GuestMemory::new(mem_size).map_err(|e| VmmError::Memory(e.to_string()))?;
        let mut cmdline = if config.kernel.cmdline.is_empty() {
            vmm_loader::default_cmdline()
        } else {
            config.kernel.cmdline.clone()
        };
        cmdline.push_str(&format!(" vmm.cmd=\"{command}\""));

        let kernel_path = PathBuf::from(&config.kernel.path);
        let initramfs_path = config.kernel.initramfs.as_ref().map(PathBuf::from);
        let loaded = load(
            &mem.inner,
            &kernel_path,
            &cmdline,
            initramfs_path.as_ref(),
            mem.size_bytes,
        )
        .map_err(|e| VmmError::Loader(e.to_string()))?;
        crate::vcpu_setup::write_gdt(&mem).map_err(|e| VmmError::Device(e.to_string()))?;
        let template = crate::cpu_template::CpuTemplate::bare();
        let vm = crate::kvm::KvmVm::new_with_options(mem.clone(), vec![], template, false)?;
        let mut vcpu = vm.create_vcpu(0)?;
        vm.setup_vcpu_for_bzimage_boot_full(&vcpu, &loaded, false)?;
        vm.run_vcpu(&mut vcpu)?;

        let duration_ms = start.elapsed().as_millis() as u64;
        log::info!("exec (fresh boot) → {duration_ms}ms");
        Ok((0, String::new(), String::new(), duration_ms))
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    pub fn exec(&self, _command: &str, _timeout_ms: u64) -> Result<(i32, String, String, u64)> {
        Err(VmmError::Kvm("exec needs Linux+KVM+boot".into()))
    }

    /// Stop the VM and clear the slot.
    pub fn stop(&self) -> Result<()> {
        let _lifecycle = self.begin_lifecycle(LifecycleOp::Stop)?;
        let mut slot = self.lock();
        if let Some(vm) = slot.as_mut() {
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            stop_running_vm(vm);
            vm.state = VmState::Stopped;
            log::info!("VM stopped");
        }
        *slot = None;
        Ok(())
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn build_clone_repair_v3_command(
    encoded_nonce: &str,
    host_realtime: std::time::Duration,
) -> String {
    use std::fmt::Write as _;

    const COMMAND_PREFIX: &str = "__TARIT_CLONE_REPAIR_V3__";
    let mut command = String::with_capacity(COMMAND_PREFIX.len() + encoded_nonce.len() + 24);
    command.push_str(COMMAND_PREFIX);
    command.push_str(encoded_nonce);
    write!(
        command,
        "{:016x}{:08x}",
        host_realtime.as_secs(),
        host_realtime.subsec_nanos()
    )
    .expect("writing timestamp hex to a String cannot fail");
    command
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn await_memory_online(controller: &VmmController) -> Result<()> {
    use std::time::{Duration, Instant};
    let (device, channel, region, boot) = {
        let slot = controller.lock();
        let vm = slot
            .as_ref()
            .ok_or_else(|| VmmError::Device("missing restored VM".into()))?;
        let Some(running) = vm.running.as_ref() else {
            return Ok(());
        };
        let Some(device) = running.memory_device.clone() else {
            return Ok(());
        };
        let boot = vm.config.memory.boot_bytes()?;
        (
            device,
            running.vsock_exec.clone(),
            vm.config.memory.size_bytes()? - boot,
            boot,
        )
    };
    let requested = device.target_total_mib() * crate::config::MIB - boot;
    let channel =
        channel.ok_or_else(|| VmmError::Device("memory readiness requires guest agent".into()))?;
    let command = format!("VMM_MEMORY_ONLINE_V1:{region}:{requested}");
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        // At least the requested RAM: a snapshot taken mid-shrink restores
        // with plugged > requested and the guest keeps unplugging.
        if device.plugged_total_mib() >= device.target_total_mib() && channel.is_connected() {
            let timeout = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(2));
            if let Some(Ok((0, stdout, _, _))) = channel.exec(&command, timeout) {
                if stdout.trim() == "TARIT_MEMORY_ONLINE_V1_OK" {
                    return Ok(());
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(VmmError::Device(
        "restored guest did not online requested virtio-mem RAM within 30 seconds".into(),
    ))
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
impl VmmController {
    /// Finish interrupt registrations a restore started in the background
    /// (the balloon's and, for a hotplug-ready VM, virtio-mem's). The joins
    /// happen outside the controller lock.
    fn finish_irq_registration(&self) -> Result<()> {
        let pending: Vec<crate::kvm::PendingIrqfd> = {
            let mut slot = self.lock();
            let Some(running) = slot.as_mut().and_then(|vm| vm.running.as_mut()) else {
                return Ok(());
            };
            [
                running.memory_irq_resample.as_mut(),
                running.balloon_irq_resample.as_mut(),
            ]
            .into_iter()
            .flatten()
            .filter_map(|resample| resample.registration.take())
            .collect()
        };
        for mut pending in pending {
            pending.finish()?;
        }
        Ok(())
    }
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn last_clone_repair_stage(stderr: &str) -> Option<&str> {
    stderr
        .lines()
        .rev()
        .filter_map(|line| line.strip_prefix("stage="))
        .find(|stage| {
            matches!(
                *stage,
                "decode" | "clock" | "entropy" | "identity" | "boot-id" | "userspace" | "complete"
            )
        })
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn clone_repair_acknowledged(stdout: &str, clone_id: &str, require_hook: bool) -> bool {
    let response = if require_hook {
        "TARIT_CLONE_REPAIR_V3_HOOK_OK"
    } else {
        "TARIT_CLONE_REPAIR_V3_OK"
    };
    stdout.split_whitespace().eq([response, clone_id])
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn await_clone_repair_barrier(controller: &VmmController, require_hook: bool) -> Result<String> {
    use std::fmt::Write as _;
    use std::time::{Duration, Instant};

    const TIMEOUT: Duration = Duration::from_secs(30);

    // Generate this after restore on the host. Guest hwrng buffers and the
    // kernel CRNG are part of the captured RAM image, so neither is a safe
    // source of the first post-clone uniqueness input.
    let mut nonce = [0u8; 48];
    crate::vmgenid::fill_random(&mut nonce)?;
    // The public incarnation identifier doubles as the guest-visible boot ID.
    // Set RFC 4122 version/variant bits while retaining 122 random bits.
    nonce[32 + 6] = (nonce[32 + 6] & 0x0f) | 0x40;
    nonce[32 + 8] = (nonce[32 + 8] & 0x3f) | 0x80;
    let mut encoded_nonce = String::with_capacity(nonce.len() * 2);
    for byte in &nonce {
        write!(encoded_nonce, "{byte:02x}").expect("writing hex to a String cannot fail");
    }
    let expected_clone_id = encoded_nonce[encoded_nonce.len() - 32..].to_owned();
    nonce.fill(0);

    let deadline = Instant::now() + TIMEOUT;
    loop {
        let channel = {
            let slot = controller.lock();
            slot.as_ref()
                .and_then(|vm| vm.running.as_ref())
                .and_then(|running| running.vsock_exec.clone())
        }
        .ok_or_else(|| VmmError::Device("restored VM has no clone repair channel".into()))?;

        if channel.is_connected() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let host_realtime = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| VmmError::Device("host realtime is before the Unix epoch".into()))?;
            let mut command = build_clone_repair_v3_command(&encoded_nonce, host_realtime);
            if require_hook {
                command.push_str(":hook");
            }
            match channel.exec(&command, remaining) {
                Some(Ok((0, stdout, _, _))) => {
                    if clone_repair_acknowledged(&stdout, &expected_clone_id, require_hook) {
                        log::info!("clone entropy repair barrier completed");
                        return Ok(expected_clone_id);
                    }
                    return Err(VmmError::Device(
                        "guest agent returned an invalid clone repair acknowledgement".into(),
                    ));
                }
                Some(Ok((exit_code, _, stderr, _))) => {
                    let stage = if let Some(stage) = last_clone_repair_stage(&stderr) {
                        stage.to_owned()
                    } else if exit_code == -1 {
                        // Older agents only record progress inside the guest.
                        let diagnostic = controller
                            .exec(
                                "pid=$(cat /run/tarit/clone-workload.pid 2>/dev/null || true); \
                                 printf 'stage='; cat /run/tarit/clone-repair-stage 2>/dev/null || true; \
                                 printf 'clone_id='; cat /run/tarit/clone-id 2>/dev/null || true; \
                                 printf 'workload_repaired='; cat /run/tarit/clone-workload-repaired 2>/dev/null || true; \
                                 printf 'pid=%s\\n' \"$pid\"; \
                                 if [ -n \"$pid\" ] && kill -0 \"$pid\" 2>/dev/null; then \
                                   printf 'wchan='; cat \"/proc/$pid/wchan\" 2>/dev/null || true; printf '\\n'; \
                                   grep -E '^(State|voluntary_ctxt_switches|nonvoluntary_ctxt_switches):' \"/proc/$pid/status\" 2>/dev/null || true; \
                                 fi",
                                5000,
                            )
                            .ok()
                            .and_then(|(code, stdout, _, _)| (code == 0).then_some(stdout));
                        if let Some(diagnostic) = diagnostic.as_deref() {
                            log::warn!("clone repair timeout diagnostic: {}", diagnostic.trim());
                        }
                        diagnostic
                            .as_deref()
                            .and_then(|value| value.lines().next())
                            .and_then(|line| line.strip_prefix("stage="))
                            .filter(|value| !value.is_empty())
                            .unwrap_or("unavailable")
                            .to_owned()
                    } else {
                        "reported".into()
                    };
                    return Err(VmmError::Device(format!(
                        "guest clone repair failed with status {exit_code} at stage {stage}: {stderr}"
                    )));
                }
                Some(Err(error)) => {
                    return Err(VmmError::Device(format!(
                        "guest clone repair exchange failed: {error}"
                    )));
                }
                None => {}
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        // Wake the moment the restored agent reconnects instead of polling;
        // the bound only lets the loop re-check that the VM still exists.
        let wait = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(250));
        channel.wait_until_connected(wait);
    }

    Err(VmmError::Device(
        "guest did not complete clone entropy repair before admission".into(),
    ))
}

impl Default for VmmController {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn append_exec_output(output: &mut Vec<u8>, bytes: &[u8], truncated: &mut bool) {
    if *truncated || bytes.is_empty() {
        return;
    }
    let remaining = EXEC_OUTPUT_PAYLOAD_CAP.saturating_sub(output.len());
    if bytes.len() <= remaining {
        output.extend_from_slice(bytes);
        return;
    }
    output.extend_from_slice(&bytes[..remaining]);
    *truncated = true;
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn trim_exec_accumulator(
    acc: &mut Vec<u8>,
    started: bool,
    output: &mut Vec<u8>,
    truncated: &mut bool,
) {
    if acc.len() <= EXEC_ACC_TAIL_CAP {
        return;
    }
    let drain_len = acc.len() - EXEC_ACC_TAIL_CAP;
    let drained: Vec<u8> = acc.drain(..drain_len).collect();
    if started {
        append_exec_output(output, &drained, truncated);
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn finish_exec_output(mut output: Vec<u8>, truncated: bool) -> String {
    if truncated {
        output.extend_from_slice(EXEC_OUTPUT_TRUNCATED);
    }
    String::from_utf8_lossy(&output).to_string()
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn stop_running_vm(vm: &mut VmInstance) {
    if let Some(mut running) = vm.running.take() {
        if let Err(e) = running.vcpu_thread.stop() {
            log::warn!("VM: vCPU thread stop returned: {e}");
        }
        // Stop the AP vCPU threads (SMP). Draining consumes each thread,
        // which signals + joins it.
        for ap in running.ap_threads.drain(..) {
            if let Err(e) = ap.stop() {
                log::warn!("VM: AP vCPU thread stop returned: {e}");
            }
        }
        // Stop the net I/O threads before their EventFds/taps drop.
        for io_loop in running.blk_io_loops.iter_mut() {
            io_loop.stop();
        }
        for l in running.net_io_loops.iter_mut() {
            l.stop();
        }
    }
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
trait SnapshotPauseTarget {
    fn request_pause(&self) -> Result<()>;
    fn wait_paused(&self) -> Result<()>;
    fn resume_target(&self);
    fn wait_resumed(&self) -> Result<()>;
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
impl SnapshotPauseTarget for crate::vcpu_thread::VcpuThread {
    fn request_pause(&self) -> Result<()> {
        self.request_snapshot_pause()
    }
    fn wait_paused(&self) -> Result<()> {
        self.wait_snapshot_paused()
    }
    fn resume_target(&self) {
        self.resume();
    }
    fn wait_resumed(&self) -> Result<()> {
        self.wait_snapshot_resumed()
    }
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn pause_vcpu_group<T: SnapshotPauseTarget>(
    targets: &[&T],
) -> std::result::Result<(), (VmmError, bool)> {
    let result = (|| {
        for target in targets {
            target.request_pause()?;
        }
        for target in targets {
            target.wait_paused()?;
        }
        Ok(())
    })();
    if let Err(primary) = result {
        // Some requests may have succeeded even when another
        // request/acknowledgement failed, so roll back every target.
        return match resume_vcpu_group(targets) {
            Ok(()) => Err((primary, true)),
            Err(resume_error) => Err((
                VmmError::Snapshot(format!(
                    "{primary}; failed to confirm vCPU rollback: {resume_error}"
                )),
                false,
            )),
        };
    }
    Ok(())
}

/// Release every target before waiting on any one, so one slow
/// acknowledgement does not keep the others paused.
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn resume_vcpu_group<T: SnapshotPauseTarget>(targets: &[&T]) -> Result<()> {
    for target in targets {
        target.resume_target();
    }
    targets.iter().try_for_each(|target| target.wait_resumed())
}

/// Once vCPU resume has been requested, an unconfirmed acknowledgement leaves
/// no coherent state: some vCPUs may be running guest code while another is
/// still parked or gone. Recording Paused would let a later pause() succeed
/// without pausing and a later snapshot publish vCPU captures older than
/// memory, so stop the VM, as for an unconfirmed pause rollback.
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn resolve_vcpu_resume(vm: &mut VmInstance, result: Result<()>) -> Result<()> {
    if result.is_err() {
        stop_after_uncertain_pause(vm);
    }
    result
}

/// Where a live snapshot left the source VM's vCPUs.
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LiveSourceVcpus {
    /// Every vCPU left its pause: the VM keeps its state.
    Released,
    /// Every vCPU still holds the requested pause with this attempt's
    /// capture, because an I/O worker could not be released: the VM is
    /// fenced Paused for explicit recovery, as before.
    Held,
    /// Some vCPU was released but did not confirm, or its thread exited.
    Uncertain,
}

/// Classify a live snapshot's source from each vCPU's (pause still
/// requested, parked, thread exited).
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn live_source_vcpus(vcpus: impl IntoIterator<Item = (bool, bool, bool)>) -> LiveSourceVcpus {
    let (mut any_parked, mut all_held) = (false, true);
    for (pause_requested, parked, exited) in vcpus {
        any_parked |= parked || exited;
        all_held &= pause_requested && parked && !exited;
    }
    if !any_parked {
        LiveSourceVcpus::Released
    } else if all_held {
        LiveSourceVcpus::Held
    } else {
        LiveSourceVcpus::Uncertain
    }
}

/// Record the source's state after a live snapshot. Main recorded Paused
/// whenever any vCPU was still parked, including after a rollback that
/// could not be confirmed; that is the uncertain pause #154 stops.
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn settle_live_snapshot_source(vm: &mut VmInstance, vcpus: LiveSourceVcpus) {
    match vcpus {
        LiveSourceVcpus::Released => {}
        LiveSourceVcpus::Held => vm.state = VmState::Paused,
        LiveSourceVcpus::Uncertain => stop_after_uncertain_pause(vm),
    }
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn stop_after_uncertain_pause(vm: &mut VmInstance) {
    // No coherent Paused/Running state was established. Stop every producer
    // before publishing a terminal state; stale captures must never be reused.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    stop_running_vm(vm);
    vm.state = VmState::Stopped;
}

/// A vCPU thread ends on its own only when the guest can never run again: it
/// reset or shut itself down (an i8042 reset, a triple fault, a KVM system
/// event) or KVM_RUN failed. Record that VM as stopped through the same
/// stop-in-place as an unconfirmed pause, so the status reports it and pause,
/// snapshot and suspend refuse it rather than act on a dead guest. A live
/// snapshot holds the vCPU threads outside the slot while it runs; this
/// checks only a VM that holds its own.
fn settle_guest_stop(vm: &mut VmInstance) {
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    if vm.state != VmState::Stopped
        && vm.running.as_ref().is_some_and(|running| {
            running.vcpu_thread.is_exited() || running.ap_threads.iter().any(|ap| ap.is_exited())
        })
    {
        log::warn!("a vCPU stopped on its own (guest reset, shutdown or fault); stopping the VM");
        stop_after_uncertain_pause(vm);
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", feature = "boot")))]
    let _ = vm;
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn pause_running_vcpus(vm: &mut VmInstance) -> Result<bool> {
    let result = if let Some(running) = vm.running.as_ref() {
        let targets = std::iter::once(&running.vcpu_thread)
            .chain(running.ap_threads.iter())
            .collect::<Vec<_>>();
        pause_vcpu_group(&targets)
    } else {
        return Ok(false);
    };
    resolve_vcpu_pause(vm, result)
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn resolve_vcpu_pause(
    vm: &mut VmInstance,
    result: std::result::Result<(), (VmmError, bool)>,
) -> Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err((error, rollback_confirmed)) => {
            if !rollback_confirmed {
                stop_after_uncertain_pause(vm);
            }
            Err(error)
        }
    }
}

/// Park or release every host I/O thread that can mutate guest memory without
/// running on a vCPU. The pause methods synchronously acknowledge, so once this
/// returns with `paused = true`, device state and RAM are stable as long as the
/// vCPUs are also paused.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn set_running_io_paused(running: &RunningVm, paused: bool) -> Result<()> {
    if paused {
        for io_loop in &running.blk_io_loops {
            if let Err(error) = io_loop.pause() {
                let rollback = resume_running_io_workers(running).err();
                return Err(VmmError::IoQuiescence {
                    message: match rollback.as_ref() {
                        Some(rollback) => format!(
                            "quiesce block I/O worker: {error}; rollback failed: {rollback}"
                        ),
                        None => format!("quiesce block I/O worker: {error}"),
                    },
                    vcpus_may_resume: rollback.is_none(),
                    // The block worker stays healthy when it misses the
                    // budget (a slow backing request is still in flight);
                    // network and vsock workers are failed instead.
                    retryable: rollback.is_none() && error.kind() == std::io::ErrorKind::TimedOut,
                });
            }
        }
        for io_loop in &running.net_io_loops {
            if let Err(error) = io_loop.pause() {
                let rollback = resume_running_io_workers(running).err();
                return Err(VmmError::IoQuiescence {
                    message: match rollback.as_ref() {
                        Some(rollback) => format!(
                            "quiesce network I/O worker: {error}; rollback failed: {rollback}"
                        ),
                        None => format!("quiesce network I/O worker: {error}"),
                    },
                    vcpus_may_resume: rollback.is_none(),
                    retryable: false,
                });
            }
        }
        if let Some(pump) = running.vsock_pump.as_ref() {
            if let Err(error) = pump.pause() {
                let rollback = resume_running_io_workers(running).err();
                return Err(VmmError::IoQuiescence {
                    message: match rollback.as_ref() {
                        Some(rollback) => {
                            format!("quiesce vsock worker: {error}; rollback failed: {rollback}")
                        }
                        None => format!("quiesce vsock worker: {error}"),
                    },
                    vcpus_may_resume: rollback.is_none(),
                    retryable: false,
                });
            }
        }
    } else {
        resume_running_io_workers(running)?;
    }
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn resume_running_io_workers(running: &RunningVm) -> Result<()> {
    let mut failures = Vec::new();
    for io_loop in &running.blk_io_loops {
        if let Err(error) = io_loop.resume() {
            failures.push(format!("block I/O worker: {error}"));
        }
    }
    for io_loop in &running.net_io_loops {
        if let Err(error) = io_loop.resume() {
            failures.push(format!("network I/O worker: {error}"));
        }
    }
    if let Some(pump) = running.vsock_pump.as_ref() {
        if let Err(error) = pump.resume() {
            failures.push(format!("vsock worker: {error}"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(VmmError::IoQuiescence {
            message: format!("resume I/O workers: {}", failures.join("; ")),
            vcpus_may_resume: false,
            retryable: false,
        })
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn pause_running_io(vm: &VmInstance) -> Result<bool> {
    let Some(running) = vm.running.as_ref() else {
        return Ok(false);
    };
    set_running_io_paused(running, true)?;
    Ok(true)
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn resume_running_io(vm: &VmInstance) -> Result<()> {
    if let Some(running) = vm.running.as_ref() {
        set_running_io_paused(running, false)?;
    }
    Ok(())
}

/// Resume a Paused or Suspended VM: I/O workers first, then vCPUs. If the
/// I/O workers cannot be released, the vCPUs stay paused and so does the VM.
/// If the vCPUs were released but not all confirmed, the VM is stopped (see
/// [`resolve_vcpu_resume`]).
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn resume_paused_vm(vm: &mut VmInstance) -> Result<()> {
    resume_running_io(vm)?;
    resume_running_vcpus_or_stop(vm)?;
    vm.state = VmState::Running;
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn resume_running_vcpus(vm: &VmInstance) -> Result<()> {
    if let Some(r) = vm.running.as_ref() {
        let vcpu_threads = std::iter::once(&r.vcpu_thread)
            .chain(r.ap_threads.iter())
            .collect::<Vec<_>>();
        resume_vcpu_group(&vcpu_threads)?;
    }
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn resume_running_vcpus_or_stop(vm: &mut VmInstance) -> Result<()> {
    let result = resume_running_vcpus(vm);
    resolve_vcpu_resume(vm, result)
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn capture_live_state(vm: &mut VmInstance) -> Result<()> {
    let Some(running) = vm.running.as_ref() else {
        return Ok(());
    };
    let existing = vm
        .state_blob
        .as_deref()
        .ok_or_else(|| VmmError::Snapshot("running VM is missing its base state blob".into()))?;
    vm.state_blob = Some(capture_live_state_blob(running, existing)?);
    Ok(())
}

/// Fold the vCPU registers and device state captured during the current pause
/// into `existing`, returning the updated state blob.
///
/// Call this with every vCPU paused: the returned blob is only coherent with a
/// memory image taken during the same pause. Every runtime component is
/// required: publishing an incomplete live snapshot only defers the failure to
/// restore time and risks treating partial runtime state as a memory-only VM.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn capture_live_state_blob(running: &RunningVm, existing: &[u8]) -> Result<Vec<u8>> {
    let captured = running
        .vcpu_thread
        .captured_state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| VmmError::Snapshot("live snapshot is missing BSP vCPU state".into()))?;
    let ap_captured: Vec<Vec<u8>> = running
        .ap_threads
        .iter()
        .enumerate()
        .map(|(index, ap)| {
            ap.captured_state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .ok_or_else(|| {
                    VmmError::Snapshot(format!(
                        "live snapshot is missing AP vCPU {} state",
                        index + 1
                    ))
                })
        })
        .collect::<Result<_>>()?;
    let vm_state = running
        .kvm_vm
        .capture_vm_state()
        .map_err(|error| VmmError::Snapshot(format!("capture in-kernel VM state: {error}")))?;
    let vm_state = postcard::to_allocvec(&vm_state)
        .map_err(|error| VmmError::Snapshot(format!("serialize in-kernel VM state: {error}")))?;
    let serial_state = vmm_devices::persist::Persist::save(&*running.vcpu_thread.serial);
    let serial_runtime = running.vcpu_thread.serial.runtime_state();
    let virtio_blk = capture_virtio_blk_states(&running.blk_devices)?;
    let virtio_net = capture_virtio_net_states(&running.net_devices)?;
    let balloon = running
        .balloon_device
        .as_ref()
        .map(|device| vmm_devices::persist::Persist::save(&**device))
        .ok_or_else(|| VmmError::Snapshot("live snapshot is missing virtio-balloon".into()))?;
    let vsock_pump = running
        .vsock_pump
        .as_ref()
        .ok_or_else(|| VmmError::Snapshot("live snapshot is missing virtio-vsock".into()))?;
    let vsock_state = vmm_devices::persist::Persist::try_save(&*vsock_pump.device)
        .map_err(|error| VmmError::Snapshot(format!("capture virtio-vsock state: {error}")))?;

    let (mut b, _previous_balloon, compatibility) =
        decode_state_blob(existing).ok_or_else(|| {
            VmmError::Snapshot("running VM base state blob is malformed or unsupported".into())
        })?;
    if let Some(compatibility) = compatibility {
        compatibility.validate()?;
    }
    b.vcpu_full = Some(captured);
    b.vcpu_full_aps = ap_captured;
    b.vm_full = Some(vm_state);
    b.serial = serial_state;
    b.serial_runtime = Some(serial_runtime);
    b.virtio_mem = running
        .memory_device
        .as_ref()
        .map(|device| vmm_devices::persist::Persist::save(&**device));
    b.virtio_blk = virtio_blk;
    b.virtio_net = virtio_net;
    b.vsock = Some(vsock_state);
    b.rng = running
        .rng_device
        .as_ref()
        .map(|device| vmm_devices::persist::Persist::save(&**device));
    encode_state_blob(&b, Some(&balloon))
        .map_err(|error| VmmError::Snapshot(format!("serialize live device state: {error}")))
}

/// Opt-in suspend timing line for the performance gate: which memory path
/// suspend took, whether the page-cache drop was applied, and phase times.
/// `marks` are: closure start, image write start, image written and persisted
/// (write + first sync + rename), cloned fd synced again, guest RAM remapped
/// (or UFFD armed). Logged after the cache drop.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn log_suspend_diag(mem: &str, mem_len: u64, fadvise_ok: bool, marks: [std::time::Instant; 5]) {
    let target = vmm_devices::virtio::vsock_io_loop::PERF_DIAG_TARGET;
    if !log::log_enabled!(target: target, log::Level::Debug) {
        return;
    }
    let us = |from: std::time::Instant, to: std::time::Instant| {
        to.saturating_duration_since(from).as_micros()
    };
    let now = std::time::Instant::now();
    log::debug!(
        target: target,
        "perfdiag suspend mem={mem} mem_bytes={mem_len} fadvise_ok={fadvise_ok} capture_us={} \
         write_persist_us={} resync_us={} remap_us={} fadvise_us={}",
        us(marks[0], marks[1]),
        us(marks[1], marks[2]),
        us(marks[2], marks[3]),
        us(marks[3], marks[4]),
        us(marks[4], now),
    );
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn suspend_vm_in_place(vm: &mut VmInstance) -> Result<()> {
    if vm.state == VmState::Suspended {
        return Ok(());
    }

    let state_before = vm.state;
    let paused_here = if state_before == VmState::Running {
        pause_running_vcpus(vm)?
    } else {
        false
    };
    // pause() already parked I/O for a Paused VM. Preserve that state if
    // suspend fails; only a Running VM is newly quiesced here.
    let io_paused_here = if state_before == VmState::Running {
        match pause_running_io(vm) {
            Ok(paused) => paused,
            Err(error) => {
                if !error.vcpus_may_resume_after_io_error() {
                    vm.state = VmState::Paused;
                    return Err(error);
                }
                let resume = if paused_here {
                    resume_running_vcpus_or_stop(vm)
                } else {
                    Ok(())
                };
                return Err(match resume {
                    Ok(()) => error,
                    Err(resume) => VmmError::Device(format!(
                        "{error}; failed to resume vCPUs after I/O quiescence failure: {resume}"
                    )),
                });
            }
        }
    } else {
        false
    };
    vm.state = VmState::Paused;
    let result = (|| -> Result<()> {
        // Opt-in diagnostics only (see `log_suspend_diag`); no decision reads these.
        let diag_start = std::time::Instant::now();
        capture_live_state(vm)?;

        let guest_mem = vm
            .guest_mem
            .as_ref()
            .ok_or_else(|| VmmError::Memory("no guest memory to suspend".into()))?;
        let mem_ptr = guest_mem.as_ptr() as *mut u8;
        let mem_len: usize = guest_mem
            .size_bytes
            .try_into()
            .map_err(|_| VmmError::Memory("guest memory too large".into()))?;
        let host_dirty = guest_mem.host_dirty_tracker();
        let state_blob = vm.state_blob.clone().unwrap_or_default();
        let state_len = u64::try_from(state_blob.len())
            .ok()
            .and_then(page_aligned_state_len)
            .ok_or_else(|| VmmError::Snapshot("state blob too large".into()))?;
        let mem_len_u64 = u64::try_from(mem_len)
            .map_err(|_| VmmError::Snapshot("memory image too large".into()))?;
        let layout = full_snapshot_layout_for_lengths(state_len, mem_len_u64)
            .ok_or_else(|| VmmError::Snapshot("suspend file layout overflow".into()))?;
        let path = unique_suspend_snapshot_path()?;
        let target_path = PathBuf::from(&path);
        let mut owned_snapshot = staged_owned_output(&target_path)?;

        let mem_slice = {
            // SAFETY: guest_mem owns this mmap for the lifetime of `vm`; the vCPUs are
            // paused, and this read also resolves any older lazy-restore faults before
            // we unregister the previous UFFD below.
            unsafe { std::slice::from_raw_parts(mem_ptr.cast_const(), mem_len) }
        };
        // No populated-page hint: reading every page here is what resolves
        // outstanding lazy-restore faults (see above).
        let diag_write_start = std::time::Instant::now();
        if let Err(e) = write_scratch_snapshot_file(
            &owned_snapshot,
            &state_blob,
            mem_slice,
            None,
            false,
            &mut crate::live_snapshot::write_back_in_steps(owned_snapshot.file()),
        ) {
            remove_owned_scratch_file(&owned_snapshot);
            return Err(e);
        }
        if let Err(error) = persist_owned_output(&mut owned_snapshot, &target_path) {
            remove_owned_scratch_file(&owned_snapshot);
            return Err(error);
        }
        let diag_written = std::time::Instant::now();

        let file = match owned_snapshot.file().try_clone() {
            Ok(file) => file,
            Err(e) => {
                remove_owned_scratch_file(&owned_snapshot);
                return Err(VmmError::Snapshot(format!("open {path}: {e}")));
            }
        };
        if let Err(e) = file.sync_all() {
            remove_owned_scratch_file(&owned_snapshot);
            return Err(VmmError::Snapshot(format!("sync {path}: {e}")));
        }
        let diag_synced = std::time::Instant::now();

        // The previous lazy restore (from restore or an older suspend) must stay
        // active until the full memory image has been copied above. Drop it only now
        // so the same range can be registered on the suspend image.
        vm.lazy_restore = None;

        // Swap guest RAM for a private mapping of the image just written. That
        // releases every resident page at once, and resume faults pages back
        // from the page cache in the kernel with no userspace fault handler.
        match guest_mem.map_file_private(&file, layout.mem_offset) {
            Ok(()) => {
                guest_mem.clear_lazy_page_discard();
                let diag_mapped = std::time::Instant::now();
                let fadvise_ok = drop_file_cache(&file, layout.mem_offset, layout.mem_len);
                log_suspend_diag(
                    "mapped",
                    layout.mem_len,
                    fadvise_ok,
                    [
                        diag_start,
                        diag_write_start,
                        diag_written,
                        diag_synced,
                        diag_mapped,
                    ],
                );
                vm.transient_files.set_suspend_snapshot(owned_snapshot);
                vm.state = VmState::Suspended;
                log::info!(
                    "VM: suspend image mapped at {path} ({} bytes guest RAM released)",
                    layout.mem_len
                );
                return Ok(());
            }
            Err(error) => {
                log::warn!("suspend: mapping the image failed ({error}); using UFFD");
            }
        }

        let lazy_restore = match vmm_memory_backend::start_lazy_restore_in_place(
            mem_ptr,
            mem_len,
            &file,
            layout.mem_offset,
            layout.mem_len,
            Some(host_dirty),
        ) {
            Ok(lazy_restore) => lazy_restore,
            Err(e) => {
                remove_owned_scratch_file(&owned_snapshot);
                return Err(VmmError::Snapshot(format!("UFFD suspend restore: {e}")));
            }
        };
        guest_mem.set_lazy_page_discard(lazy_restore.page_discard());

        if let Err(e) = vmm_memory_backend::madvise_dontneed(mem_ptr, mem_len) {
            drop(lazy_restore);
            remove_owned_scratch_file(&owned_snapshot);
            return Err(VmmError::Snapshot(format!("release guest RAM: {e}")));
        }
        let diag_mapped = std::time::Instant::now();
        let fadvise_ok = drop_file_cache(&file, layout.mem_offset, layout.mem_len);
        log_suspend_diag(
            "uffd",
            layout.mem_len,
            fadvise_ok,
            [
                diag_start,
                diag_write_start,
                diag_written,
                diag_synced,
                diag_mapped,
            ],
        );
        vm.transient_files.set_suspend_snapshot(owned_snapshot);
        vm.lazy_restore = Some(lazy_restore);
        vm.state = VmState::Suspended;

        log::info!(
            "VM: suspend image armed at {path} ({} bytes guest RAM released)",
            layout.mem_len
        );
        Ok(())
    })();

    if let Err(error) = result {
        let io_resume_result = if io_paused_here {
            resume_running_io(vm)
        } else {
            Ok(())
        };
        let resume_result = match io_resume_result {
            Ok(()) if paused_here && state_before == VmState::Running => {
                resume_running_vcpus_or_stop(vm)
            }
            Ok(()) => Ok(()),
            Err(error) => Err(error),
        };
        return match resume_result {
            Ok(()) => {
                vm.state = state_before;
                Err(error)
            }
            Err(resume) => {
                // An unconfirmed vCPU resume has already stopped the VM. An
                // I/O release failure leaves every vCPU held at this pause.
                if vm.state != VmState::Stopped {
                    vm.state = VmState::Paused;
                }
                Err(VmmError::Snapshot(format!(
                    "{error}; failed to restore running state after suspend failure: {resume}"
                )))
            }
        };
    }
    Ok(())
}

fn runtime_namespace_name() -> String {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions.
        format!(".vmm-runtime-{}", unsafe { libc::geteuid() })
    }
    #[cfg(not(unix))]
    {
        ".vmm-runtime".into()
    }
}

/// Ownership and type of one runtime path component, as `lstat` reports it.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
struct RuntimePathMeta {
    uid: u32,
    mode: u32,
    is_dir: bool,
    is_symlink: bool,
}

#[cfg(unix)]
fn runtime_path_meta(path: &Path, what: &str) -> Result<RuntimePathMeta> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|error| VmmError::Snapshot(format!("stat {what} {}: {error}", path.display())))?;
    Ok(RuntimePathMeta {
        uid: meta.uid(),
        mode: meta.mode(),
        is_dir: meta.is_dir(),
        is_symlink: meta.file_type().is_symlink(),
    })
}

/// The namespace and per-process directories must be real directories owned
/// by `euid` with mode exactly 0700.
#[cfg(unix)]
fn runtime_directory_is_private(meta: RuntimePathMeta, euid: u32) -> bool {
    meta.is_dir && !meta.is_symlink && meta.uid == euid && meta.mode & 0o777 == 0o700
}

/// Whether an ancestor of the runtime base may hold our private directories:
/// owned by root or `euid`, and not group/world writable unless root-owned
/// sticky. See `first_untrusted_runtime_ancestor` for the one exception,
/// the root of a jail this process entered.
#[cfg(unix)]
fn runtime_ancestor_is_trusted(meta: RuntimePathMeta, euid: u32, allow_symlinks: bool) -> bool {
    let trusted_owner = meta.uid == 0 || meta.uid == euid;
    // Symlink permissions have no meaning. Trusted selectors such as macOS
    // /var are allowed, but their containing directories are checked too.
    let trusted_symlink = allow_symlinks && meta.is_symlink && trusted_owner;
    // Root-owned sticky directories protect our user-owned child against
    // other users' rename/removal, including after these checks.
    let root_sticky = meta.uid == 0 && meta.mode & 0o1000 != 0;
    trusted_symlink || (meta.is_dir && trusted_owner && (meta.mode & 0o022 == 0 || root_sticky))
}

#[cfg(unix)]
fn verify_private_runtime_directory(path: &Path) -> Result<()> {
    let meta = runtime_path_meta(path, "runtime directory")?;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    if !runtime_directory_is_private(meta, uid) {
        return Err(VmmError::Snapshot(format!(
            "runtime directory is not private and owned by this user: {}",
            path.display()
        )));
    }
    Ok(())
}

/// The root of a jail this process entered (`vmm serve --jail`): a real
/// directory that is not group/world writable, whoever owns it.
///
/// The privileged launcher chose and prepared that directory before starting
/// us, so its owner is already trusted with everything in the jail (it made
/// `/dev/kvm`, `/tmp` and the disks there). InstaVM leaves it owned by its
/// service user (uid 800), which is neither root nor the jail uid. Requiring
/// it not to be group/world writable still keeps the jail uid and everyone
/// else from replacing `/tmp` under us.
#[cfg(unix)]
fn jail_root_is_trusted(meta: RuntimePathMeta) -> bool {
    meta.is_dir && !meta.is_symlink && meta.mode & 0o022 == 0
}

/// Checks `base` and each of its ancestors with `meta_of`; returns the first
/// one that is not trusted. With `in_jail`, `/` is the jail root and may be
/// owned by anyone (`jail_root_is_trusted`); every other component keeps the
/// strict `runtime_ancestor_is_trusted` rule.
#[cfg(unix)]
fn first_untrusted_runtime_ancestor(
    base: &Path,
    euid: u32,
    allow_symlinks: bool,
    in_jail: bool,
    mut meta_of: impl FnMut(&Path) -> Result<RuntimePathMeta>,
) -> Result<Option<&Path>> {
    for ancestor in base.ancestors() {
        let meta = meta_of(ancestor)?;
        let jail_root = in_jail && ancestor == Path::new("/") && jail_root_is_trusted(meta);
        if !jail_root && !runtime_ancestor_is_trusted(meta, euid, allow_symlinks) {
            return Ok(Some(ancestor));
        }
    }
    Ok(None)
}

#[cfg(unix)]
fn verify_runtime_ancestors(base: &Path, allow_symlinks: bool) -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let untrusted = first_untrusted_runtime_ancestor(
        base,
        uid,
        allow_symlinks,
        vmm_jailer::entered_jail(),
        |ancestor| runtime_path_meta(ancestor, "runtime ancestor"),
    )?;
    if let Some(ancestor) = untrusted {
        return Err(VmmError::Snapshot(format!(
            "untrusted runtime ancestor: {} (expected root or effective uid {uid} as owner; group- or world-writable directories require root ownership and the sticky bit)",
            ancestor.display()
        )));
    }
    Ok(())
}

fn private_runtime_dir_in(base: &Path, pid: u32) -> Result<PathBuf> {
    let base = if base.is_absolute() {
        base.to_path_buf()
    } else {
        std::env::current_dir()?.join(base)
    };
    // Validate selectors before canonicalization: resolving first could bless
    // an attacker-controlled symlink through an otherwise unsafe directory.
    #[cfg(unix)]
    verify_runtime_ancestors(&base, true)?;
    // Return a canonical path so TMPDIR symlinks cannot redirect later uses.
    let base = std::fs::canonicalize(&base).map_err(|error| {
        VmmError::Snapshot(format!("resolve runtime base {}: {error}", base.display()))
    })?;
    #[cfg(unix)]
    verify_runtime_ancestors(&base, false)?;
    let namespace = base.join(runtime_namespace_name());
    let dir = namespace.join(format!("vmm-{pid}"));
    for path in [&namespace, &dir] {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(VmmError::Snapshot(format!(
                    "create runtime directory {}: {error}",
                    path.display()
                )))
            }
        }
        #[cfg(unix)]
        verify_private_runtime_directory(path)?;
    }
    Ok(dir)
}

/// This process's private runtime directory,
/// `<temp dir>/.vmm-runtime-<euid>/vmm-<pid>` (mode 0700).
///
/// The temp dir (`TMPDIR`, else `/tmp`, as seen after any chroot) must already
/// exist: it is never created, and it and each of its ancestors must be owned
/// by root or this user and not group/world writable unless root-owned sticky.
/// In a jail this process entered, the jail's `/` may have any owner but must
/// still not be group/world writable (InstaVM's is its service user's, 0755).
pub(crate) fn private_runtime_dir() -> Result<PathBuf> {
    private_runtime_dir_in(&std::env::temp_dir(), std::process::id())
}

#[cfg(test)]
fn cleanup_private_runtime_dir() {
    // Unit tests create and drop independent VM instances concurrently inside
    // one process. They intentionally share the per-process runtime directory,
    // so one test must not remove it while another is staging an artifact.
    // Individual test artifacts retain their own exact cleanup guards.
}

#[cfg(not(test))]
fn cleanup_private_runtime_dir() {
    use std::io::ErrorKind;

    let dir = std::env::temp_dir()
        .join(runtime_namespace_name())
        .join(format!("vmm-{}", std::process::id()));
    #[cfg(unix)]
    if verify_private_runtime_directory(dir.parent().expect("runtime namespace")).is_err()
        || verify_private_runtime_directory(&dir).is_err()
    {
        return;
    }
    let metadata = match std::fs::symlink_metadata(&dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return,
        Err(error) => {
            log::warn!("stat private runtime dir {}: {error}", dir.display());
            return;
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        log::warn!(
            "refusing to remove replaced private runtime dir: {}",
            dir.display()
        );
        return;
    }
    if let Err(error) = std::fs::remove_dir(&dir) {
        if !matches!(
            error.kind(),
            ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty
        ) {
            log::warn!("remove private runtime dir {}: {error}", dir.display());
        }
    }
}

#[cfg(all(
    feature = "test-failpoints",
    target_arch = "x86_64",
    target_os = "linux",
    feature = "boot"
))]
fn inject_live_snapshot_controller_failure(phase: &str) -> Result<()> {
    if std::env::var_os("TARIT_TEST_LIVE_SNAPSHOT_FAIL_PHASE").as_deref()
        == Some(std::ffi::OsStr::new(phase))
    {
        return Err(VmmError::Snapshot(format!(
            "injected live snapshot failure at {phase}"
        )));
    }
    Ok(())
}

#[cfg(all(
    not(feature = "test-failpoints"),
    target_arch = "x86_64",
    target_os = "linux",
    feature = "boot"
))]
fn inject_live_snapshot_controller_failure(_phase: &str) -> Result<()> {
    Ok(())
}

/// Btrfs CoW turns the final residual's 4 KiB positioned updates into extent
/// splitting and can stretch guest downtime from milliseconds to minutes.
/// Mark the still-empty private stage NOCOW; Btrfs continues to permit the
/// aligned FICLONERANGE used when the finished image is published.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn prepare_live_snapshot_stage(file: &std::fs::File) -> Result<()> {
    use std::os::fd::AsRawFd;

    const BTRFS_SUPER_MAGIC: libc::c_long = 0x9123_683E_u32 as libc::c_long;
    const FS_IOC_GETFLAGS: libc::Ioctl = 0x8008_6601_u32 as libc::Ioctl;
    const FS_IOC_SETFLAGS: libc::Ioctl = 0x4008_6602;
    const FS_NOCOW_FL: libc::c_long = 0x0080_0000;

    // SAFETY: statfs only writes the provided initialized structure and the
    // descriptor remains live for the duration of the call.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut fs) } != 0 {
        return Err(VmmError::Snapshot(format!(
            "inspect live snapshot staging filesystem: {}",
            std::io::Error::last_os_error()
        )));
    }
    if fs.f_type as u64 != BTRFS_SUPER_MAGIC as u64 {
        return Ok(());
    }

    let mut flags: libc::c_long = 0;
    // SAFETY: these filesystem ioctls read/write one machine-word flag value;
    // the file is private, empty, and remains open throughout both calls.
    if unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_GETFLAGS, &mut flags) } != 0 {
        return Err(VmmError::Snapshot(format!(
            "read Btrfs live snapshot staging flags: {}",
            std::io::Error::last_os_error()
        )));
    }
    flags |= FS_NOCOW_FL;
    if unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_SETFLAGS, &flags) } != 0 {
        return Err(VmmError::Snapshot(format!(
            "enable NOCOW for Btrfs live snapshot staging: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn unique_scratch_snapshot_path(prefix: &str) -> Result<PathBuf> {
    unique_runtime_file_path(prefix, "snap")
}

pub(crate) fn unique_runtime_file_path(prefix: &str, suffix: &str) -> Result<PathBuf> {
    static SCRATCH_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SCRATCH_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(private_runtime_dir()?.join(format!(
        "{prefix}-{}-{ts}-{seq}.{suffix}",
        std::process::id()
    )))
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn unique_runtime_socket_path() -> Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;

    // sockaddr_un::sun_path is 108 bytes on Linux. Keep the per-process name
    // compact: timestamp-heavy scratch names can cross that limit when TMPDIR
    // is nested under a test, jail, or container runtime directory.
    const SUN_PATH_BYTES: usize = 108;
    static SOCKET_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SOCKET_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = private_runtime_dir()?.join(format!("vs-{seq:x}.sock"));
    if path.as_os_str().as_bytes().len() >= SUN_PATH_BYTES {
        return Err(VmmError::Device(format!(
            "runtime Unix socket path is too long ({} bytes, maximum 107): {}",
            path.as_os_str().as_bytes().len(),
            path.display()
        )));
    }
    Ok(path)
}

fn staged_output_path(target: &Path) -> Result<PathBuf> {
    let file_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| VmmError::Snapshot(format!("invalid output path: {}", target.display())))?;
    let suffix = format!(
        "{file_name}.stage-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    );
    let parent = target.parent().ok_or_else(|| {
        VmmError::Snapshot(format!(
            "output path has no parent directory: {}",
            target.display()
        ))
    })?;
    Ok(parent.join(format!(".{suffix}")))
}

fn staged_owned_output(target: &Path) -> Result<OwnedScratchFile> {
    let stage = staged_output_path(target)?;
    OwnedScratchFile::create_new(stage).map_err(|error| {
        VmmError::Snapshot(format!(
            "create staged output for {}: {error}",
            target.display()
        ))
    })
}

/// Publish VMM-private scratch that is removed when this process exits. It
/// skips every fsync: after a host crash the VM it belongs to is gone too.
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn publish_volatile_output(owned: &mut OwnedScratchFile, target: &Path) -> Result<()> {
    owned.rename_to_volatile(target).map_err(|error| {
        VmmError::Snapshot(format!(
            "publish scratch output {}: {error}",
            target.display()
        ))
    })
}

fn persist_owned_output(owned: &mut OwnedScratchFile, target: &Path) -> Result<()> {
    owned.file().sync_all().map_err(|error| {
        VmmError::Snapshot(format!(
            "sync staged output for {}: {error}",
            target.display()
        ))
    })?;
    owned.rename_to(target).map_err(|error| {
        VmmError::Snapshot(format!(
            "publish staged output {}: {error}",
            target.display()
        ))
    })
}

/// Capture the writable disk upper inside a live snapshot's final stop.
///
/// This path deliberately requires FICLONE. Falling back to an extent or dense
/// copy while vCPUs are paused would make blackout proportional to disk dirtied
/// bytes and defeat the live-fork latency contract.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn capture_live_overlay(source: &Path) -> Result<OwnedScratchFile> {
    capture_overlay(source, true)
}

/// Capture the writable disk upper while the VM is paused for a regular full
/// or diff snapshot, so the snapshot carries the disk state that matches its
/// memory. Reflinks when the filesystem supports it, otherwise copies only the
/// overlay's allocated extents, which costs the bytes the guest has written.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn capture_snapshot_overlay(source: &Path) -> Result<OwnedScratchFile> {
    let captured = capture_overlay(source, false)?;
    mark_disk_template(&captured);
    Ok(captured)
}

/// How a writable volume was captured by a disk-capturing snapshot.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
enum CapturedDisk {
    /// Copy of the volume's CoW upper; the lower image is unchanged.
    Overlay(String),
    /// Copy of a disk the guest wrote directly; it becomes the lower image.
    Disk(String),
}

/// Capture a disk the guest writes directly (no CoW upper) while the VM is
/// paused. The source is not VMM-owned, so it is only opened read-only. The
/// copy goes beside it when that directory is private (so a reflink can
/// apply), otherwise into the VMM's private runtime directory.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn capture_snapshot_disk(source: &Path) -> Result<OwnedScratchFile> {
    use std::os::unix::fs::MetadataExt;

    let private_parent = source
        .parent()
        .and_then(|dir| std::fs::metadata(dir).ok())
        .is_some_and(|meta| meta.uid() == nix_uid() && meta.mode() & 0o077 == 0);
    let dir = match source.parent() {
        Some(parent) if private_parent => parent.to_path_buf(),
        _ => private_runtime_dir()?,
    };
    let target = crate::gc::owned_overlay_path(&dir, 0);
    let mut captured = staged_owned_output(&target)?;
    let copied = (|| -> std::io::Result<()> {
        let mut source_file = std::fs::File::open(source)?;
        let mut target_file = captured.file().try_clone()?;
        copy_restore_overlay(&mut source_file, &mut target_file)
    })();
    if let Err(error) = copied {
        remove_owned_scratch_file(&captured);
        return Err(VmmError::Snapshot(format!(
            "capture disk {}: {error}",
            source.display()
        )));
    }
    if let Err(error) = persist_owned_output(&mut captured, &target) {
        remove_owned_scratch_file(&captured);
        return Err(error);
    }
    mark_disk_template(&captured);
    Ok(captured)
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn nix_uid() -> u32 {
    // SAFETY: getuid has no preconditions.
    unsafe { libc::getuid() }
}

/// Mark a captured disk as a template that restores must never write.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn mark_disk_template(captured: &OwnedScratchFile) {
    use std::os::fd::AsRawFd;

    // SAFETY: valid fd, NUL-terminated name, and a one-byte readable value.
    let marked = unsafe {
        libc::fsetxattr(
            captured.file().as_raw_fd(),
            DISK_TEMPLATE_XATTR.as_ptr(),
            b"1".as_ptr().cast(),
            1,
            0,
        )
    };
    if marked != 0 {
        log::warn!(
            "snapshot: cannot mark captured disk {} as a template: {}; \
             restores must pass an explicit overlay target",
            captured.path().display(),
            std::io::Error::last_os_error()
        );
    }
}

/// xattr on a disk overlay captured by a snapshot. Such an overlay is the
/// disk half of the snapshot and must never be written by a restored VM.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const DISK_TEMPLATE_XATTR: &std::ffi::CStr = c"user.tarit.disk-template";

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn is_disk_template(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;

    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut value = [0u8; 4];
    // SAFETY: NUL-terminated path and name, writable buffer of stated length.
    let n = unsafe {
        libc::getxattr(
            path.as_ptr(),
            DISK_TEMPLATE_XATTR.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    n == 1 && value[0] == b'1'
}

/// A snapshot and its captured disks may be moved together. When a recorded
/// disk or overlay path no longer exists but a file of the same name sits
/// beside the snapshot, use that one.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn relocate_moved_snapshot_disks(config: &mut VmConfig, snapshot_path: &str) {
    let Some(dir) = Path::new(snapshot_path).parent() else {
        return;
    };
    let beside = |recorded: &str| -> Option<String> {
        let recorded = Path::new(recorded);
        if recorded.exists() {
            return None;
        }
        let sibling = dir.join(recorded.file_name()?);
        sibling.is_file().then(|| {
            log::info!("restore: using {} beside the snapshot", sibling.display());
            sibling.to_string_lossy().into_owned()
        })
    };
    for volume in &mut config.volumes {
        if let Some(moved) = volume.overlay.as_deref().and_then(beside) {
            volume.overlay = Some(moved);
        }
        if volume.inherited_fd.is_none() {
            if let Some(moved) = beside(&volume.path) {
                volume.path = moved;
            }
        }
    }
}

/// Give every volume that would otherwise write a captured template its own
/// private upper in the VMM's runtime directory (removed when the VM stops):
/// a template overlay is copied, and a template disk gets an empty overlay
/// over it as the read-only lower. Templates therefore never change, and any
/// number of VMs can be restored or forked from one snapshot at once.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn privatize_template_volumes(config: &mut VmConfig) -> Result<Vec<OwnedScratchFile>> {
    let mut created: Vec<OwnedScratchFile> = Vec::new();
    let result = (|| -> Result<()> {
        for (index, volume) in config.volumes.iter_mut().enumerate() {
            let template_upper = volume
                .overlay
                .as_deref()
                .filter(|upper| is_disk_template(Path::new(upper)))
                .map(PathBuf::from);
            let template_disk = volume.overlay.is_none()
                && !volume.read_only
                && volume.inherited_fd.is_none()
                && is_disk_template(Path::new(&volume.path));
            if template_upper.is_none() && !template_disk {
                continue;
            }
            // The private upper lives in this VMM's runtime directory and is
            // removed on exit, so it is published without fsyncs.
            let target = crate::gc::owned_overlay_path(&private_runtime_dir()?, index);
            let owned = match template_upper {
                Some(upper) => seed_overlay(&upper, &target, false)?,
                None => {
                    let mut owned = staged_owned_output(&target)?;
                    let initialized =
                        owned
                            .file()
                            .try_clone()
                            .map_err(Into::into)
                            .and_then(|mut file| {
                                vmm_devices::virtio::blk_backend::init_volatile_cow_overlay(
                                    &mut file,
                                    Path::new(&volume.path),
                                )
                            });
                    if let Err(error) = initialized {
                        remove_owned_scratch_file(&owned);
                        return Err(VmmError::Device(format!(
                            "initialize private overlay for {}: {error}",
                            volume.path
                        )));
                    }
                    publish_volatile_output(&mut owned, &target)?;
                    owned
                }
            };
            volume.overlay = Some(target.to_string_lossy().into_owned());
            created.push(owned);
        }
        Ok(())
    })();
    if let Err(error) = result {
        for file in &created {
            remove_owned_scratch_file(file);
        }
        return Err(error);
    }
    Ok(created)
}

/// Return `blob` with each captured volume pointing at its capture, keeping
/// every other field and trailer.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn with_snapshot_volumes(blob: &[u8], rewrites: &[(usize, CapturedDisk)]) -> Result<Vec<u8>> {
    let (mut decoded, balloon, _) = decode_state_blob(blob)
        .ok_or_else(|| VmmError::Snapshot("decode snapshot state for disk capture".into()))?;
    for (index, capture) in rewrites {
        let volume = decoded
            .volumes
            .get_mut(*index)
            .ok_or_else(|| VmmError::Snapshot(format!("snapshot state has no volume {index}")))?;
        match capture {
            CapturedDisk::Overlay(path) => volume.overlay = Some(path.clone()),
            CapturedDisk::Disk(path) => {
                volume.path = path.clone();
                volume.overlay = None;
            }
        }
    }
    encode_state_blob(&decoded, balloon.as_ref())
        .map_err(|error| VmmError::Snapshot(format!("encode snapshot state: {error}")))
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn capture_overlay(source: &Path, require_reflink: bool) -> Result<OwnedScratchFile> {
    let source_owned = OwnedScratchFile::adopt_private(source).map_err(|error| {
        VmmError::Snapshot(format!(
            "adopt live overlay {} for atomic snapshot: {error}",
            source.display()
        ))
    })?;
    source_owned.file().sync_all().map_err(|error| {
        VmmError::Snapshot(format!(
            "sync live overlay {} before atomic snapshot: {error}",
            source.display()
        ))
    })?;
    // Reflinks cannot cross filesystem boundaries. Place the VMM-owned scratch
    // beside the live upper so this remains O(1) even when TMPDIR is on the
    // host root filesystem and VM storage is on a dedicated CoW volume.
    let target = crate::gc::owned_overlay_path(
        source.parent().ok_or_else(|| {
            VmmError::Snapshot(format!(
                "live overlay has no parent directory: {}",
                source.display()
            ))
        })?,
        0,
    );
    let mut captured = staged_owned_output(&target)?;
    if let Err(error) = clone_file(source_owned.file(), captured.file()) {
        let copied = if require_reflink || !clone_is_unsupported(&error) {
            Err(error)
        } else {
            (|| -> std::io::Result<()> {
                let mut source_file = source_owned.file().try_clone()?;
                let mut target_file = captured.file().try_clone()?;
                copy_sparse_restore_overlay(&mut source_file, &mut target_file)
            })()
        };
        if let Err(error) = copied {
            remove_owned_scratch_file(&captured);
            return Err(if require_reflink {
                VmmError::ReflinkRequired(format!(
                    "atomic live disk snapshot requires reflink/FICLONE for {}: {error}",
                    source.display()
                ))
            } else {
                VmmError::Snapshot(format!(
                    "capture disk overlay {}: {error}",
                    source.display()
                ))
            });
        }
    }
    if let Err(error) = persist_owned_output(&mut captured, &target) {
        remove_owned_scratch_file(&captured);
        return Err(error);
    }
    Ok(captured)
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn unique_suspend_snapshot_path() -> Result<String> {
    Ok(unique_scratch_snapshot_path(".vmm-suspend")?
        .to_string_lossy()
        .into_owned())
}

/// Stored state length, including zero padding, that starts the RAM image of a
/// full snapshot on a page boundary. Page-aligned RAM can be mapped straight
/// into a restored guest and reflinked; readers already accept the padding.
fn page_aligned_state_len(state_len: u64) -> Option<u64> {
    const RAM_ALIGNMENT: u64 = 4096;
    let unaligned = FULL_SNAPSHOT_HEADER_LEN.checked_add(state_len)?;
    let aligned = unaligned.checked_add(RAM_ALIGNMENT - 1)? / RAM_ALIGNMENT * RAM_ALIGNMENT;
    Some(aligned - FULL_SNAPSHOT_HEADER_LEN)
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn full_snapshot_layout_for_lengths(state_len: u64, mem_len: u64) -> Option<FullSnapshotLayout> {
    let mem_offset = FULL_SNAPSHOT_HEADER_LEN.checked_add(state_len)?;
    mem_offset.checked_add(mem_len)?;
    Some(FullSnapshotLayout {
        state_offset: FULL_SNAPSHOT_HEADER_LEN,
        state_len,
        mem_offset,
        mem_len,
    })
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
/// The byte ranges of `file` below `len` that hold data, from
/// `SEEK_DATA`/`SEEK_HOLE`; everything else reads as zero. A filesystem that
/// does not report holes reports the whole file as data.
fn file_data_extents(file: &std::fs::File, len: u64) -> std::io::Result<Vec<(u64, u64)>> {
    use std::os::fd::AsRawFd;

    let fd = file.as_raw_fd();
    let mut extents = Vec::new();
    let mut at = 0u64;
    while at < len {
        let offset = libc::off_t::try_from(at)
            .map_err(|_| std::io::Error::other("file offset does not fit off_t"))?;
        // SAFETY: lseek on an open fd reads no memory.
        let data = unsafe { libc::lseek(fd, offset, libc::SEEK_DATA) };
        if data < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENXIO) {
                break; // only a hole remains
            }
            return Err(error);
        }
        // SAFETY: as above.
        let hole = unsafe { libc::lseek(fd, data, libc::SEEK_HOLE) };
        if hole < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let (start, end) = (data as u64, (hole as u64).min(len));
        if start >= len {
            break;
        }
        extents.push((start, end));
        at = end;
    }
    Ok(extents)
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
/// Whether `[at, at + len)` overlaps any of the sorted `extents`.
fn ranges_overlap(extents: &[(u64, u64)], at: u64, len: u64) -> bool {
    let end = at + len;
    let first = extents.partition_point(|&(_, extent_end)| extent_end <= at);
    extents
        .get(first)
        .is_some_and(|&(extent_start, _)| extent_start < end)
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
/// Returns whether the advice was applied; callers other than the opt-in
/// suspend diagnostic ignore it (failures are already logged here).
fn drop_file_cache(file: &std::fs::File, offset: u64, len: u64) -> bool {
    use std::os::fd::AsRawFd;

    let Ok(offset) = libc::off_t::try_from(offset) else {
        log::warn!("snapshot: cannot fadvise file cache; offset too large");
        return false;
    };
    let Ok(len) = libc::off_t::try_from(len) else {
        log::warn!("snapshot: cannot fadvise file cache; length too large");
        return false;
    };
    // SAFETY: `file.as_raw_fd()` is a valid open fd, and offset/len were checked
    // to fit `off_t`; posix_fadvise does not dereference Rust pointers.
    let rc =
        unsafe { libc::posix_fadvise(file.as_raw_fd(), offset, len, libc::POSIX_FADV_DONTNEED) };
    if rc != 0 {
        log::warn!(
            "snapshot: POSIX_FADV_DONTNEED failed: {}",
            std::io::Error::from_raw_os_error(rc)
        );
    }
    rc == 0
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn apply_restore_overlay(config: &mut VmConfig, overlay: Option<String>) -> Result<()> {
    let Some(overlay) = overlay else {
        return Ok(());
    };

    let Some(volume) = select_restore_overlay_volume(&mut config.volumes) else {
        return Err(VmmError::InvalidConfig(
            "restore overlay requested but snapshot has no volumes".into(),
        ));
    };

    // A snapshot records the golden VM's VolumeConfig. For a restored clone,
    // never reuse that saved upper layer: keep `path` as the immutable lower
    // image and install the per-restore sparse CoW overlay as the writable upper
    // layer. If the golden used a direct rw disk, open_cow still reopens `path`
    // read-only and redirects clone writes into this fresh overlay.
    volume.overlay = Some(overlay);
    Ok(())
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn apply_restore_network_override(
    config: &mut VmConfig,
    net_override: Option<Vec<crate::config::NetConfig>>,
) -> Result<()> {
    match net_override {
        None if !config.net.is_empty() => Err(VmmError::InvalidConfig(
            "networked snapshot restore requires an explicit net replacement".into(),
        )),
        None => Ok(()),
        Some(replacement) if replacement.len() != config.net.len() => {
            Err(VmmError::InvalidConfig(format!(
                "restore net replacement count {} does not match snapshot device count {}",
                replacement.len(),
                config.net.len()
            )))
        }
        Some(replacement) => {
            config.net = replacement;
            // Validate before any tap is opened. VmConfig validation also
            // rejects duplicate taps, MACs, IPs, and host port bindings.
            config.validate()?;
            Ok(())
        }
    }
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn apply_restore_volume_override(
    config: &mut VmConfig,
    volume_override: Option<Vec<crate::config::VolumeConfig>>,
) -> Result<()> {
    let saved_indices = config
        .volumes
        .iter()
        .enumerate()
        .filter_map(|(index, volume)| volume.inherited_fd.map(|_| index))
        .collect::<Vec<_>>();
    let Some(replacement) = volume_override else {
        return if saved_indices.is_empty() {
            Ok(())
        } else {
            Err(VmmError::InvalidConfig(
                "snapshot restore requires replacement descriptors for inherited volumes".into(),
            ))
        };
    };
    if replacement.len() != saved_indices.len() {
        return Err(VmmError::InvalidConfig(format!(
            "restore volume replacement count {} does not match inherited device count {}",
            replacement.len(),
            saved_indices.len()
        )));
    }
    for (index, replacement) in saved_indices.into_iter().zip(replacement) {
        let saved = &config.volumes[index];
        if replacement.inherited_fd.is_none()
            || replacement.overlay.is_some()
            || replacement.path != saved.path
            || replacement.read_only != saved.read_only
        {
            return Err(VmmError::InvalidConfig(format!(
                "restore volume replacement for device {index} changes immutable identity or lacks an inherited descriptor"
            )));
        }
        config.volumes[index] = replacement;
    }
    config.validate()?;
    Ok(())
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn restore_overlay_seed(
    config: &VmConfig,
    overlay: Option<&str>,
) -> Result<Option<(PathBuf, PathBuf)>> {
    let Some(target) = overlay else {
        return Ok(None);
    };
    let Some(index) = restore_overlay_volume_index(&config.volumes) else {
        return Err(VmmError::InvalidConfig(
            "restore overlay requested but snapshot has no volumes".into(),
        ));
    };
    let Some(source) = config.volumes[index].overlay.as_deref() else {
        return Ok(None);
    };
    if source == target {
        return Ok(None);
    }
    Ok(Some((PathBuf::from(source), PathBuf::from(target))))
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn prepare_restore_overlay(config: &VmConfig, target: &str) -> Result<OwnedOverlayGuard> {
    match OwnedScratchFile::adopt_private(target) {
        Ok(adopted) => {
            // A preseeded target is authoritative. Never reopen the overlay
            // serialized in the RAM image: the source VM may already be gone.
            // But adopting the golden overlay itself would share its writable
            // state with the clone and delete it on stop, so refuse aliases.
            reject_golden_overlay_target(config, target, &adopted)?;
            return Ok(OwnedOverlayGuard::from_created(vec![adopted]));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(VmmError::Snapshot(format!(
                "adopt private restore overlay {target}: {error}"
            )));
        }
    }

    let target_path = PathBuf::from(target);
    let owned = match restore_overlay_seed(config, Some(target))? {
        Some((source, target)) => seed_restore_overlay(&source, &target)?,
        None => {
            let mut owned = staged_owned_output(&target_path)?;
            persist_owned_output(&mut owned, &target_path)?;
            owned
        }
    };
    Ok(OwnedOverlayGuard::from_created(vec![owned]))
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn reject_golden_overlay_target(
    config: &VmConfig,
    target: &str,
    adopted: &OwnedScratchFile,
) -> Result<()> {
    let Some(source) = restore_overlay_volume_index(&config.volumes)
        .and_then(|index| config.volumes[index].overlay.as_deref())
    else {
        return Ok(());
    };
    // Path equality catches the direct case; inode identity catches aliased
    // spellings of the same file. A missing source cannot alias anything.
    let aliases_golden = source == target
        || match OwnedScratchFile::identity_for(Path::new(source)) {
            Ok(identity) => adopted.identity().is_some_and(|adopted| {
                adopted.device == identity.device && adopted.inode == identity.inode
            }),
            Err(_) => false,
        };
    if aliases_golden {
        return Err(VmmError::InvalidConfig(format!(
            "restore overlay must differ from golden overlay: {target}"
        )));
    }
    Ok(())
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn seed_restore_overlay(source: &Path, target: &Path) -> Result<OwnedScratchFile> {
    seed_overlay(source, target, true)
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn seed_overlay(source: &Path, target: &Path, durable: bool) -> Result<OwnedScratchFile> {
    if source == target {
        return Err(VmmError::InvalidConfig(format!(
            "restore overlay must differ from golden overlay: {}",
            target.display()
        )));
    }

    let mut owned_target = staged_owned_output(target)?;
    let copy_result = (|| -> std::io::Result<()> {
        let source_owned = OwnedScratchFile::adopt_private(source)?;
        let mut source_file = source_owned.file().try_clone()?;
        let mut target_file = owned_target.file().try_clone()?;
        let result = copy_restore_overlay(&mut source_file, &mut target_file);
        drop(target_file);
        drop(source_file);
        drop(source_owned);
        result
    })();

    if let Err(e) = copy_result {
        remove_owned_scratch_file(&owned_target);
        return Err(VmmError::Snapshot(format!(
            "seed restore overlay {} -> {}: {e}",
            source.display(),
            target.display()
        )));
    }
    let published = if durable {
        persist_owned_output(&mut owned_target, target)
    } else {
        publish_volatile_output(&mut owned_target, target)
    };
    if let Err(error) = published {
        remove_owned_scratch_file(&owned_target);
        return Err(error);
    }
    Ok(owned_target)
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
/// Copy an overlay's contents. Durability is the caller's choice: a published
/// copy is synced by `persist_owned_output`, VMM-private scratch is not.
fn copy_restore_overlay(
    source: &mut std::fs::File,
    target: &mut std::fs::File,
) -> std::io::Result<()> {
    match clone_file(source, target) {
        Ok(()) => return Ok(()),
        Err(error) if clone_is_unsupported(&error) => {}
        Err(error) => return Err(error),
    }

    #[cfg(target_os = "linux")]
    {
        copy_sparse_restore_overlay(source, target)
    }

    #[cfg(not(target_os = "linux"))]
    {
        copy_dense_restore_overlay(source, target)
    }
}

#[cfg(test)]
thread_local! {
    /// A clone made on this thread reports success after this many bytes.
    static TEST_CLONE_ENDS_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Make the new file `target` a reflink of the whole of `source`, which nothing
/// writes meanwhile: a disk is captured with its device workers parked.
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn clone_file(source: &std::fs::File, target: &std::fs::File) -> std::io::Result<()> {
    // An overlay grows as the guest writes, so its length is known only now.
    let expected = source.metadata()?.len();
    ficlone(source, target)?;
    // Linux before 6.13, and stable releases without that fix, report success
    // for a clone on XFS that an error, such as a full disk, ended halfway.
    let cloned = target.metadata()?.len();
    if cloned != expected {
        return Err(std::io::Error::other(format!(
            "the reflink ended after {cloned} of {expected} bytes"
        )));
    }
    Ok(())
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn ficlone(source: &std::fs::File, target: &std::fs::File) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(bytes) = TEST_CLONE_ENDS_AFTER.with(std::cell::Cell::get) {
        use std::os::unix::fs::FileExt as _;

        let mut begin = vec![0u8; bytes];
        source.read_exact_at(&mut begin, 0)?;
        return target.write_all_at(&begin, 0);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        const FICLONE: libc::Ioctl = 0x4004_9409;
        // SAFETY: both descriptors are open files this function borrows.
        if unsafe { libc::ioctl(target.as_raw_fd(), FICLONE, source.as_raw_fd()) } == 0 {
            return Ok(());
        }
        Err(std::io::Error::last_os_error())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (source, target);
        Err(std::io::Error::from_raw_os_error(libc::EOPNOTSUPP))
    }
}

/// Whether these files cannot be reflinked at all, and must be copied.
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn clone_is_unsupported(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::ENOTTY | libc::EXDEV | libc::EINVAL)
    )
}

#[cfg(all(
    not(target_os = "linux"),
    any(test, all(target_arch = "x86_64", feature = "boot"))
))]
fn copy_dense_restore_overlay(
    source: &mut std::fs::File,
    target: &mut std::fs::File,
) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom};

    source.seek(SeekFrom::Start(0))?;
    target.seek(SeekFrom::Start(0))?;
    std::io::copy(source, target)?;
    Ok(())
}

#[cfg(any(
    test,
    all(target_os = "linux", target_arch = "x86_64", feature = "boot")
))]
fn validate_sparse_extent(offset: u64, data: u64, hole: u64, length: u64) -> std::io::Result<()> {
    if data < offset || hole <= data || hole > length {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid overlay data extent",
        ));
    }
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(test, all(target_arch = "x86_64", feature = "boot"))
))]
fn copy_sparse_restore_overlay(
    source: &mut std::fs::File,
    target: &mut std::fs::File,
) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::fd::AsRawFd;

    let length = source.metadata()?.len();
    target.set_len(length)?;

    let mut offset = 0u64;
    while offset < length {
        let data = unsafe {
            libc::lseek(
                source.as_raw_fd(),
                offset.try_into().map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "overlay offset too large",
                    )
                })?,
                libc::SEEK_DATA,
            )
        };
        if data < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            if matches!(
                error.raw_os_error(),
                Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
            ) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    format!(
                        "reflink and sparse extent discovery are unavailable; refusing dense overlay copy: {error}"
                    ),
                ));
            }
            return Err(error);
        }
        let data = u64::try_from(data).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "negative overlay data offset",
            )
        })?;
        let hole = unsafe {
            libc::lseek(
                source.as_raw_fd(),
                data.try_into().map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "overlay offset too large",
                    )
                })?,
                libc::SEEK_HOLE,
            )
        };
        if hole < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let hole = u64::try_from(hole).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "negative overlay hole offset",
            )
        })?;
        validate_sparse_extent(offset, data, hole, length)?;

        source.seek(SeekFrom::Start(data))?;
        target.seek(SeekFrom::Start(data))?;
        let mut remaining = hole.saturating_sub(data);
        let mut buffer = [0u8; 64 * 1024];
        while remaining > 0 {
            let wanted = usize::try_from(remaining.min(buffer.len() as u64))
                .expect("bounded copy length fits usize");
            let read = source.read(&mut buffer[..wanted])?;
            if read == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "overlay data extent ended early",
                ));
            }
            target.write_all(&buffer[..read])?;
            remaining -= read as u64;
        }
        offset = hole;
    }
    target.sync_all()
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn select_restore_overlay_volume(
    volumes: &mut [crate::config::VolumeConfig],
) -> Option<&mut crate::config::VolumeConfig> {
    let index = restore_overlay_volume_index(volumes)?;
    volumes.get_mut(index)
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn restore_overlay_volume_index(volumes: &[crate::config::VolumeConfig]) -> Option<usize> {
    // If the golden was already CoW, that volume is the rootfs upper layer we
    // must replace. Otherwise fall back to volume 0: configs attach rootfs first.
    let index = volumes
        .iter()
        .position(|vol| vol.overlay.is_some())
        .unwrap_or(0);
    volumes.get(index).map(|_| index)
}

/// Write a snapshot file with CRC32 integrity.
///
/// Layout: `[4B magic "VMSN"][2B version LE][2B flags LE][8B state_len LE]
/// [4B state_crc LE][8B mem_len LE][4B mem_crc LE][state_blob][mem_dump]`.
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
#[allow(dead_code)]
pub(crate) fn write_snapshot_file(
    path: &str,
    state_blob: &[u8],
    mem_dump: &[u8],
    diff: bool,
) -> Result<()> {
    write_snapshot_file_with_mode(
        path,
        state_blob,
        mem_dump,
        diff,
        SnapshotCreateMode::CreateNew,
    )
}

fn write_scratch_snapshot_file(
    owned_file: &OwnedScratchFile,
    state_blob: &[u8],
    mem_dump: &[u8],
    populated: Option<&[bool]>,
    diff: bool,
    wrote: &mut dyn FnMut(u64) -> std::io::Result<()>,
) -> Result<()> {
    write_snapshot_to_file(
        owned_file.file(),
        state_blob,
        mem_dump,
        populated,
        diff,
        wrote,
    )
}

/// Assemble a full snapshot from a file-backed live pre-copy without ever
/// allocating a second guest-RAM-sized buffer. The CRC field is patched before
/// the private staged artifact is synced and atomically published.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn write_scratch_snapshot_file_from_memory_file(
    owned_file: &OwnedScratchFile,
    state_blob: &[u8],
    memory_file: &std::fs::File,
    mem_len: u64,
    diff: bool,
) -> Result<tarit_proto::IntegrityManifest> {
    use sha2::{Digest as _, Sha256};
    use std::io::{Seek, SeekFrom, Write};
    use std::os::fd::AsRawFd;

    const MAGIC: &[u8; 4] = b"VMSN";
    const MEM_CRC_OFFSET: u64 = 28;
    const COPY_BUFFER_BYTES: usize = 4 * 1024 * 1024;
    const WRITEBACK_INTERVAL: u64 = 32 * 1024 * 1024;
    const REFLINK_ALIGNMENT: u64 = 4096;
    const INTEGRITY_CHUNK_BYTES: usize = tarit_proto::INTEGRITY_CHUNK_SIZE as usize;
    const _: () = assert!(COPY_BUFFER_BYTES.is_multiple_of(INTEGRITY_CHUNK_BYTES));

    #[repr(C)]
    struct FileCloneRange {
        src_fd: i64,
        src_offset: u64,
        src_length: u64,
        dest_offset: u64,
    }

    const FICLONERANGE: libc::Ioctl = 0x4020_940D;

    let source_len = memory_file
        .metadata()
        .map_err(|error| VmmError::Snapshot(format!("stat staged RAM: {error}")))?
        .len();
    if source_len != mem_len {
        return Err(VmmError::Snapshot(format!(
            "staged RAM length mismatch: got {source_len}, expected {mem_len}"
        )));
    }

    let state_len = u64::try_from(state_blob.len())
        .map_err(|_| VmmError::Snapshot("state blob too large".into()))?;
    let unaligned_mem_offset = FULL_SNAPSHOT_HEADER_LEN
        .checked_add(state_len)
        .ok_or_else(|| VmmError::Snapshot("snapshot memory offset overflow".into()))?;
    let mem_offset = unaligned_mem_offset
        .checked_add(REFLINK_ALIGNMENT - 1)
        .map(|value| value / REFLINK_ALIGNMENT * REFLINK_ALIGNMENT)
        .ok_or_else(|| VmmError::Snapshot("snapshot memory offset overflow".into()))?;
    let padded_state_len = mem_offset - FULL_SNAPSHOT_HEADER_LEN;
    let padded_state_capacity = usize::try_from(padded_state_len)
        .map_err(|_| VmmError::Snapshot("padded state blob too large".into()))?;
    let mut padded_state = Vec::with_capacity(padded_state_capacity);
    padded_state.extend_from_slice(state_blob);
    padded_state.resize(padded_state_capacity, 0);
    let final_len = mem_offset
        .checked_add(mem_len)
        .ok_or_else(|| VmmError::Snapshot("snapshot length overflow".into()))?;
    let state_crc = crc32fast::hash(&padded_state);
    let flags: u16 = if diff { 1 } else { 0 };

    let mut output = owned_file
        .file()
        .try_clone()
        .map_err(|error| VmmError::Snapshot(format!("clone snapshot output: {error}")))?;
    output
        .set_len(0)
        .map_err(|error| VmmError::Snapshot(format!("truncate snapshot output: {error}")))?;
    output
        .seek(SeekFrom::Start(0))
        .map_err(|error| VmmError::Snapshot(format!("seek snapshot output: {error}")))?;
    output
        .write_all(MAGIC)
        .and_then(|()| output.write_all(&SNAPSHOT_VERSION.to_le_bytes()))
        .and_then(|()| output.write_all(&flags.to_le_bytes()))
        .and_then(|()| output.write_all(&padded_state_len.to_le_bytes()))
        .and_then(|()| output.write_all(&state_crc.to_le_bytes()))
        .and_then(|()| output.write_all(&mem_len.to_le_bytes()))
        .and_then(|()| output.write_all(&0u32.to_le_bytes()))
        .and_then(|()| output.write_all(&padded_state))
        .map_err(|error| VmmError::Snapshot(format!("write snapshot metadata: {error}")))?;

    output
        .set_len(final_len)
        .map_err(|error| VmmError::Snapshot(format!("size streamed snapshot: {error}")))?;
    let clone_range = FileCloneRange {
        src_fd: i64::from(memory_file.as_raw_fd()),
        src_offset: 0,
        src_length: mem_len,
        dest_offset: mem_offset,
    };
    // On a CoW filesystem publication should share the staged RAM extents,
    // not allocate and write a second guest-RAM-sized file just to prepend
    // snapshot metadata. The private stage remains owned until publication.
    let reflinked = unsafe {
        libc::ioctl(
            output.as_raw_fd(),
            FICLONERANGE,
            &clone_range as *const FileCloneRange,
        ) == 0
    };
    if !reflinked {
        let error = std::io::Error::last_os_error();
        log::warn!(
            "live_snapshot: RAM range reflink unavailable ({error}); using streamed publication"
        );
    }

    // The staged image is sparse: guest RAM that is zero was never written.
    // Its holes need no reading, hashing or writing; their integrity hashes
    // and CRC contribution are those of zeros.
    let data_extents = file_data_extents(memory_file, mem_len)
        .map_err(|error| VmmError::Snapshot(format!("map staged RAM extents: {error}")))?;
    let zero_chunk_hash: [u8; 32] = Sha256::digest(vec![0u8; INTEGRITY_CHUNK_BYTES]).into();
    let mut zero_chunk_crc = crc32fast::Hasher::new();
    zero_chunk_crc.update(&vec![0u8; INTEGRITY_CHUNK_BYTES]);
    let mut hasher = crc32fast::Hasher::new();
    let mut memory_chunk_hashes = Vec::new();
    let mut buffer = vec![0u8; COPY_BUFFER_BYTES];
    let mut copied = 0u64;
    let mut synced = 0u64;
    while copied < mem_len {
        let chunk = (mem_len - copied).min(buffer.len() as u64) as usize;
        for (index, at) in (copied..copied + chunk as u64)
            .step_by(INTEGRITY_CHUNK_BYTES)
            .enumerate()
        {
            let len = (copied + chunk as u64 - at).min(INTEGRITY_CHUNK_BYTES as u64);
            let bytes = &mut buffer[index * INTEGRITY_CHUNK_BYTES..][..len as usize];
            if len == INTEGRITY_CHUNK_BYTES as u64 && !ranges_overlap(&data_extents, at, len) {
                bytes.fill(0);
                hasher.combine(&zero_chunk_crc);
                memory_chunk_hashes.push(zero_chunk_hash);
                continue;
            }
            std::os::unix::fs::FileExt::read_exact_at(memory_file, bytes, at)
                .map_err(|error| VmmError::Snapshot(format!("read staged RAM: {error}")))?;
            hasher.update(bytes);
            memory_chunk_hashes.push(Sha256::digest(&*bytes).into());
        }
        if !reflinked {
            // The memory range of the freshly sized output is a hole: zero
            // pages stay holes, as they are in the staged image.
            crate::live_snapshot::write_nonzero_pages(
                &output,
                &buffer[..chunk],
                mem_offset + copied,
            )
            .map_err(|error| VmmError::Snapshot(format!("stream snapshot RAM: {error}")))?;
        }
        let chunk_u64 = chunk as u64;
        drop_file_cache(memory_file, copied, chunk_u64);
        copied += chunk_u64;

        if !reflinked && copied - synced >= WRITEBACK_INTERVAL {
            output
                .sync_data()
                .map_err(|error| VmmError::Snapshot(format!("write back snapshot RAM: {error}")))?;
            drop_file_cache(&output, mem_offset + synced, copied - synced);
            synced = copied;
        }
    }

    let mem_crc = hasher.finalize();
    output
        .seek(SeekFrom::Start(MEM_CRC_OFFSET))
        .and_then(|_| output.write_all(&mem_crc.to_le_bytes()))
        .map_err(|error| VmmError::Snapshot(format!("patch snapshot RAM CRC: {error}")))?;
    output
        .sync_data()
        .map_err(|error| VmmError::Snapshot(format!("sync streamed snapshot: {error}")))?;
    if !reflinked && copied > synced {
        drop_file_cache(&output, mem_offset + synced, copied - synced);
    }
    let metadata_capacity = (FULL_SNAPSHOT_HEADER_LEN as usize)
        .checked_add(padded_state.len())
        .ok_or_else(|| VmmError::Snapshot("snapshot metadata length overflow".into()))?;
    let mut metadata = Vec::with_capacity(metadata_capacity);
    metadata.extend_from_slice(MAGIC);
    metadata.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    metadata.extend_from_slice(&flags.to_le_bytes());
    metadata.extend_from_slice(&padded_state_len.to_le_bytes());
    metadata.extend_from_slice(&state_crc.to_le_bytes());
    metadata.extend_from_slice(&mem_len.to_le_bytes());
    metadata.extend_from_slice(&mem_crc.to_le_bytes());
    metadata.extend_from_slice(&padded_state);
    let metadata_chunk_hashes = metadata
        .chunks(INTEGRITY_CHUNK_BYTES)
        .map(|bytes| -> [u8; 32] { Sha256::digest(bytes).into() })
        .collect();
    Ok(tarit_proto::IntegrityManifest {
        chunk_size: tarit_proto::INTEGRITY_CHUNK_SIZE,
        artifacts: vec![
            tarit_proto::ArtifactIntegrity {
                kind: tarit_proto::ArtifactKind::SnapshotMetadata,
                len: mem_offset,
                chunk_hashes: metadata_chunk_hashes,
            },
            tarit_proto::ArtifactIntegrity {
                kind: tarit_proto::ArtifactKind::Ram,
                len: mem_len,
                chunk_hashes: memory_chunk_hashes,
            },
        ],
        working_set: Vec::new(),
    })
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
enum SnapshotCreateMode {
    CreateNew,
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn open_snapshot_output(path: &str, mode: SnapshotCreateMode) -> Result<std::fs::File> {
    match mode {
        SnapshotCreateMode::CreateNew => {
            let mut options = std::fs::OpenOptions::new();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            options
                .open(path)
                .map_err(|e| VmmError::Snapshot(format!("create {path}: {e}")))
        }
    }
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn write_snapshot_file_with_mode(
    path: &str,
    state_blob: &[u8],
    mem_dump: &[u8],
    diff: bool,
    mode: SnapshotCreateMode,
) -> Result<()> {
    let file = open_snapshot_output(path, mode)?;
    write_snapshot_to_file(&file, state_blob, mem_dump, None, diff, &mut |_| Ok(()))
}

/// Header fields of a full (or legacy diff) VMSN snapshot.
struct SnapshotWriteLayout {
    state_len: u64,
    padding: usize,
    state_crc: u32,
    flags: u16,
    mem_len: u64,
    mem_offset: u64,
}

impl SnapshotWriteLayout {
    fn new(state_blob: &[u8], mem_len: usize, diff: bool) -> Result<Self> {
        let unpadded_state_len = u64::try_from(state_blob.len())
            .map_err(|_| VmmError::Snapshot("state blob too large".into()))?;
        let state_len = page_aligned_state_len(unpadded_state_len)
            .ok_or_else(|| VmmError::Snapshot("snapshot memory offset overflow".into()))?;
        let padding = (state_len - unpadded_state_len) as usize;
        let mut state_hasher = crc32fast::Hasher::new();
        state_hasher.update(state_blob);
        state_hasher.update(&vec![0u8; padding]);
        Ok(Self {
            state_len,
            padding,
            state_crc: state_hasher.finalize(),
            flags: if diff { 1 } else { 0 },
            mem_len: u64::try_from(mem_len)
                .map_err(|_| VmmError::Snapshot("memory image too large".into()))?,
            mem_offset: FULL_SNAPSHOT_HEADER_LEN + state_len,
        })
    }

    /// Write the header and state in front of memory that is already in
    /// place, then fix the length and record the verified RAM CRC.
    fn finish(&self, mut file: &std::fs::File, state_blob: &[u8], mem_crc: u32) -> Result<()> {
        use std::io::Write;
        use std::os::unix::fs::FileExt;
        const MAGIC: &[u8; 4] = b"VMSN";

        let mut header = Vec::with_capacity(FULL_SNAPSHOT_HEADER_LEN as usize + state_blob.len());
        header.extend_from_slice(MAGIC);
        header.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        header.extend_from_slice(&self.flags.to_le_bytes());
        header.extend_from_slice(&self.state_len.to_le_bytes());
        header.extend_from_slice(&self.state_crc.to_le_bytes());
        header.extend_from_slice(&self.mem_len.to_le_bytes());
        header.extend_from_slice(&mem_crc.to_le_bytes());
        header.extend_from_slice(state_blob);
        header.extend_from_slice(&vec![0u8; self.padding]);
        file.write_all_at(&header, 0)
            .map_err(|e| VmmError::Snapshot(e.to_string()))?;
        file.set_len(self.mem_offset + self.mem_len)
            .map_err(|e| VmmError::Snapshot(e.to_string()))?;
        file.flush()
            .map_err(|e| VmmError::Snapshot(e.to_string()))?;
        #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
        record_ram_verified(file, self.mem_offset, self.mem_len, mem_crc);
        Ok(())
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn write_lazy_snapshot_to_file(
    file: &std::fs::File,
    state: &[u8],
    memory: &[u8],
    reader: &crate::snapshot_memory::LazySnapshotReader,
    wrote: &mut dyn FnMut(u64) -> std::io::Result<()>,
) -> Result<()> {
    let layout = SnapshotWriteLayout::new(state, memory.len(), false)?;
    file.set_len(0)
        .map_err(|error| VmmError::Snapshot(error.to_string()))?;
    let mut crc = crc32fast::Hasher::new();
    for start in (0..memory.len()).step_by(2 * 1024 * 1024) {
        let end = (start + 2 * 1024 * 1024).min(memory.len());
        let bytes = crate::snapshot_memory::read_snapshot_bytes(memory, Some(reader), start, end)?;
        crc.update(&bytes);
        crate::live_snapshot::write_nonzero_pages(file, &bytes, layout.mem_offset + start as u64)
            .and_then(&mut *wrote)
            .map_err(|error| VmmError::Snapshot(error.to_string()))?;
    }
    layout.finish(file, state, crc.finalize())
}

/// The most guest RAM a paused snapshot writes in one go, and so between two
/// reports to whoever writes it back. Page-aligned.
const MAX_RAM_WRITE: usize = 4 << 20;

fn write_snapshot_to_file(
    file: &std::fs::File,
    state_blob: &[u8],
    mem_dump: &[u8],
    populated: Option<&[bool]>,
    diff: bool,
    wrote: &mut dyn FnMut(u64) -> std::io::Result<()>,
) -> Result<()> {
    let layout = SnapshotWriteLayout::new(state_blob, mem_dump.len(), diff)?;
    // Zero pages are left as holes, so start from an empty file. Memory goes
    // first, in one pass that also computes its CRC (this runs while the
    // guest is paused, so each byte of RAM is read once); the header that
    // carries the CRC is written after it.
    file.set_len(0)
        .map_err(|e| VmmError::Snapshot(e.to_string()))?;
    let mem_crc = write_sparse_at_with_crc(file, layout.mem_offset, mem_dump, populated, wrote)
        .map_err(|e| VmmError::Snapshot(e.to_string()))?;
    layout.finish(file, state_blob, mem_crc)
}

/// A full snapshot of file-backed guest RAM whose untouched pages are copied
/// from their backing files after the guest resumes; see
/// [`write_snapshot_memory_deferred`].
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
struct DeferredFullSnapshot {
    state_blob: Vec<u8>,
    layout: SnapshotWriteLayout,
    /// (RAM offset, length, backing file, file offset), coalesced.
    copies: Vec<(u64, u64, Arc<std::fs::File>, u64)>,
    /// For a snapshot taken against a base: the base's memory image (file,
    /// offset, length) and the CRC its header records. Checked before any of
    /// its bytes are trusted.
    verify_base: Option<(Arc<std::fs::File>, u64, u64, u32)>,
}

/// First half of a full snapshot of file-backed (restored) guest RAM, run
/// while the guest is paused.
///
/// A restored guest's RAM is a private mapping of its snapshot, so most pages
/// were never touched and still hold the snapshot file's bytes. Reading them
/// through the mapping would fault every one in during the pause. Instead,
/// pages the kernel has populated (touched or swapped) are written from
/// memory now; untouched pages inside a file-backed run are queued to be
/// copied from that immutable file after the guest resumes; untouched
/// anonymous pages (never restored, or discarded by the balloon) are zero and
/// stay holes. [`finish_deferred_snapshot`] completes the file.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn write_snapshot_memory_deferred(
    file: &std::fs::File,
    state_blob: &[u8],
    mem: &[u8],
    populated: &[bool],
    ranges: &[vmm_memory_backend::backend::FileBackedRange],
    wrote: &mut dyn FnMut(u64) -> std::io::Result<()>,
) -> Result<DeferredFullSnapshot> {
    use std::os::unix::fs::FileExt;

    const PAGE: usize = 4096;
    let layout = SnapshotWriteLayout::new(state_blob, mem.len(), false)?;
    if !mem.len().is_multiple_of(PAGE) || populated.len() != mem.len() / PAGE {
        return Err(VmmError::Snapshot(
            "guest RAM is not a whole number of pages".into(),
        ));
    }
    file.set_len(0)
        .map_err(|e| VmmError::Snapshot(e.to_string()))?;
    let is_zero = |page: &[u8]| {
        // SAFETY: reinterpreting initialised bytes as u64 words is sound;
        // align_to returns only the correctly aligned middle part.
        let (head, words, tail) = unsafe { page.align_to::<u64>() };
        head.iter().all(|b| *b == 0)
            && words.iter().all(|w| *w == 0)
            && tail.iter().all(|b| *b == 0)
    };
    let mut copies: Vec<(u64, u64, Arc<std::fs::File>, u64)> = Vec::new();
    let mut run: Option<usize> = None;
    let mut range_index = 0usize;
    let mut flush_run = |run: &mut Option<usize>, end: usize| -> std::io::Result<()> {
        if let Some(first) = run.take() {
            file.write_all_at(&mem[first..end], layout.mem_offset + first as u64)?;
            wrote((end - first) as u64)?;
        }
        Ok(())
    };
    for (page, &touched) in populated.iter().enumerate() {
        let start = page * PAGE;
        if touched {
            let zero = is_zero(&mem[start..start + PAGE]);
            if zero || run.is_some_and(|first| start - first >= MAX_RAM_WRITE) {
                flush_run(&mut run, start).map_err(|e| VmmError::Snapshot(e.to_string()))?;
            }
            if !zero && run.is_none() {
                run = Some(start);
            }
            continue;
        }
        flush_run(&mut run, start).map_err(|e| VmmError::Snapshot(e.to_string()))?;
        let at = start as u64;
        while range_index < ranges.len()
            && ranges[range_index].ram_offset + ranges[range_index].len <= at
        {
            range_index += 1;
        }
        let Some(range) = ranges.get(range_index).filter(|r| r.ram_offset <= at) else {
            continue; // untouched anonymous page: zero
        };
        let file_at = range.file_offset + (at - range.ram_offset);
        match copies.last_mut() {
            Some((ram, len, source, source_at))
                if *ram + *len == at
                    && Arc::ptr_eq(source, &range.file)
                    && *source_at + *len == file_at =>
            {
                *len += PAGE as u64;
            }
            _ => copies.push((at, PAGE as u64, Arc::clone(&range.file), file_at)),
        }
    }
    flush_run(&mut run, mem.len()).map_err(|e| VmmError::Snapshot(e.to_string()))?;
    Ok(DeferredFullSnapshot {
        state_blob: state_blob.to_vec(),
        layout,
        copies,
        verify_base: None,
    })
}

/// The 32-byte header of a full (non-diff) VMSN snapshot file, which names
/// its exact contents: lengths plus the state and memory CRCs.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn full_snapshot_identity_of(file: &std::fs::File) -> Option<[u8; 32]> {
    use std::os::unix::fs::FileExt;
    let mut header = [0u8; 32];
    file.read_exact_at(&mut header, 0).ok()?;
    let flags = u16::from_le_bytes([header[6], header[7]]);
    (&header[..4] == b"VMSN" && flags == 0).then_some(header)
}

/// Open `path` as the base for a full snapshot if it is exactly the snapshot
/// identified by `identity` and its memory image is `mem_len` bytes. Returns
/// the file and the offset of its memory image.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn open_snapshot_base(
    path: &str,
    identity: &[u8; 32],
    mem_len: usize,
) -> Option<(Arc<std::fs::File>, u64, u32)> {
    match open_snapshot_input(Path::new(path)) {
        Ok(file) => check_snapshot_base(Arc::new(file), identity, mem_len, path),
        Err(error) => {
            log::info!("snapshot base {path} cannot be opened ({error}); not using it");
            None
        }
    }
}

/// [`open_snapshot_base`] for an open `file`, named `label` in logs.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn check_snapshot_base(
    file: Arc<std::fs::File>,
    identity: &[u8; 32],
    mem_len: usize,
    label: &str,
) -> Option<(Arc<std::fs::File>, u64, u32)> {
    let skip = |why: &str| {
        log::info!("snapshot base {label} {why}; not using it");
        None
    };
    if full_snapshot_identity_of(&file).as_ref() != Some(identity) {
        return skip("is not this VM's last snapshot");
    }
    let state_len = u64::from_le_bytes(identity[8..16].try_into().ok()?);
    let base_mem_len = u64::from_le_bytes(identity[20..28].try_into().ok()?);
    let mem_crc = u32::from_le_bytes(identity[28..32].try_into().ok()?);
    let mem_offset = FULL_SNAPSHOT_HEADER_LEN.checked_add(state_len)?;
    let file_len = file.metadata().ok()?.len();
    if base_mem_len != mem_len as u64 || mem_offset.checked_add(base_mem_len) != Some(file_len) {
        return skip("does not have this VM's memory size");
    }
    Some((file, mem_offset, mem_crc))
}

/// First half of a full snapshot taken against `base`, the snapshot the dirty
/// log counts from, run while the guest is paused: pages dirtied since are
/// written from memory, every other page is queued to be copied from `base`
/// after the guest resumes ([`finish_deferred_snapshot`]).
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
#[allow(clippy::too_many_arguments)] // Base identity and optional lazy reader describe one source.
fn write_snapshot_memory_from_base(
    file: &std::fs::File,
    state_blob: &[u8],
    mem: &[u8],
    dirty: &vmm_memory_backend::dirty::DirtyBitmap,
    base: Arc<std::fs::File>,
    base_mem_offset: u64,
    base_mem_crc: u32,
    reader: Option<&crate::snapshot_memory::LazySnapshotReader>,
    wrote: &mut dyn FnMut(u64) -> std::io::Result<()>,
) -> Result<DeferredFullSnapshot> {
    use std::os::unix::fs::FileExt;

    const PAGE: u64 = 4096;
    let layout = SnapshotWriteLayout::new(state_blob, mem.len(), false)?;
    file.set_len(0)
        .map_err(|e| VmmError::Snapshot(e.to_string()))?;
    let is_zero = |bytes: &[u8]| bytes.iter().all(|b| *b == 0);
    let mut copies: Vec<(u64, u64, Arc<std::fs::File>, u64)> = Vec::new();
    let mut clean_from = 0u64;
    let queue_clean =
        |from: u64, to: u64, copies: &mut Vec<(u64, u64, Arc<std::fs::File>, u64)>| {
            if to > from {
                copies.push((from, to - from, Arc::clone(&base), base_mem_offset + from));
            }
        };
    for (start, pages) in dirty_page_runs(dirty, mem.len()) {
        let end = (start + u64::from(pages) * PAGE).min(mem.len() as u64);
        queue_clean(clean_from, start, &mut copies);
        // Write the dirty run page by page, leaving zero pages as holes.
        let mut page = start;
        while page < end {
            let bytes = crate::snapshot_memory::read_snapshot_bytes(
                mem,
                reader,
                page as usize,
                (page + PAGE).min(end) as usize,
            )?;
            if !is_zero(&bytes) {
                file.write_all_at(&bytes, layout.mem_offset + page)
                    .and_then(|()| wrote(bytes.len() as u64))
                    .map_err(|e| VmmError::Snapshot(e.to_string()))?;
            }
            page += PAGE;
        }
        clean_from = end;
    }
    queue_clean(clean_from, mem.len() as u64, &mut copies);
    Ok(DeferredFullSnapshot {
        state_blob: state_blob.to_vec(),
        layout,
        copies,
        verify_base: Some((
            Arc::clone(&base),
            base_mem_offset,
            mem.len() as u64,
            base_mem_crc,
        )),
    })
}

/// Second half of [`write_snapshot_memory_deferred`], run after the guest
/// resumes: copy the queued runs from their backing files (their holes stay
/// holes), hash the assembled memory image, and write the header.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn finish_deferred_snapshot(
    file: &std::fs::File,
    snapshot: DeferredFullSnapshot,
    wrote: &mut dyn FnMut(u64) -> std::io::Result<()>,
) -> Result<()> {
    use std::os::unix::fs::FileExt;

    const CHUNK: u64 = 1024 * 1024;
    let io = |e: std::io::Error| VmmError::Snapshot(e.to_string());
    let base = snapshot.layout.mem_offset;
    let mut buffer = vec![0u8; CHUNK as usize];
    if let Some((base_file, offset, len, expected)) = &snapshot.verify_base {
        let actual = region_crc(base_file, *offset, *len, &mut buffer)
            .map_err(io)?
            .crc;
        if actual != *expected {
            return Err(VmmError::Snapshot(format!(
                "snapshot base memory CRC is {actual:#010x}, its header records {expected:#010x}"
            )));
        }
    }
    for (ram, len, source, source_at) in &snapshot.copies {
        let end = source_at + len;
        let mut pos = *source_at;
        while pos < end {
            let Some(data) = seek_data(source, pos)
                .map_err(io)?
                .filter(|data| *data < end)
            else {
                break;
            };
            let hole = seek_hole(source, data).map_err(io)?.min(end);
            let mut at = data;
            while at < hole {
                let n = (hole - at).min(CHUNK) as usize;
                source.read_exact_at(&mut buffer[..n], at).map_err(io)?;
                file.write_all_at(&buffer[..n], base + ram + (at - source_at))
                    .and_then(|()| wrote(n as u64))
                    .map_err(io)?;
                at += n as u64;
            }
            pos = hole;
        }
    }
    // The memory region is assembled; hash it from the file.
    let crc = region_crc(file, base, snapshot.layout.mem_len, &mut buffer)
        .map_err(io)?
        .crc;
    snapshot.layout.finish(file, &snapshot.state_blob, crc)
}

/// CRC32 of a file region, and how many of its bytes were read.
#[cfg(any(
    all(test, target_os = "linux"),
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RegionCrc {
    crc: u32,
    /// Bytes read from data extents; the rest of the region is holes.
    data_bytes: u64,
}

/// CRC32 of `len` bytes of `file` from `offset`. Holes read as zeros, so they
/// fold into the CRC without being read and the cost follows the data, not
/// `len`; the result equals hashing every byte. Holes may start and end at
/// any byte, and the region past the end of the file counts as one (callers
/// that need the file to cover the region check its length). Where the
/// filesystem reports no hole map, every byte is read.
#[cfg(any(
    all(test, target_os = "linux"),
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn region_crc(
    file: &std::fs::File,
    offset: u64,
    len: u64,
    buffer: &mut [u8],
) -> std::io::Result<RegionCrc> {
    read_region(file, offset, len, RegionInto::Buffer(buffer))
}

/// Where [`read_region`] puts the bytes it reads.
#[cfg(any(
    all(test, target_os = "linux"),
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
enum RegionInto<'a> {
    /// A buffer that is reused; only the CRC is wanted.
    Buffer(&'a mut [u8]),
    /// Memory as long as the region that reads as zero. Holes of the region
    /// are not written: that would commit memory a guest may never touch.
    ZeroedMemory(&'a mut [u8]),
}

/// Read a region of `file` and return the CRC of the bytes read.
#[cfg(any(
    all(test, target_os = "linux"),
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn read_region(
    file: &std::fs::File,
    offset: u64,
    len: u64,
    mut into: RegionInto<'_>,
) -> std::io::Result<RegionCrc> {
    use std::os::unix::fs::FileExt;

    // Small enough that the CRC finds what was just read in the CPU's cache.
    const MEMORY_CHUNK_BYTES: usize = 256 * 1024;
    if matches!(&into, RegionInto::ZeroedMemory(memory) if memory.len() as u64 != len) {
        return Err(std::io::Error::other("memory is not as long as its image"));
    }

    // Reading scattered extents one at a time leaves a cold disk idle between
    // them, so extents are found and their reads started this far ahead.
    const READ_AHEAD_BYTES: u64 = 64 * 1024 * 1024;

    let mut ahead = std::collections::VecDeque::new();
    let mut ahead_bytes = 0u64;
    let mut scanned = 0u64;
    let mut crc = crc32fast::Hasher::new();
    let mut data_bytes = 0u64;
    let mut pos = 0u64;
    loop {
        while scanned < len && ahead_bytes < READ_AHEAD_BYTES {
            let Some((start, end)) = next_data_extent(file, offset, scanned, len)? else {
                scanned = len;
                break;
            };
            read_ahead(file, offset + start, (end - start).min(READ_AHEAD_BYTES));
            ahead.push_back((start, end));
            ahead_bytes += end - start;
            scanned = end;
        }
        let Some((start, end)) = ahead.pop_front() else {
            break;
        };
        ahead_bytes -= end - start;
        combine_zeros(&mut crc, start - pos);
        let mut at = start;
        while at < end {
            let left = (end - at) as usize;
            let chunk = match &mut into {
                RegionInto::Buffer(buffer) => {
                    let n = left.min(buffer.len());
                    &mut buffer[..n]
                }
                RegionInto::ZeroedMemory(memory) => {
                    let at = at as usize;
                    &mut memory[at..at + left.min(MEMORY_CHUNK_BYTES)]
                }
            };
            let n = chunk.len();
            file.read_exact_at(chunk, offset + at)?;
            crc.update(chunk);
            at += n as u64;
        }
        data_bytes += end - start;
        pos = end;
    }
    combine_zeros(&mut crc, len - pos);
    Ok(RegionCrc {
        crc: crc.finalize(),
        data_bytes,
    })
}

/// The next data extent of `file[offset..offset + len]` at or after `from`,
/// relative to `offset`, or `None` when only holes remain. Without a hole map
/// the rest is one extent; reading it then reports any real I/O error.
#[cfg(any(
    all(test, target_os = "linux"),
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn next_data_extent(
    file: &std::fs::File,
    offset: u64,
    from: u64,
    len: u64,
) -> std::io::Result<Option<(u64, u64)>> {
    let start = match seek_data(file, offset + from).unwrap_or(Some(offset + from)) {
        Some(data) if data - offset < len => data - offset,
        _ => return Ok(None),
    };
    let end = seek_hole(file, offset + start).map_or(len, |hole| (hole - offset).min(len));
    if end <= start {
        return Err(std::io::Error::other(
            "file changed while computing its CRC",
        ));
    }
    Ok(Some((start, end)))
}

/// Start reading `len` bytes of `file` at `offset` into the page cache
/// without waiting for them. A hint: failure only costs speed.
#[cfg(any(
    all(test, target_os = "linux"),
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn read_ahead(file: &std::fs::File, offset: u64, len: u64) {
    use std::os::fd::AsRawFd;

    if let (Ok(offset), Ok(len)) = (libc::off_t::try_from(offset), libc::off_t::try_from(len)) {
        // SAFETY: posix_fadvise on an open fd reads no memory.
        unsafe { libc::posix_fadvise(file.as_raw_fd(), offset, len, libc::POSIX_FADV_WILLNEED) };
    }
}

/// `lseek(SEEK_DATA)`: the next offset at or after `offset` holding data, or
/// `None` when only a hole remains.
#[cfg(any(
    all(test, target_os = "linux"),
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn seek_data(file: &std::fs::File, offset: u64) -> std::io::Result<Option<u64>> {
    use std::os::fd::AsRawFd;
    let offset = i64::try_from(offset).map_err(|_| std::io::Error::other("offset overflow"))?;
    // SAFETY: lseek on an open descriptor only moves its file offset; the
    // reads above use positioned I/O and do not depend on it.
    let data = unsafe { libc::lseek(file.as_raw_fd(), offset, libc::SEEK_DATA) };
    if data >= 0 {
        return Ok(Some(data as u64));
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ENXIO) {
        Ok(None)
    } else {
        Err(error)
    }
}

/// `lseek(SEEK_HOLE)`: the next hole (or end of file) at or after `offset`.
#[cfg(any(
    all(test, target_os = "linux"),
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn seek_hole(file: &std::fs::File, offset: u64) -> std::io::Result<u64> {
    use std::os::fd::AsRawFd;
    let offset = i64::try_from(offset).map_err(|_| std::io::Error::other("offset overflow"))?;
    // SAFETY: as in `seek_data`.
    let hole = unsafe { libc::lseek(file.as_raw_fd(), offset, libc::SEEK_HOLE) };
    if hole >= 0 {
        Ok(hole as u64)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Write `data` at `offset`, skipping 4 KiB pages that are entirely zero so
/// they stay holes in a freshly truncated file, and return the CRC32 of all of
/// `data`. Guest RAM is mostly untouched zero pages, so this cuts both the
/// bytes written and the page cache a snapshot pins; holes read back as
/// zeros, so the format is unchanged.
///
/// `populated` (one flag per whole page), when given, marks pages the kernel
/// has never populated; those are zero without being read, which avoids
/// faulting in every untouched page of a large guest. Runs of zero pages are
/// folded into the CRC from precomputed zero-run CRCs, so only data pages are
/// hashed byte by byte. The result equals hashing every byte.
///
/// `wrote` hears of every write, of at most [`MAX_RAM_WRITE`] bytes.
fn write_sparse_at_with_crc(
    file: &std::fs::File,
    offset: u64,
    data: &[u8],
    populated: Option<&[bool]>,
    wrote: &mut dyn FnMut(u64) -> std::io::Result<()>,
) -> std::io::Result<u32> {
    use std::os::unix::fs::FileExt;

    const PAGE: usize = 4096;
    let is_zero = |page: &[u8]| {
        // SAFETY: reinterpreting initialised bytes as u64 words is sound;
        // align_to returns only the correctly aligned middle part.
        let (head, words, tail) = unsafe { page.align_to::<u64>() };
        head.iter().all(|b| *b == 0)
            && words.iter().all(|w| *w == 0)
            && tail.iter().all(|b| *b == 0)
    };
    let mut crc = crc32fast::Hasher::new();
    let mut zero_pages = 0usize;
    // Start of the pending run of data pages, if any.
    let mut run: Option<usize> = None;
    let mut start = 0usize;
    let mut index = 0usize;
    while start < data.len() {
        let end = (start + PAGE).min(data.len());
        let whole = end - start == PAGE;
        let unpopulated = whole && populated.is_some_and(|flags| flags.get(index) == Some(&false));
        let zero = unpopulated || is_zero(&data[start..end]);
        if zero && whole {
            zero_pages += 1;
        } else {
            combine_zero_pages(&mut crc, std::mem::take(&mut zero_pages));
            crc.update(&data[start..end]);
        }
        match (zero, run) {
            (true, Some(first)) => {
                file.write_all_at(&data[first..start], offset + first as u64)?;
                wrote((start - first) as u64)?;
                run = None;
            }
            (false, None) => run = Some(start),
            (false, Some(first)) if start - first >= MAX_RAM_WRITE => {
                file.write_all_at(&data[first..start], offset + first as u64)?;
                wrote((start - first) as u64)?;
                run = Some(start);
            }
            _ => {}
        }
        start = end;
        index += 1;
    }
    combine_zero_pages(&mut crc, zero_pages);
    if let Some(first) = run {
        file.write_all_at(&data[first..], offset + first as u64)?;
        wrote((data.len() - first) as u64)?;
    }
    Ok(crc.finalize())
}

/// Extend `crc` with `bytes` zero bytes: whole pages from the zero-run CRCs,
/// then the remainder hashed directly. Zeros commute, so the order is free.
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn combine_zeros(crc: &mut crc32fast::Hasher, bytes: u64) {
    const PAGE: u64 = 4096;
    combine_zero_pages(crc, (bytes / PAGE) as usize);
    crc.update(&[0u8; PAGE as usize][..(bytes % PAGE) as usize]);
}

/// Extend `crc` with `pages` zero pages, using CRCs of power-of-two zero runs.
fn combine_zero_pages(crc: &mut crc32fast::Hasher, pages: usize) {
    static RUNS: std::sync::OnceLock<Vec<crc32fast::Hasher>> = std::sync::OnceLock::new();
    if pages == 0 {
        return;
    }
    // runs[k] hashes 2^k zero pages; 2^36 pages is 256 TiB.
    const RUN_BITS: u32 = 36;
    let runs = RUNS.get_or_init(|| {
        let mut first = crc32fast::Hasher::new();
        first.update(&[0u8; 4096]);
        let mut runs = vec![first];
        for _ in 1..RUN_BITS {
            let mut doubled = runs.last().expect("non-empty").clone();
            let last = runs.last().expect("non-empty").clone();
            doubled.combine(&last);
            runs.push(doubled);
        }
        runs
    });
    let mut remaining = pages;
    while remaining >> RUN_BITS != 0 {
        crc.combine(&runs[RUN_BITS as usize - 1]);
        remaining -= 1usize << (RUN_BITS - 1);
    }
    for (bit, run) in runs.iter().enumerate().rev() {
        if remaining & (1usize << bit) != 0 {
            crc.combine(run);
        }
    }
}

/// Which pages of the host mapping `[addr, addr + len)` the kernel has
/// populated (present in RAM or swapped out), from /proc/self/pagemap. In a
/// private anonymous mapping every other page reads as zero. `None` when the
/// map cannot be read, in which case every page must be read.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn populated_pages(addr: *const u8, len: usize) -> Option<Vec<bool>> {
    use std::os::unix::fs::FileExt;

    const PAGE: usize = 4096;
    const PRESENT: u64 = 1 << 63;
    const SWAPPED: u64 = 1 << 62;
    if !(addr as usize).is_multiple_of(PAGE) {
        return None;
    }
    let pages = len / PAGE;
    let pagemap = std::fs::File::open("/proc/self/pagemap").ok()?;
    let mut raw = vec![0u8; pages * 8];
    pagemap
        .read_exact_at(&mut raw, (addr as usize / PAGE * 8) as u64)
        .ok()?;
    Some(
        raw.as_chunks::<8>()
            .0
            .iter()
            .map(|entry| u64::from_le_bytes(*entry) & (PRESENT | SWAPPED) != 0)
            .collect(),
    )
}

/// Write an incremental (diff) snapshot: only the pages dirtied since the parent
/// snapshot, plus a pointer to the parent so restore can replay base + diffs.
///
/// Layout: `[4B "VMSD"][2B version][4B parent_len][parent path]
/// [8B state_len][4B state_crc][state_blob][4B n_pages]
/// (n_pages × [8B gpa][4B len][page bytes])`. Returns the diff payload size.
#[cfg(all(test, target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn write_diff_snapshot_file(
    path: &str,
    parent: &str,
    state_blob: &[u8],
    mem: &[u8],
    dirty: &vmm_memory_backend::dirty::DirtyBitmap,
) -> Result<usize> {
    write_diff_snapshot_file_with_mode(
        path,
        parent,
        state_blob,
        mem,
        dirty,
        SnapshotCreateMode::CreateNew,
    )
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn write_scratch_diff_snapshot_file(
    owned_file: &OwnedScratchFile,
    parent: &str,
    state_blob: &[u8],
    mem: &[u8],
    dirty: &vmm_memory_backend::dirty::DirtyBitmap,
    reader: Option<&crate::snapshot_memory::LazySnapshotReader>,
) -> Result<usize> {
    write_diff_snapshot_to_file(owned_file.file(), parent, state_blob, mem, dirty, reader)
}

#[cfg(all(test, target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn write_diff_snapshot_file_with_mode(
    path: &str,
    parent: &str,
    state_blob: &[u8],
    mem: &[u8],
    dirty: &vmm_memory_backend::dirty::DirtyBitmap,
    mode: SnapshotCreateMode,
) -> Result<usize> {
    let file = open_snapshot_output(path, mode)?;
    write_diff_snapshot_to_file(&file, parent, state_blob, mem, dirty, None)
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn write_diff_snapshot_to_file(
    mut file: &std::fs::File,
    parent: &str,
    state_blob: &[u8],
    mem: &[u8],
    dirty: &vmm_memory_backend::dirty::DirtyBitmap,
    reader: Option<&crate::snapshot_memory::LazySnapshotReader>,
) -> Result<usize> {
    use std::io::{Seek, Write};
    use std::os::unix::fs::FileExt;

    let runs = dirty_page_runs(dirty, mem.len());
    let mut index = Vec::with_capacity(runs.len() * DIFF_RUN_ENTRY_BYTES);
    for &(offset, pages) in &runs {
        index.extend_from_slice(&offset.to_le_bytes());
        index.extend_from_slice(&pages.to_le_bytes());
    }
    let pbytes = parent.as_bytes();
    let parent_len = u32::try_from(pbytes.len())
        .map_err(|_| VmmError::Snapshot("parent path too long".into()))?;
    let state_len = u64::try_from(state_blob.len())
        .map_err(|_| VmmError::Snapshot("state blob too large".into()))?;
    let run_count =
        u32::try_from(runs.len()).map_err(|_| VmmError::Snapshot("too many diff runs".into()))?;

    let mut header = Vec::with_capacity(64 + pbytes.len() + state_blob.len() + index.len());
    header.extend_from_slice(ALIGNED_DIFF_MAGIC);
    header.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    header.extend_from_slice(&parent_len.to_le_bytes());
    header.extend_from_slice(pbytes);
    header.extend_from_slice(&state_len.to_le_bytes());
    header.extend_from_slice(&crc32fast::hash(state_blob).to_le_bytes());
    header.extend_from_slice(state_blob);
    header.extend_from_slice(&run_count.to_le_bytes());
    header.extend_from_slice(&crc32fast::hash(&index).to_le_bytes());
    header.extend_from_slice(&index);
    // The data CRC is written once the data is: each range is read once, so
    // the CRC always covers the bytes written (a lazily restored page read
    // from its backing file twice could differ between reads).
    let data_crc_at = header.len();
    header.extend_from_slice(&0u32.to_le_bytes());
    header.resize(header.len().next_multiple_of(DIFF_PAGE_BYTES), 0);

    let header_start = file
        .stream_position()
        .map_err(|e| VmmError::Snapshot(e.to_string()))?;
    let mut wr = |b: &[u8]| -> Result<()> {
        file.write_all(b)
            .map_err(|e| VmmError::Snapshot(e.to_string()))
    };
    wr(&header)?;
    let mut data_crc = crc32fast::Hasher::new();
    let mut data_len = 0usize;
    for &(offset, pages) in &runs {
        let start = offset as usize;
        let full_end = start + pages as usize * DIFF_PAGE_BYTES;
        let end = full_end.min(mem.len());
        for at in (start..end).step_by(2 * 1024 * 1024) {
            let bytes = crate::snapshot_memory::read_snapshot_bytes(
                mem,
                reader,
                at,
                (at + 2 * 1024 * 1024).min(end),
            )?;
            data_crc.update(&bytes);
            wr(&bytes)?;
        }
        // The reader checks the padded run, so pad the CRC the same way.
        let padding = vec![0u8; full_end - end];
        data_crc.update(&padding);
        wr(&padding)?;
        data_len += end - start;
    }
    let data_crc = data_crc.finalize();
    file.write_all_at(&data_crc.to_le_bytes(), header_start + data_crc_at as u64)
        .map_err(|e| VmmError::Snapshot(e.to_string()))?;
    file.flush()
        .map_err(|e| VmmError::Snapshot(e.to_string()))?;
    let padded_len: u64 =
        runs.iter().map(|&(_, pages)| u64::from(pages)).sum::<u64>() * DIFF_PAGE_BYTES as u64;
    record_ram_verified(file, header.len() as u64, padded_len, data_crc);
    Ok(data_len)
}

/// Coalesce dirty pages into sorted `(packed offset, page count)` runs.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn dirty_page_runs(
    dirty: &vmm_memory_backend::dirty::DirtyBitmap,
    mem_len: usize,
) -> Vec<(u64, u32)> {
    let mut pfns: Vec<u64> = dirty
        .dirty_pfns()
        .iter()
        .copied()
        .filter(|pfn| {
            usize::try_from(*pfn)
                .ok()
                .and_then(|pfn| pfn.checked_mul(DIFF_PAGE_BYTES))
                .is_some_and(|start| start < mem_len)
        })
        .collect();
    pfns.sort_unstable();
    pfns.dedup();
    let mut runs: Vec<(u64, u32)> = Vec::new();
    for pfn in pfns {
        match runs.last_mut() {
            Some((start, pages))
                if *start / DIFF_PAGE_BYTES as u64 + u64::from(*pages) == pfn
                    && *pages < MAX_DIFF_RUN_PAGES =>
            {
                *pages += 1;
            }
            _ => runs.push((pfn * DIFF_PAGE_BYTES as u64, 1)),
        }
    }
    runs
}

/// The interleaved `VMSD` layout written before page-aligned diffs; kept so
/// tests can prove such files still restore.
#[cfg(all(test, target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn write_legacy_diff_snapshot_to_file(
    mut file: &std::fs::File,
    parent: &str,
    state_blob: &[u8],
    mem: &[u8],
    dirty: &vmm_memory_backend::dirty::DirtyBitmap,
) -> Result<usize> {
    use std::io::Write;
    use vmm_snapshot::diff::build_diff;
    const MAGIC: &[u8; 4] = b"VMSD";

    let diff = build_diff(mem, dirty, Vec::new());
    let mut wr = |b: &[u8]| -> Result<()> {
        file.write_all(b)
            .map_err(|e| VmmError::Snapshot(e.to_string()))
    };
    wr(MAGIC)?;
    wr(&SNAPSHOT_VERSION.to_le_bytes())?;
    let pbytes = parent.as_bytes();
    let parent_len = u32::try_from(pbytes.len())
        .map_err(|_| VmmError::Snapshot("parent path too long".into()))?;
    let state_len = u64::try_from(state_blob.len())
        .map_err(|_| VmmError::Snapshot("state blob too large".into()))?;
    let page_count = u32::try_from(diff.pages.len())
        .map_err(|_| VmmError::Snapshot("too many diff pages".into()))?;
    wr(&parent_len.to_le_bytes())?;
    wr(pbytes)?;
    wr(&state_len.to_le_bytes())?;
    wr(&crc32fast::hash(state_blob).to_le_bytes())?;
    wr(state_blob)?;
    wr(&page_count.to_le_bytes())?;
    let mut total = 0usize;
    for p in &diff.pages {
        wr(&p.gpa.to_le_bytes())?;
        let page_len = u32::try_from(p.bytes.len())
            .map_err(|_| VmmError::Snapshot("diff page too large".into()))?;
        wr(&page_len.to_le_bytes())?;
        wr(&p.bytes)?;
        total = total
            .checked_add(p.bytes.len())
            .ok_or_else(|| VmmError::Snapshot("diff payload length overflow".into()))?;
    }
    file.flush()
        .map_err(|e| VmmError::Snapshot(e.to_string()))?;
    Ok(total)
}

const FULL_SNAPSHOT_HEADER_LEN: u64 = 32;
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
const FULL_SNAPSHOT_REST_HEADER_LEN: usize = 28;
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
const FULL_SNAPSHOT_DIFF_FLAG: u16 = 1;
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const LEGACY_SNAPSHOT_VERSION: u16 = 1;
const SNAPSHOT_VERSION: u16 = 2;
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const MAX_SNAPSHOT_STATE_BYTES: u64 = 64 * 1024 * 1024;
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const MAX_DIFF_PARENT_PATH_BYTES: u64 = 4096;
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const MAX_DIFF_PAGE_BYTES: u64 = 1024 * 1024;
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const MAX_DIFF_PAGES: usize = 1 << 20;
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const MAX_DIFF_CHAIN_DEPTH: usize = 1024;
/// Magic of a page-aligned incremental snapshot: an index of coalesced dirty
/// page runs followed by their pages on 4 KiB boundaries, so restore can map
/// long runs straight from the file instead of copying them.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const ALIGNED_DIFF_MAGIC: &[u8; 4] = b"VMSA";
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const DIFF_PAGE_BYTES: usize = 4096;
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const DIFF_RUN_ENTRY_BYTES: usize = 12;
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const MAX_DIFF_RUN_PAGES: u32 = 1 << 18;
/// Runs at least this long are mapped from the diff file on restore; shorter
/// runs are read into guest RAM, which is cheaper than a mapping per run.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const MAP_MIN_RUN_PAGES: usize = 16;
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
const MAX_EAGER_DIFF_BYTES: u64 = 256 * 1024 * 1024;

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn open_snapshot_input(path: &Path) -> Result<std::fs::File> {
    let display = path.display();
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options
        .open(path)
        .map_err(|e| VmmError::Snapshot(format!("open {display}: {e}")))?;
    if !file
        .metadata()
        .map_err(|e| VmmError::Snapshot(format!("stat {display}: {e}")))?
        .file_type()
        .is_file()
    {
        return Err(VmmError::Snapshot(format!(
            "snapshot is not a regular file: {display}"
        )));
    }
    Ok(file)
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn validate_diff_page_range(gpa: u64, len: usize, mem_bytes: usize) -> Result<()> {
    let start =
        usize::try_from(gpa).map_err(|_| VmmError::Snapshot("diff page GPA too large".into()))?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| VmmError::Snapshot("diff page range overflow".into()))?;
    if end > mem_bytes {
        return Err(VmmError::Snapshot(format!(
            "diff page outside base guest memory: 0x{start:x}..0x{end:x} > 0x{mem_bytes:x}"
        )));
    }
    Ok(())
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn validate_diff_payload_budget(total_so_far: u64, next_len: usize) -> Result<u64> {
    let next =
        u64::try_from(next_len).map_err(|_| VmmError::Snapshot("diff page too large".into()))?;
    let total = total_so_far
        .checked_add(next)
        .ok_or_else(|| VmmError::Snapshot("diff payload length overflow".into()))?;
    if total > MAX_EAGER_DIFF_BYTES {
        return Err(VmmError::Snapshot(format!(
            "diff payload too large: {total} bytes > {MAX_EAGER_DIFF_BYTES}"
        )));
    }
    Ok(total)
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FullSnapshotLayout {
    state_offset: u64,
    state_len: u64,
    mem_offset: u64,
    mem_len: u64,
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FullSnapshotHeader {
    version: u16,
    flags: u16,
    layout: FullSnapshotLayout,
    state_crc: u32,
    mem_crc: u32,
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SnapshotFileKind {
    LazyFull(FullSnapshotLayout),
    EagerOnly,
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn full_snapshot_layout_from_header(
    hdr: &[u8; FULL_SNAPSHOT_REST_HEADER_LEN],
) -> FullSnapshotLayout {
    let state_len = u64::from_le_bytes(
        hdr[4..12]
            .try_into()
            .expect("VMSN state_len field is 8 bytes"),
    );
    let mem_len = u64::from_le_bytes(
        hdr[16..24]
            .try_into()
            .expect("VMSN mem_len field is 8 bytes"),
    );
    full_snapshot_layout_for_lengths(state_len, mem_len)
        .expect("snapshot header lengths should not overflow")
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn parse_full_snapshot_header(
    hdr: &[u8; FULL_SNAPSHOT_REST_HEADER_LEN],
    file_len: u64,
    path: &str,
) -> Result<FullSnapshotHeader> {
    let version = u16::from_le_bytes(hdr[0..2].try_into().expect("VMSN version field is 2 bytes"));
    if !matches!(version, LEGACY_SNAPSHOT_VERSION | SNAPSHOT_VERSION) {
        return Err(VmmError::Snapshot(format!(
            "unsupported VMSN version {version} in {path}"
        )));
    }

    let flags = u16::from_le_bytes(hdr[2..4].try_into().expect("VMSN flags field is 2 bytes"));
    if flags & !FULL_SNAPSHOT_DIFF_FLAG != 0 {
        return Err(VmmError::Snapshot(format!(
            "unsupported VMSN flags 0x{flags:x} in {path}"
        )));
    }

    let state_len = u64::from_le_bytes(
        hdr[4..12]
            .try_into()
            .expect("VMSN state_len field is 8 bytes"),
    );
    let state_crc = u32::from_le_bytes(
        hdr[12..16]
            .try_into()
            .expect("VMSN state_crc field is 4 bytes"),
    );
    let mem_len = u64::from_le_bytes(
        hdr[16..24]
            .try_into()
            .expect("VMSN mem_len field is 8 bytes"),
    );
    let mem_crc = u32::from_le_bytes(
        hdr[24..28]
            .try_into()
            .expect("VMSN mem_crc field is 4 bytes"),
    );
    validate_snapshot_lengths(state_len, mem_len, path)?;
    let layout = full_snapshot_layout_for_lengths(state_len, mem_len)
        .ok_or_else(|| VmmError::Snapshot(format!("full snapshot length overflow in {path}")))?;
    let expected_len = layout
        .mem_offset
        .checked_add(layout.mem_len)
        .ok_or_else(|| VmmError::Snapshot(format!("full snapshot length overflow in {path}")))?;
    if file_len < expected_len {
        return Err(VmmError::Snapshot(format!(
            "truncated full snapshot: need {expected_len} bytes, got {file_len}"
        )));
    }
    if file_len > expected_len {
        return Err(VmmError::Snapshot(format!(
            "full snapshot has trailing data: expected {expected_len} bytes, got {file_len}"
        )));
    }
    Ok(FullSnapshotHeader {
        version,
        flags,
        layout,
        state_crc,
        mem_crc,
    })
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn validate_snapshot_lengths(state_len: u64, mem_len: u64, path: &str) -> Result<()> {
    if state_len > MAX_SNAPSHOT_STATE_BYTES {
        return Err(VmmError::Snapshot(format!(
            "state blob too large in {path}: {state_len} bytes"
        )));
    }
    if !(crate::config::MIB..=crate::config::MAX_MEMORY_BYTES).contains(&mem_len) {
        return Err(VmmError::Snapshot(format!(
            "memory image size out of range in {path}: {mem_len} bytes"
        )));
    }
    if !mem_len.is_multiple_of(crate::config::MIB) {
        return Err(VmmError::Snapshot(format!(
            "memory image size is not MiB-aligned in {path}: {mem_len} bytes"
        )));
    }
    Ok(())
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn snapshot_file_kind_from_header(
    magic: &[u8; 4],
    full_header: Option<&[u8; FULL_SNAPSHOT_REST_HEADER_LEN]>,
) -> std::result::Result<SnapshotFileKind, &'static str> {
    match magic {
        b"VMSN" => {
            let hdr = full_header.ok_or("missing VMSN header")?;
            let flags =
                u16::from_le_bytes(hdr[2..4].try_into().expect("VMSN flags field is 2 bytes"));
            if flags & FULL_SNAPSHOT_DIFF_FLAG != 0 {
                Ok(SnapshotFileKind::EagerOnly)
            } else {
                Ok(SnapshotFileKind::LazyFull(
                    full_snapshot_layout_from_header(hdr),
                ))
            }
        }
        b"VMSD" => Ok(SnapshotFileKind::EagerOnly),
        _ => Err("bad snapshot magic"),
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn load_authenticated_memory_manifest(
    anchor: &tarit_proto::MemoryIntegrity,
    header: &[u8; FULL_SNAPSHOT_REST_HEADER_LEN],
    state_blob: &[u8],
    memory_len: u64,
) -> Result<vmm_memory_backend::ChunkIntegrity> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let expected = anchor
        .manifest_sha256
        .strip_prefix("sha256:")
        .ok_or_else(|| VmmError::Snapshot("invalid integrity manifest digest scheme".into()))?;
    if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(VmmError::Snapshot(
            "invalid integrity manifest SHA-256".into(),
        ));
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&anchor.manifest_path)
        .map_err(|error| {
            VmmError::Snapshot(format!(
                "open integrity manifest {}: {error}",
                anchor.manifest_path
            ))
        })?;
    let metadata = file
        .metadata()
        .map_err(|error| VmmError::Snapshot(format!("stat integrity manifest: {error}")))?;
    if !metadata.is_file() || metadata.len() > 128 * 1024 * 1024 {
        return Err(VmmError::Snapshot(
            "unsafe or oversized integrity manifest".into(),
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes)
        .map_err(|error| VmmError::Snapshot(format!("read integrity manifest: {error}")))?;
    let actual = format!("{:x}", Sha256::digest(&bytes));
    if !constant_time_ascii_eq(actual.as_bytes(), expected.to_ascii_lowercase().as_bytes()) {
        return Err(VmmError::Snapshot(
            "integrity manifest authentication failed".into(),
        ));
    }
    let manifest = tarit_proto::IntegrityManifest::decode(&bytes)
        .map_err(|error| VmmError::Snapshot(format!("parse integrity manifest: {error}")))?;
    let memory = manifest
        .artifact(tarit_proto::ArtifactKind::Ram)
        .ok_or_else(|| VmmError::Snapshot("integrity manifest has no RAM artifact".into()))?;
    if memory.len != memory_len {
        return Err(VmmError::Snapshot(
            "integrity manifest RAM length mismatch".into(),
        ));
    }
    let metadata_integrity = manifest
        .artifact(tarit_proto::ArtifactKind::SnapshotMetadata)
        .ok_or_else(|| VmmError::Snapshot("integrity manifest has no snapshot metadata".into()))?;
    let mut snapshot_metadata = Vec::with_capacity(4 + header.len() + state_blob.len());
    snapshot_metadata.extend_from_slice(b"VMSN");
    snapshot_metadata.extend_from_slice(header);
    snapshot_metadata.extend_from_slice(state_blob);
    verify_integrity_chunks(
        &snapshot_metadata,
        manifest.chunk_size as usize,
        metadata_integrity,
        "snapshot metadata",
    )?;
    Ok(vmm_memory_backend::ChunkIntegrity {
        chunk_size: manifest.chunk_size as usize,
        chunk_hashes: memory.chunk_hashes.clone(),
        prefetch: manifest.working_set,
    })
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn verify_integrity_chunks(
    bytes: &[u8],
    chunk_size: usize,
    expected: &tarit_proto::ArtifactIntegrity,
    what: &str,
) -> Result<()> {
    use sha2::{Digest, Sha256};

    if expected.len != bytes.len() as u64
        || expected.chunk_hashes.len() != bytes.len().div_ceil(chunk_size)
    {
        return Err(VmmError::Snapshot(format!(
            "integrity manifest {what} shape mismatch"
        )));
    }
    for (index, chunk) in bytes.chunks(chunk_size).enumerate() {
        let actual: [u8; 32] = Sha256::digest(chunk).into();
        if actual != expected.chunk_hashes[index] {
            return Err(VmmError::Snapshot(format!(
                "integrity verification failed for {what} chunk {index}"
            )));
        }
    }
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn constant_time_ascii_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn allocate_snapshot_memory(size: u64, state: &[u8]) -> Result<vmm_memory_backend::GuestMemory> {
    // The framing loader also supports opaque state for format-level tools.
    // Runtime restore separately requires a fully decoded, compatible blob.
    let hotplug = decode_state_blob(state).and_then(|(blob, _, _)| blob.virtio_mem);
    let memory = if let Some(hotplug) = hotplug.as_ref() {
        hotplug.validate_layout(size).map_err(VmmError::Snapshot)?;
        vmm_memory_backend::GuestMemory::new_hotplug(size, hotplug.boot_bytes)
    } else {
        vmm_memory_backend::GuestMemory::new(size)
    };
    memory.map_err(|e| VmmError::Memory(e.to_string()))
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
struct RestoredSnapshot {
    mem: vmm_memory_backend::GuestMemory,
    state_blob: Vec<u8>,
    snapshot_version: u16,
    lazy_restore: Option<vmm_memory_backend::LazyRestore>,
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn eager_restore_snapshot(path: &str) -> Result<RestoredSnapshot> {
    let (mem, state_blob, snapshot_version) = load_snapshot_chain(path)?;
    Ok(RestoredSnapshot {
        mem,
        state_blob,
        snapshot_version,
        lazy_restore: None,
    })
}

/// Restore by mapping the chain's base RAM image privately and applying any
/// diff pages on top. Cost is proportional to the diff pages, not guest RAM,
/// and VMs restored from the same base share its untouched pages.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn mapped_restore_snapshot(path: &str) -> Result<RestoredSnapshot> {
    let (mem, state_blob, snapshot_version) = load_snapshot_chain_with(path, RamLoad::Map)?;
    Ok(RestoredSnapshot {
        mem,
        state_blob,
        snapshot_version,
        lazy_restore: None,
    })
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn restore_snapshot_with_policy(
    path: &str,
    memory_policy: tarit_proto::RestoreMemoryPolicy,
    memory_integrity: Option<&tarit_proto::MemoryIntegrity>,
) -> Result<RestoredSnapshot> {
    match memory_policy {
        tarit_proto::RestoreMemoryPolicy::Auto => {
            if memory_integrity.is_none() {
                match mapped_restore_snapshot(path) {
                    Ok(restored) => return Ok(restored),
                    Err(error) => {
                        log::info!("restore: mapped restore unavailable ({error}); trying UFFD");
                    }
                }
            }
            match try_lazy_restore_full_snapshot(path, memory_integrity) {
                Ok(Some(restored)) => Ok(restored),
                Ok(None) if memory_integrity.is_none() => {
                    log::info!(
                        "restore: eager policy required for this snapshot; replaying eagerly"
                    );
                    eager_restore_snapshot(path)
                }
                Ok(None) => Err(VmmError::Snapshot(
                    "authenticated snapshot is not eligible for lazy restore".into(),
                )),
                Err(error) if memory_integrity.is_none() => {
                    log::warn!(
                        "restore: lazy restore unavailable ({error}); falling back to eager"
                    );
                    eager_restore_snapshot(path)
                }
                Err(error) => Err(error),
            }
        }
        tarit_proto::RestoreMemoryPolicy::Eager if memory_integrity.is_some() => {
            Err(VmmError::Snapshot(
                "authenticated snapshots require chunk-verified lazy restore".into(),
            ))
        }
        tarit_proto::RestoreMemoryPolicy::Eager => eager_restore_snapshot(path),
        tarit_proto::RestoreMemoryPolicy::Lazy => {
            match try_lazy_restore_full_snapshot(path, memory_integrity) {
                Ok(Some(restored)) => Ok(restored),
                Ok(None) => Err(VmmError::Snapshot(
                    "lazy restore requires a full non-diff snapshot with UFFD backing".into(),
                )),
                Err(error) => Err(VmmError::Snapshot(format!(
                    "lazy restore requested but unavailable: {error}"
                ))),
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn try_lazy_restore_full_snapshot(
    path: &str,
    memory_integrity: Option<&tarit_proto::MemoryIntegrity>,
) -> Result<Option<RestoredSnapshot>> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = open_snapshot_input(Path::new(path))?;
    let file_len = file
        .metadata()
        .map_err(|e| VmmError::Snapshot(format!("stat {path}: {e}")))?
        .len();
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .map_err(|e| VmmError::Snapshot(format!("read magic in {path}: {e}")))?;

    if &magic != b"VMSN" {
        snapshot_file_kind_from_header(&magic, None)
            .map_err(|e| VmmError::Snapshot(format!("{e} in {path}")))?;
        return Ok(None);
    };

    let mut hdr = [0u8; FULL_SNAPSHOT_REST_HEADER_LEN];
    file.read_exact(&mut hdr)
        .map_err(|e| VmmError::Snapshot(format!("read header in {path}: {e}")))?;
    let header = parse_full_snapshot_header(&hdr, file_len, path)?;
    if header.flags & FULL_SNAPSHOT_DIFF_FLAG != 0 {
        return Ok(None);
    }
    let layout = header.layout;

    let state_len: usize = layout
        .state_len
        .try_into()
        .map_err(|_| VmmError::Snapshot("state blob too large".into()))?;
    let mem_len: usize = layout
        .mem_len
        .try_into()
        .map_err(|_| VmmError::Snapshot("memory image too large".into()))?;

    file.seek(SeekFrom::Start(layout.state_offset))
        .map_err(|e| VmmError::Snapshot(format!("seek state in {path}: {e}")))?;
    let mut state_blob = vec![0u8; state_len];
    file.read_exact(&mut state_blob)
        .map_err(|e| VmmError::Snapshot(format!("read state in {path}: {e}")))?;
    let actual_state_crc = crc32fast::hash(&state_blob);
    if actual_state_crc != header.state_crc {
        return Err(VmmError::Snapshot(format!(
            "state CRC mismatch in {path}: got {actual_state_crc:#010x}, expected {:#010x}",
            header.state_crc
        )));
    }
    let chunk_integrity = if let Some(anchor) = memory_integrity {
        Some(load_authenticated_memory_manifest(
            anchor,
            &hdr,
            &state_blob,
            layout.mem_len,
        )?)
    } else {
        verify_ram_crc(&file, path, &layout, header.mem_crc)?;
        None
    };

    let mem = allocate_snapshot_memory(layout.mem_len, &state_blob)?;
    let lazy_restore = vmm_memory_backend::start_lazy_restore_with_integrity(
        mem.as_ptr() as *mut u8,
        mem_len,
        &file,
        layout.mem_offset,
        layout.mem_len,
        Some(mem.host_dirty_tracker()),
        chunk_integrity,
    )
    .map_err(|e| VmmError::Snapshot(format!("UFFD lazy restore: {e}")))?;
    mem.set_lazy_page_discard(lazy_restore.page_discard_for_fresh_mapping());

    log::info!(
        "restore: UFFD lazy full snapshot armed (mem_offset={}, mem_len={})",
        layout.mem_offset,
        layout.mem_len
    );
    Ok(Some(RestoredSnapshot {
        mem,
        state_blob,
        snapshot_version: header.version,
        lazy_restore: Some(lazy_restore),
    }))
}

/// One snapshot file's contents: a full base image, or a diff (parent + pages).
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
enum SnapshotContent {
    Full {
        mem: vmm_memory_backend::GuestMemory,
        state: Vec<u8>,
        version: u16,
    },
    Diff {
        parent: PathBuf,
        state: Vec<u8>,
        version: u16,
        pages: Vec<(u64, Vec<u8>)>,
    },
    /// Page-aligned diff: pages stay in `file` and are mapped or read on
    /// restore. `runs` are `(packed offset, page count)` in data order.
    AlignedDiff {
        parent: PathBuf,
        state: Vec<u8>,
        version: u16,
        file: std::fs::File,
        data_offset: u64,
        runs: Vec<(u64, u32)>,
    },
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn ensure_file_has_bytes(
    file_len: u64,
    offset: u64,
    len: u64,
    what: &str,
    path: &str,
) -> Result<()> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| VmmError::Snapshot(format!("{what} length overflow in {path}")))?;
    if end > file_len {
        return Err(VmmError::Snapshot(format!(
            "truncated {what} in {path}: need {end} bytes, got {file_len}"
        )));
    }
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn canonical_snapshot_tip(path: &str) -> Result<(PathBuf, PathBuf)> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|e| VmmError::Snapshot(format!("stat snapshot {path}: {e}")))?;
    if !metadata.file_type().is_file() {
        return Err(VmmError::Snapshot(format!(
            "snapshot tip must be a regular non-symlink file: {path}"
        )));
    }
    let tip = std::fs::canonicalize(path)
        .map_err(|e| VmmError::Snapshot(format!("canonicalize {path}: {e}")))?;
    let root = tip
        .parent()
        .ok_or_else(|| VmmError::Snapshot(format!("snapshot has no parent dir: {path}")))?
        .to_path_buf();
    Ok((tip, root))
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn resolve_snapshot_parent(parent: &str, snapshot_root: &Path) -> Result<PathBuf> {
    if parent.is_empty() {
        return Err(VmmError::Snapshot("empty diff parent path".into()));
    }
    let parent_path = Path::new(parent);
    let mut candidate = if parent_path.is_absolute() {
        parent_path.to_path_buf()
    } else {
        snapshot_root.join(parent_path)
    };
    // A chain released by the VMM is usually moved to its own directory; the
    // recorded parent path then points at the old location. Accept the file
    // of the same name beside the tip.
    if !candidate.exists() {
        if let Some(beside) = parent_path
            .file_name()
            .map(|name| snapshot_root.join(name))
            .filter(|beside| beside.exists())
        {
            candidate = beside;
        }
    }
    let metadata = std::fs::symlink_metadata(&candidate).map_err(|e| {
        VmmError::Snapshot(format!(
            "stat diff parent {}: {e}; keep every snapshot of a chain in one directory \
             under the names the VMM gave them",
            candidate.display()
        ))
    })?;
    if !metadata.file_type().is_file() {
        return Err(VmmError::Snapshot(format!(
            "diff parent must be a regular non-symlink file: {}",
            candidate.display()
        )));
    }
    let canonical = std::fs::canonicalize(&candidate).map_err(|e| {
        VmmError::Snapshot(format!(
            "canonicalize diff parent {}: {e}",
            candidate.display()
        ))
    })?;
    if !canonical.starts_with(snapshot_root) {
        return Err(VmmError::Snapshot(format!(
            "diff parent escapes snapshot root: {}",
            canonical.display()
        )));
    }
    Ok(canonical)
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
/// How a full snapshot's RAM image becomes guest memory.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum RamLoad {
    /// Read every byte into fresh anonymous memory.
    Copy,
    /// Map the page-aligned image privately; fails for unaligned images.
    Map,
}

/// xattr recording that a full snapshot's RAM image already matched its CRC.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const RAM_VERIFIED_XATTR: &std::ffi::CStr = c"user.tarit.ram-verified";

/// Check a full snapshot's RAM CRC once per file version.
///
/// The first restore of a snapshot verifies the image (reading only its data
/// extents, which also warms the page cache for the restore) and records the
/// file identity, layout and CRC in an xattr. Later restores of the same,
/// unmodified file skip the scan, which is what keeps restore and fan-out cost
/// independent of guest RAM size. Changing the file changes its mtime or
/// inode, and copies to other hosts usually drop the xattr, so both are
/// re-verified. A restore that cannot write the file (a read-only bind mount
/// in a jail) cannot record it; `vmm snapshot-verify --record` records it from
/// outside. This is corruption detection; authenticated snapshots use the
/// chunk manifest path instead.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn verify_ram_crc_once(
    file: &std::fs::File,
    path_display: &str,
    layout: &FullSnapshotLayout,
    expected_crc: u32,
) -> Result<()> {
    use std::os::fd::AsRawFd;

    let key = ram_verified_key(file, layout.mem_offset, layout.mem_len, expected_crc)
        .map_err(|e| VmmError::Snapshot(format!("stat {path_display}: {e}")))?;
    let mut recorded = [0u8; 160];
    // SAFETY: valid fd, NUL-terminated name, and a writable buffer of the
    // stated length; fgetxattr writes at most that many bytes.
    let n = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            RAM_VERIFIED_XATTR.as_ptr(),
            recorded.as_mut_ptr().cast(),
            recorded.len(),
        )
    };
    if n > 0 && &recorded[..n as usize] == key.as_bytes() {
        return Ok(());
    }

    verify_ram_crc(file, path_display, layout, expected_crc)?;
    // Failure (read-only file, no xattr support) only means the next restore
    // verifies again.
    let _ = set_ram_verified(file, &key);
    Ok(())
}

/// Check a RAM image against its CRC, reading only its data extents. Returns
/// how many bytes were read.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn verify_ram_crc(
    file: &std::fs::File,
    path_display: &str,
    layout: &FullSnapshotLayout,
    expected_crc: u32,
) -> Result<u64> {
    let actual = region_crc(
        file,
        layout.mem_offset,
        layout.mem_len,
        &mut vec![0u8; 1024 * 1024],
    )
    .map_err(|e| VmmError::Snapshot(format!("read mem in {path_display}: {e}")))?;
    check_ram_crc(actual.crc, expected_crc, path_display)?;
    Ok(actual.data_bytes)
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn check_ram_crc(actual: u32, expected: u32, path_display: &str) -> Result<()> {
    if actual != expected {
        return Err(VmmError::Snapshot(format!(
            "memory CRC mismatch in {path_display}: got {actual:#010x}, expected {expected:#010x}"
        )));
    }
    Ok(())
}

/// Identity of one version of a snapshot file's RAM or page data: device,
/// inode, length, mtime, layout and CRC.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn ram_verified_key(
    file: &std::fs::File,
    offset: u64,
    len: u64,
    crc: u32,
) -> std::io::Result<String> {
    use std::os::unix::fs::MetadataExt;

    let metadata = file.metadata()?;
    Ok(format!(
        "v1:{}:{}:{}:{}.{}:{offset}:{len}:{crc:08x}",
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
    ))
}

/// Set the verified-RAM xattr to `key`.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn set_ram_verified(file: &std::fs::File, key: &str) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    // SAFETY: valid fd, NUL-terminated name, readable value of stated length.
    let rc = unsafe {
        libc::fsetxattr(
            file.as_raw_fd(),
            RAM_VERIFIED_XATTR.as_ptr(),
            key.as_ptr().cast(),
            key.len(),
            0,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Record that a snapshot writer produced this exact file version from bytes
/// it CRC'd itself, so restores (including many concurrent forks of a fresh
/// snapshot) skip the one-time scan. Call after the last data write. Best
/// effort: without xattr support the first restore verifies instead.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn record_ram_verified(file: &std::fs::File, offset: u64, len: u64, crc: u32) {
    if let Ok(key) = ram_verified_key(file, offset, len, crc) {
        let _ = set_ram_verified(file, &key);
    }
}

/// What [`verify_full_snapshot`] checked.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotVerification {
    /// Length of the RAM image.
    pub mem_len: u64,
    /// RAM bytes read; the rest of the image is holes, which read as zeros.
    pub data_bytes: u64,
    /// Whether the file is now marked verified for restores.
    pub recorded: bool,
    /// A version 1 file with no compatibility manifest: restores accept it,
    /// but nothing in it proves the state ABI matches this VMM.
    pub legacy_without_manifest: bool,
}

/// Verify a full (VMSN) snapshot file as a restore does: header, state CRC,
/// compatibility with this VMM (state ABI, architecture, CPU template) and
/// RAM CRC. The RAM check reads only the image's data extents.
///
/// With `record`, also mark this version of the file verified, under the key
/// restores check, so a later mapped restore of it skips the RAM scan even
/// where it cannot write the file (a read-only bind mount in a jail). That
/// needs write access to the file; failing to record is an error. Nothing is
/// recorded unless every check passes.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
pub fn verify_full_snapshot(path: &Path, record: bool) -> Result<SnapshotVerification> {
    use std::io::Read;

    let path_display = path.display().to_string();
    let mut file = open_snapshot_input(path)?;
    let file_len = file
        .metadata()
        .map_err(|e| VmmError::Snapshot(format!("stat {path_display}: {e}")))?
        .len();
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .map_err(|e| VmmError::Snapshot(format!("read magic in {path_display}: {e}")))?;
    if &magic != b"VMSN" {
        return Err(VmmError::Snapshot(format!(
            "{path_display} is not a full (VMSN) snapshot; only full snapshots can be verified"
        )));
    }
    let (header, state) = read_full_snapshot_state(&mut file, file_len, &path_display)?;
    // A file with intact checksums is still useless to a VMM that cannot
    // restore its state, so answer that too, before the RAM scan.
    let (_, _, compatibility) = decode_state_blob(&state).ok_or_else(|| {
        VmmError::Snapshot(format!(
            "{path_display}: snapshot state blob is malformed or unsupported"
        ))
    })?;
    validate_snapshot_compatibility(header.version, compatibility.as_ref())?;
    let layout = header.layout;
    if record && !layout.mem_offset.is_multiple_of(4096) {
        return Err(VmmError::Snapshot(format!(
            "RAM image in {path_display} is not page aligned, so restores never map it; \
             nothing to record"
        )));
    }
    // Keyed before the scan: if the file changes meanwhile, its mtime no
    // longer matches and restores verify it again.
    let key = ram_verified_key(&file, layout.mem_offset, layout.mem_len, header.mem_crc)
        .map_err(|e| VmmError::Snapshot(format!("stat {path_display}: {e}")))?;
    let data_bytes = verify_ram_crc(&file, &path_display, &layout, header.mem_crc)?;
    if record {
        set_ram_verified(&file, &key).map_err(|e| {
            VmmError::Snapshot(format!(
                "record {} on {path_display}: {e}",
                RAM_VERIFIED_XATTR.to_string_lossy()
            ))
        })?;
    }
    Ok(SnapshotVerification {
        mem_len: layout.mem_len,
        data_bytes,
        recorded: record,
        legacy_without_manifest: compatibility.is_none(),
    })
}

/// Read a full snapshot's header (after its magic) and its state blob, and
/// check the state CRC.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn read_full_snapshot_state(
    file: &mut std::fs::File,
    file_len: u64,
    path_display: &str,
) -> Result<(FullSnapshotHeader, Vec<u8>)> {
    use std::io::{Read, Seek, SeekFrom};

    let mut hdr = [0u8; FULL_SNAPSHOT_REST_HEADER_LEN];
    file.read_exact(&mut hdr)
        .map_err(|e| VmmError::Snapshot(format!("read header in {path_display}: {e}")))?;
    let header = parse_full_snapshot_header(&hdr, file_len, path_display)?;
    let state_len = usize::try_from(header.layout.state_len)
        .map_err(|_| VmmError::Snapshot("state blob too large".into()))?;
    let mut state = vec![0u8; state_len];
    file.seek(SeekFrom::Start(header.layout.state_offset))
        .map_err(|e| VmmError::Snapshot(format!("seek state in {path_display}: {e}")))?;
    file.read_exact(&mut state)
        .map_err(|e| VmmError::Snapshot(format!("read state in {path_display}: {e}")))?;
    let actual_state_crc = crc32fast::hash(&state);
    if actual_state_crc != header.state_crc {
        return Err(VmmError::Snapshot(format!(
            "state CRC mismatch in {path_display}: got {actual_state_crc:#010x}, expected {:#010x}",
            header.state_crc
        )));
    }
    Ok((header, state))
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn read_snapshot_with(
    path: &Path,
    snapshot_root: &Path,
    ram_load: RamLoad,
) -> Result<SnapshotContent> {
    use std::io::{Read, Seek};

    let path_display = path.display().to_string();
    let mut file = open_snapshot_input(path)?;
    let file_len = file
        .metadata()
        .map_err(|e| VmmError::Snapshot(format!("stat {path_display}: {e}")))?
        .len();
    let rd = |f: &mut std::fs::File, buf: &mut [u8], what: &str| -> Result<()> {
        f.read_exact(buf)
            .map_err(|e| VmmError::Snapshot(format!("{what} in {path_display}: {e}")))
    };
    let mut magic = [0u8; 4];
    rd(&mut file, &mut magic, "read magic")?;

    if &magic == b"VMSN" {
        let (header, state) = read_full_snapshot_state(&mut file, file_len, &path_display)?;
        let layout = header.layout;
        let mem_len = usize::try_from(layout.mem_len)
            .map_err(|_| VmmError::Snapshot("memory image too large".into()))?;
        if ram_load == RamLoad::Map {
            if !layout.mem_offset.is_multiple_of(4096) {
                return Err(VmmError::Snapshot(format!(
                    "RAM image in {path_display} is not page aligned"
                )));
            }
            verify_ram_crc_once(&file, &path_display, &layout, header.mem_crc)?;
            // The packed RAM image is the same for every layout; the state
            // says whether it is a virtio-mem boot/aperture split.
            let mem = allocate_snapshot_memory(layout.mem_len, &state)?;
            mem.map_file_private(&file, layout.mem_offset)
                .map_err(|e| VmmError::Memory(e.to_string()))?;
            return Ok(SnapshotContent::Full {
                mem,
                state,
                version: header.version,
            });
        }
        let mem = allocate_snapshot_memory(layout.mem_len, &state)?;
        let mem_slice: &mut [u8] = {
            // SAFETY: `mem` was just allocated with `mem_len` bytes and is owned here.
            unsafe { std::slice::from_raw_parts_mut(mem.as_ptr() as *mut u8, mem_len) }
        };
        let image = RegionInto::ZeroedMemory(mem_slice);
        let read = read_region(&file, layout.mem_offset, layout.mem_len, image)
            .map_err(|e| VmmError::Snapshot(format!("read mem in {path_display}: {e}")))?;
        check_ram_crc(read.crc, header.mem_crc, &path_display)?;
        Ok(SnapshotContent::Full {
            mem,
            state,
            version: header.version,
        })
    } else if &magic == b"VMSD" {
        let mut u16b = [0u8; 2];
        rd(&mut file, &mut u16b, "read version")?;
        let version = u16::from_le_bytes(u16b);
        if !matches!(version, LEGACY_SNAPSHOT_VERSION | SNAPSHOT_VERSION) {
            return Err(VmmError::Snapshot(format!(
                "unsupported VMSD version {version} in {path_display}"
            )));
        }
        let mut u32b = [0u8; 4];
        rd(&mut file, &mut u32b, "read parent_len")?;
        let parent_len = u64::from(u32::from_le_bytes(u32b));
        if parent_len > MAX_DIFF_PARENT_PATH_BYTES {
            return Err(VmmError::Snapshot("parent path too long".into()));
        }
        ensure_file_has_bytes(
            file_len,
            file.stream_position().unwrap_or(file_len),
            parent_len,
            "parent path",
            &path_display,
        )?;
        let parent_len = usize::try_from(parent_len)
            .map_err(|_| VmmError::Snapshot("parent path too long".into()))?;
        let mut pbuf = vec![0u8; parent_len];
        rd(&mut file, &mut pbuf, "read parent")?;
        let parent = std::str::from_utf8(&pbuf).map_err(|e| {
            VmmError::Snapshot(format!("parent path is not UTF-8 in {path_display}: {e}"))
        })?;
        let parent = resolve_snapshot_parent(parent, snapshot_root)?;
        let mut u64b = [0u8; 8];
        rd(&mut file, &mut u64b, "read state_len")?;
        let state_len = u64::from_le_bytes(u64b);
        if state_len > MAX_SNAPSHOT_STATE_BYTES {
            return Err(VmmError::Snapshot(format!(
                "state blob too large in {path_display}: {state_len} bytes"
            )));
        }
        rd(&mut file, &mut u32b, "read state_crc")?;
        let state_crc = u32::from_le_bytes(u32b);
        ensure_file_has_bytes(
            file_len,
            file.stream_position().unwrap_or(file_len),
            state_len,
            "state blob",
            &path_display,
        )?;
        let state_len = usize::try_from(state_len)
            .map_err(|_| VmmError::Snapshot("state blob too large".into()))?;
        let mut state = vec![0u8; state_len];
        rd(&mut file, &mut state, "read state")?;
        let actual_state_crc = crc32fast::hash(&state);
        if actual_state_crc != state_crc {
            return Err(VmmError::Snapshot(format!(
                "state CRC mismatch in {path_display}: got {actual_state_crc:#010x}, expected {state_crc:#010x}"
            )));
        }
        rd(&mut file, &mut u32b, "read n_pages")?;
        let n_pages = usize::try_from(u32::from_le_bytes(u32b))
            .map_err(|_| VmmError::Snapshot("too many diff pages".into()))?;
        if n_pages > MAX_DIFF_PAGES {
            return Err(VmmError::Snapshot(format!(
                "too many diff pages in {path_display}: {n_pages}"
            )));
        }
        let min_page_headers = u64::try_from(n_pages)
            .ok()
            .and_then(|n| n.checked_mul(12))
            .ok_or_else(|| VmmError::Snapshot("diff page header length overflow".into()))?;
        ensure_file_has_bytes(
            file_len,
            file.stream_position().unwrap_or(file_len),
            min_page_headers,
            "diff page headers",
            &path_display,
        )?;
        let mut pages = Vec::with_capacity(n_pages);
        let mut total_page_bytes: u64 = 0;
        for _ in 0..n_pages {
            rd(&mut file, &mut u64b, "read page gpa")?;
            let gpa = u64::from_le_bytes(u64b);
            rd(&mut file, &mut u32b, "read page len")?;
            let len = u64::from(u32::from_le_bytes(u32b));
            if len > MAX_DIFF_PAGE_BYTES {
                return Err(VmmError::Snapshot("diff page too large".into()));
            }
            ensure_file_has_bytes(
                file_len,
                file.stream_position().unwrap_or(file_len),
                len,
                "diff page bytes",
                &path_display,
            )?;
            let end = gpa
                .checked_add(len)
                .ok_or_else(|| VmmError::Snapshot("diff page GPA overflow".into()))?;
            if end > crate::config::MAX_MEMORY_BYTES {
                return Err(VmmError::Snapshot(format!(
                    "diff page outside maximum guest memory in {path_display}: end={end}"
                )));
            }
            let len = usize::try_from(len)
                .map_err(|_| VmmError::Snapshot("diff page too large".into()))?;
            total_page_bytes = validate_diff_payload_budget(total_page_bytes, len)?;
            let mut bytes = vec![0u8; len];
            rd(&mut file, &mut bytes, "read page bytes")?;
            pages.push((gpa, bytes));
        }
        let consumed = file
            .stream_position()
            .map_err(|e| VmmError::Snapshot(format!("tell {path_display}: {e}")))?;
        if consumed != file_len {
            return Err(VmmError::Snapshot(format!(
                "diff snapshot has trailing data: parsed {consumed} of {file_len} bytes"
            )));
        }
        Ok(SnapshotContent::Diff {
            parent,
            state,
            version,
            pages,
        })
    } else if &magic == ALIGNED_DIFF_MAGIC {
        read_aligned_diff(file, file_len, &path_display, snapshot_root)
    } else {
        Err(VmmError::Snapshot(format!("bad magic in {path_display}")))
    }
}

/// Parse a page-aligned diff after its magic. The run index is CRC-checked
/// and validated here; page data is CRC-checked once per file version.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn read_aligned_diff(
    mut file: std::fs::File,
    file_len: u64,
    path_display: &str,
    snapshot_root: &Path,
) -> Result<SnapshotContent> {
    use std::io::{Read, Seek};

    let rd = |f: &mut std::fs::File, buf: &mut [u8], what: &str| -> Result<()> {
        f.read_exact(buf)
            .map_err(|e| VmmError::Snapshot(format!("{what} in {path_display}: {e}")))
    };
    let mut u16b = [0u8; 2];
    let mut u32b = [0u8; 4];
    let mut u64b = [0u8; 8];
    rd(&mut file, &mut u16b, "read version")?;
    let version = u16::from_le_bytes(u16b);
    if !matches!(version, LEGACY_SNAPSHOT_VERSION | SNAPSHOT_VERSION) {
        return Err(VmmError::Snapshot(format!(
            "unsupported VMSA version {version} in {path_display}"
        )));
    }
    rd(&mut file, &mut u32b, "read parent_len")?;
    let parent_len = u64::from(u32::from_le_bytes(u32b));
    if parent_len > MAX_DIFF_PARENT_PATH_BYTES {
        return Err(VmmError::Snapshot("parent path too long".into()));
    }
    let position = |f: &mut std::fs::File| f.stream_position().unwrap_or(file_len);
    ensure_file_has_bytes(
        file_len,
        position(&mut file),
        parent_len,
        "parent path",
        path_display,
    )?;
    let mut pbuf = vec![0u8; parent_len as usize];
    rd(&mut file, &mut pbuf, "read parent")?;
    let parent = std::str::from_utf8(&pbuf).map_err(|e| {
        VmmError::Snapshot(format!("parent path is not UTF-8 in {path_display}: {e}"))
    })?;
    let parent = resolve_snapshot_parent(parent, snapshot_root)?;

    rd(&mut file, &mut u64b, "read state_len")?;
    let state_len = u64::from_le_bytes(u64b);
    if state_len > MAX_SNAPSHOT_STATE_BYTES {
        return Err(VmmError::Snapshot(format!(
            "state blob too large in {path_display}: {state_len} bytes"
        )));
    }
    rd(&mut file, &mut u32b, "read state_crc")?;
    let state_crc = u32::from_le_bytes(u32b);
    ensure_file_has_bytes(
        file_len,
        position(&mut file),
        state_len,
        "state blob",
        path_display,
    )?;
    let mut state = vec![0u8; state_len as usize];
    rd(&mut file, &mut state, "read state")?;
    let actual_state_crc = crc32fast::hash(&state);
    if actual_state_crc != state_crc {
        return Err(VmmError::Snapshot(format!(
            "state CRC mismatch in {path_display}: got {actual_state_crc:#010x}, expected {state_crc:#010x}"
        )));
    }

    rd(&mut file, &mut u32b, "read run count")?;
    let run_count = u32::from_le_bytes(u32b) as usize;
    if run_count > MAX_DIFF_PAGES {
        return Err(VmmError::Snapshot(format!(
            "too many diff runs in {path_display}: {run_count}"
        )));
    }
    rd(&mut file, &mut u32b, "read index_crc")?;
    let index_crc = u32::from_le_bytes(u32b);
    let index_len = (run_count * DIFF_RUN_ENTRY_BYTES) as u64;
    ensure_file_has_bytes(
        file_len,
        position(&mut file),
        index_len,
        "run index",
        path_display,
    )?;
    let mut index = vec![0u8; index_len as usize];
    rd(&mut file, &mut index, "read run index")?;
    if crc32fast::hash(&index) != index_crc {
        return Err(VmmError::Snapshot(format!(
            "run index CRC mismatch in {path_display}"
        )));
    }
    rd(&mut file, &mut u32b, "read data_crc")?;
    let data_crc = u32::from_le_bytes(u32b);

    let mut runs = Vec::with_capacity(run_count);
    let mut data_pages = 0u64;
    let mut previous_end = 0u64;
    for entry in index.as_chunks::<DIFF_RUN_ENTRY_BYTES>().0 {
        let offset = u64::from_le_bytes(entry[..8].try_into().expect("8-byte offset"));
        let pages = u32::from_le_bytes(entry[8..].try_into().expect("4-byte count"));
        let end = u64::from(pages)
            .checked_mul(DIFF_PAGE_BYTES as u64)
            .and_then(|len| offset.checked_add(len))
            .ok_or_else(|| VmmError::Snapshot("diff run overflow".into()))?;
        if pages == 0
            || pages > MAX_DIFF_RUN_PAGES
            || !offset.is_multiple_of(DIFF_PAGE_BYTES as u64)
            || offset < previous_end
            || end > crate::config::MAX_MEMORY_BYTES
        {
            return Err(VmmError::Snapshot(format!(
                "invalid diff run 0x{offset:x}+{pages} pages in {path_display}"
            )));
        }
        previous_end = end;
        data_pages += u64::from(pages);
        runs.push((offset, pages));
    }

    let data_offset = position(&mut file).next_multiple_of(DIFF_PAGE_BYTES as u64);
    let data_len = data_pages * DIFF_PAGE_BYTES as u64;
    if data_offset.checked_add(data_len) != Some(file_len) {
        return Err(VmmError::Snapshot(format!(
            "diff data length mismatch in {path_display}: {data_pages} pages at {data_offset}, file is {file_len} bytes"
        )));
    }
    let data_layout = FullSnapshotLayout {
        state_offset: 0,
        state_len: 0,
        mem_offset: data_offset,
        mem_len: data_len,
    };
    verify_ram_crc_once(&file, path_display, &data_layout, data_crc)?;
    Ok(SnapshotContent::AlignedDiff {
        parent,
        state,
        version,
        file,
        data_offset,
        runs,
    })
}

/// Reconstruct the guest memory + tip state for a snapshot that may be the tip
/// of a diff chain: follow parent pointers to the base full snapshot, load it,
/// then apply each diff's dirty pages in base→tip order. Returns the memory and
/// the tip snapshot's state blob (so restore uses the checkpoint's vCPU state).
/// Iterative (not recursive) so a chain of hundreds of diffs can't overflow.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn load_snapshot_chain(path: &str) -> Result<(vmm_memory_backend::GuestMemory, Vec<u8>, u16)> {
    load_snapshot_chain_with(path, RamLoad::Copy)
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn load_snapshot_chain_with(
    path: &str,
    ram_load: RamLoad,
) -> Result<(vmm_memory_backend::GuestMemory, Vec<u8>, u16)> {
    use std::os::unix::fs::FileExt as _;

    enum ChainDiff {
        Pages(Vec<(u64, Vec<u8>)>),
        Aligned {
            file: std::fs::File,
            data_offset: u64,
            runs: Vec<(u64, u32)>,
        },
    }

    // Follow the chain tip→base, collecting each diff's state and pages.
    let mut diffs: Vec<(u16, Vec<u8>, ChainDiff)> = Vec::new();
    let mut chain_page_bytes = 0u64;
    let (mut cur, snapshot_root) = canonical_snapshot_tip(path)?;
    let mut seen = std::collections::HashSet::new();
    let (mem, base_state, base_version) = loop {
        if seen.len() >= MAX_DIFF_CHAIN_DEPTH {
            return Err(VmmError::Snapshot("snapshot chain too deep".into()));
        }
        if !seen.insert(cur.clone()) {
            return Err(VmmError::Snapshot("snapshot chain cycle".into()));
        }
        match read_snapshot_with(&cur, &snapshot_root, ram_load)? {
            SnapshotContent::Full {
                mem,
                state,
                version,
            } => break (mem, state, version),
            SnapshotContent::Diff {
                parent,
                state,
                version,
                pages,
            } => {
                for (_, bytes) in &pages {
                    chain_page_bytes = validate_diff_payload_budget(chain_page_bytes, bytes.len())?;
                }
                diffs.push((version, state, ChainDiff::Pages(pages)));
                cur = parent;
            }
            SnapshotContent::AlignedDiff {
                parent,
                state,
                version,
                file,
                data_offset,
                runs,
            } => {
                diffs.push((
                    version,
                    state,
                    ChainDiff::Aligned {
                        file,
                        data_offset,
                        runs,
                    },
                ));
                cur = parent;
            }
        }
    };
    // The tip is the first diff collected (or the base if no diffs).
    let (tip_version, tip_state) = diffs
        .first()
        .map(|(version, state, _)| (*version, state.clone()))
        .unwrap_or((base_version, base_state));

    // Resolve every page to its newest version: walk tip→base and skip pages
    // a newer diff already supplied, so overwritten pages are never touched.
    let mem_bytes = usize::try_from(mem.size_bytes)
        .map_err(|_| VmmError::Memory("restored memory too large".into()))?;
    let mem_slice: &mut [u8] = {
        // SAFETY: `mem` is owned here and sized `mem_bytes`; we only write
        // in-range. Mapping file ranges over it keeps the same addresses.
        unsafe { std::slice::from_raw_parts_mut(mem.as_ptr() as *mut u8, mem_bytes) }
    };
    let page_count = mem_bytes.div_ceil(DIFF_PAGE_BYTES);
    let mut covered = vec![0u64; page_count.div_ceil(64)];
    let is_covered = |covered: &[u64], page: usize| covered[page / 64] & (1 << (page % 64)) != 0;
    let cover = |covered: &mut [u64], page: usize| covered[page / 64] |= 1 << (page % 64);

    for (_, _, diff) in &diffs {
        match diff {
            ChainDiff::Pages(pages) => {
                for (gpa, bytes) in pages {
                    validate_diff_page_range(*gpa, bytes.len(), mem_bytes)?;
                    let start = usize::try_from(*gpa)
                        .map_err(|_| VmmError::Snapshot("diff page GPA too large".into()))?;
                    for (index, chunk) in bytes.chunks(DIFF_PAGE_BYTES).enumerate() {
                        let at = start + index * DIFF_PAGE_BYTES;
                        let page = at / DIFF_PAGE_BYTES;
                        if at.is_multiple_of(DIFF_PAGE_BYTES) && is_covered(&covered, page) {
                            continue;
                        }
                        mem_slice[at..at + chunk.len()].copy_from_slice(chunk);
                        if at.is_multiple_of(DIFF_PAGE_BYTES) && chunk.len() == DIFF_PAGE_BYTES {
                            cover(&mut covered, page);
                        }
                    }
                }
            }
            ChainDiff::Aligned {
                file,
                data_offset,
                runs,
            } => {
                let mut data_page = 0u64;
                for &(offset, pages) in runs {
                    let run_len = pages as usize * DIFF_PAGE_BYTES;
                    validate_diff_page_range(offset, run_len, mem_bytes)?;
                    let first = offset as usize / DIFF_PAGE_BYTES;
                    let mut k = 0usize;
                    while k < pages as usize {
                        if is_covered(&covered, first + k) {
                            k += 1;
                            continue;
                        }
                        let begin = k;
                        while k < pages as usize && !is_covered(&covered, first + k) {
                            cover(&mut covered, first + k);
                            k += 1;
                        }
                        let ram_offset = ((first + begin) * DIFF_PAGE_BYTES) as u64;
                        let file_offset =
                            data_offset + (data_page + begin as u64) * DIFF_PAGE_BYTES as u64;
                        let len = (k - begin) * DIFF_PAGE_BYTES;
                        if ram_load == RamLoad::Map && k - begin >= MAP_MIN_RUN_PAGES {
                            mem.map_file_range_private(file, file_offset, ram_offset, len as u64)
                                .map_err(|e| VmmError::Memory(e.to_string()))?;
                        } else {
                            let at = ram_offset as usize;
                            file.read_exact_at(&mut mem_slice[at..at + len], file_offset)
                                .map_err(|e| VmmError::Snapshot(format!("read diff pages: {e}")))?;
                        }
                    }
                    data_page += u64::from(pages);
                }
            }
        }
    }
    Ok((mem, tip_state, tip_version))
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct VcpuStateSave {
    pub rip: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub rsi: u64,
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
    pub apic_base: u64,
}

/// On-disk snapshot state blob (postcard-encoded). A single owned definition is
/// used for both serialize (snapshot) and deserialize (restore) so the two
/// halves cannot silently drift out of sync.
///
/// `vcpu_full` carries the postcard-serialized [`crate::vcpu_setup::VcpuFullState`]
/// captured from the running vCPU while paused (REGS/SREGS/FPU/XSAVE/XCRS/MSRS/
/// LAPIC/MP_STATE/VCPU_EVENTS). It is `None` for a fast-boot blob (no vCPU has
/// run yet) and `Some` for a snapshot of a live VM, which is what lets restore
/// reconstruct a *running* guest rather than just its memory.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct StateBlob {
    pub entry: u64,
    pub mem_size: u64,
    pub vcpu: VcpuStateSave,
    pub kernel_path: String,
    pub cmdline: String,
    pub vcpus: u64,
    pub volumes: Vec<crate::config::VolumeConfig>,
    pub net: Vec<crate::config::NetConfig>,
    pub vcpu_full: Option<Vec<u8>>,
    /// Postcard-serialized [`crate::vcpu_setup::VcpuFullState`] for each AP vCPU
    /// (id 1..N) in id order — SMP snapshot (phase B). Empty for a uniprocessor
    /// VM, so old single-vCPU blobs restore unchanged.
    #[serde(default)]
    pub vcpu_full_aps: Vec<Vec<u8>>,
    /// Postcard-serialized [`crate::kvm::VmFullState`] — the in-kernel IRQCHIP
    /// (PIC+IOAPIC), PIT, and kvmclock. `None` for a fast-boot blob.
    pub vm_full: Option<Vec<u8>>,
    /// 16550 UART register state (IER/LCR/divisor/...), so a restored serial
    /// re-arms the guest's RX interrupt and `exec` works after restore.
    #[serde(default)]
    pub serial: vmm_devices::serial::SerialState,
    #[serde(default)]
    pub virtio_blk: Vec<Vec<u8>>,
    #[serde(default)]
    pub virtio_net: Vec<Vec<u8>>,
    /// virtio-vsock transport state and active stream metadata. Streams are not
    /// resurrected; restore injects RSTs so the guest agent re-dials.
    #[serde(default)]
    pub vsock: Option<vmm_devices::virtio::vsock::VirtioVsockMmioState>,
    /// Encoded in a framed trailer so historical postcard field order remains
    /// unchanged.
    #[serde(skip)]
    pub serial_runtime: Option<vmm_devices::serial::SerialRuntimeState>,
    /// virtio-rng queue state, also in a framed trailer. Older snapshots have
    /// none and restore a fresh device.
    #[serde(skip)]
    pub rng: Option<vmm_devices::virtio::rng_transport::VirtioRngMmioState>,
    /// virtio-mem plug state of a hotplug-ready VM, also in a framed trailer
    /// (after the rng one). Its presence selects the boot/aperture layout.
    #[serde(skip)]
    pub virtio_mem: Option<vmm_devices::virtio::mem::VirtioMemMmioState>,
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn decode_snapshot_component<T>(encoded: Option<&[u8]>, name: &str) -> Result<Option<T>>
where
    T: serde::de::DeserializeOwned,
{
    encoded
        .map(|bytes| {
            postcard::from_bytes(bytes).map(Some).map_err(|error| {
                VmmError::Snapshot(format!("snapshot {name} state is malformed: {error}"))
            })
        })
        .unwrap_or(Ok(None))
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn validate_restored_runtime_shape(
    saved: &StateBlob,
    has_balloon: bool,
    has_vcpu: bool,
    has_vm: bool,
    ap_states: usize,
    vcpus: u8,
) -> Result<()> {
    if !has_vcpu {
        if has_vm
            || ap_states != 0
            || !saved.virtio_blk.is_empty()
            || !saved.virtio_net.is_empty()
            || saved.vsock.is_some()
            || has_balloon
            || saved.virtio_mem.is_some()
        {
            return Err(VmmError::Snapshot(
                "memory-only snapshot contains partial live runtime state".into(),
            ));
        }
        return Ok(());
    }
    if !has_vm {
        return Err(VmmError::Snapshot(
            "live snapshot is missing in-kernel VM state".into(),
        ));
    }
    let expected_aps = usize::from(vcpus.saturating_sub(1));
    if ap_states != expected_aps {
        return Err(VmmError::Snapshot(format!(
            "live snapshot AP state count mismatch: expected {expected_aps}, got {ap_states}"
        )));
    }
    if saved.virtio_blk.len() != saved.volumes.len() {
        return Err(VmmError::Snapshot(format!(
            "live snapshot block state count mismatch: expected {}, got {}",
            saved.volumes.len(),
            saved.virtio_blk.len()
        )));
    }
    if saved.virtio_net.len() != saved.net.len() {
        return Err(VmmError::Snapshot(format!(
            "live snapshot network state count mismatch: expected {}, got {}",
            saved.net.len(),
            saved.virtio_net.len()
        )));
    }
    if saved.vsock.is_none() {
        return Err(VmmError::Snapshot(
            "live snapshot is missing virtio-vsock state".into(),
        ));
    }
    if !has_balloon {
        return Err(VmmError::Snapshot(
            "live snapshot is missing virtio-balloon state".into(),
        ));
    }
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const BALLOON_STATE_TRAILER_MAGIC: &[u8; 8] = b"TRTBLN01";

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const COMPATIBILITY_TRAILER_MAGIC: &[u8; 8] = b"TRTCMP01";
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const SERIAL_STATE_TRAILER_MAGIC: &[u8; 8] = b"TRTSER01";
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const RNG_STATE_TRAILER_MAGIC: &[u8; 8] = b"TRTRNG01";
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const VIRTIO_MEM_STATE_TRAILER_MAGIC: &[u8; 8] = b"VMEM0001";
#[cfg(all(
    target_arch = "x86_64",
    target_os = "linux",
    feature = "boot",
    not(feature = "test-incompatible-snapshot-abi")
))]
const SNAPSHOT_STATE_ABI: u16 = 1;
#[cfg(all(
    target_arch = "x86_64",
    target_os = "linux",
    feature = "boot",
    feature = "test-incompatible-snapshot-abi"
))]
const SNAPSHOT_STATE_ABI: u16 = 2;
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
const DEVICE_MODEL_ABI: u16 = 2;

/// Compatibility boundary for state that is meaningful only to a matching
/// VMM implementation. The outer file version protects framing; these fields
/// protect the KVM/device state carried inside that framing.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct SnapshotCompatibility {
    state_abi: u16,
    device_model_abi: u16,
    architecture: String,
    cpu_template: String,
    cpu_template_digest: String,
    writer_version: String,
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
impl SnapshotCompatibility {
    fn current() -> std::result::Result<Self, postcard::Error> {
        use sha2::{Digest as _, Sha256};

        let template = crate::cpu_template::CpuTemplate::bare();
        let encoded = postcard::to_allocvec(&template)?;
        Ok(Self {
            state_abi: SNAPSHOT_STATE_ABI,
            device_model_abi: DEVICE_MODEL_ABI,
            architecture: std::env::consts::ARCH.into(),
            cpu_template: template.name,
            cpu_template_digest: format!("sha256:{:x}", Sha256::digest(encoded)),
            writer_version: env!("CARGO_PKG_VERSION").into(),
        })
    }

    fn validate(&self) -> Result<()> {
        let current = Self::current().map_err(|error| {
            VmmError::Snapshot(format!("compute snapshot compatibility: {error}"))
        })?;
        if self.state_abi != current.state_abi {
            return Err(VmmError::Snapshot(format!(
                "incompatible snapshot state ABI: snapshot={}, VMM={}",
                self.state_abi, current.state_abi
            )));
        }
        if self.device_model_abi != current.device_model_abi {
            return Err(VmmError::Snapshot(format!(
                "incompatible snapshot device-model ABI: snapshot={}, VMM={}",
                self.device_model_abi, current.device_model_abi
            )));
        }
        if self.architecture != current.architecture {
            return Err(VmmError::Snapshot(format!(
                "incompatible snapshot architecture: snapshot={}, VMM={}",
                self.architecture, current.architecture
            )));
        }
        if self.cpu_template != current.cpu_template
            || self.cpu_template_digest != current.cpu_template_digest
        {
            return Err(VmmError::Snapshot(format!(
                "incompatible snapshot CPU template: snapshot={} ({}), VMM={} ({})",
                self.cpu_template,
                self.cpu_template_digest,
                current.cpu_template,
                current.cpu_template_digest
            )));
        }
        Ok(())
    }
}

/// What snapshots this VMM build reads and writes, and which guest agent it
/// accepts. An orchestrator compares this between the running and the new
/// VMM binary before an upgrade; `vmm compat` prints it.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CompatibilityReport {
    pub vmm_version: String,
    /// Snapshot file versions a restore accepts.
    pub snapshot_versions_read: Vec<u16>,
    /// Snapshot file version this build writes.
    pub snapshot_version_written: u16,
    /// KVM and device state ABI; a restore requires an exact match.
    pub state_abi: u16,
    pub device_model_abi: u16,
    pub architecture: String,
    pub cpu_template: String,
    pub cpu_template_digest: String,
    /// Guest agent privileged transport this build requires.
    pub agent_transport: u32,
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
pub fn compatibility_report() -> Result<CompatibilityReport> {
    let current = SnapshotCompatibility::current()
        .map_err(|error| VmmError::Snapshot(format!("compute snapshot compatibility: {error}")))?;
    Ok(CompatibilityReport {
        vmm_version: current.writer_version,
        snapshot_versions_read: vec![LEGACY_SNAPSHOT_VERSION, SNAPSHOT_VERSION],
        snapshot_version_written: SNAPSHOT_VERSION,
        state_abi: current.state_abi,
        device_model_abi: current.device_model_abi,
        architecture: current.architecture,
        cpu_template: current.cpu_template,
        cpu_template_digest: current.cpu_template_digest,
        agent_transport: AGENT_TRANSPORT_VERSION,
    })
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn validate_snapshot_compatibility(
    snapshot_version: u16,
    compatibility: Option<&SnapshotCompatibility>,
) -> Result<()> {
    if let Some(compatibility) = compatibility {
        return compatibility.validate();
    }
    if snapshot_version >= SNAPSHOT_VERSION {
        return Err(VmmError::Snapshot(
            "snapshot compatibility manifest is missing".into(),
        ));
    }
    log::warn!("restore: accepting a legacy snapshot without an internal compatibility manifest");
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn decode_trailer<'a, T: serde::de::DeserializeOwned>(
    trailing: &'a [u8],
    magic: &[u8; 8],
) -> Option<(T, &'a [u8])> {
    if trailing.len() < magic.len() + 4 || &trailing[..magic.len()] != magic {
        return None;
    }
    let length_offset = magic.len();
    let payload_len =
        u32::from_le_bytes(trailing[length_offset..length_offset + 4].try_into().ok()?) as usize;
    let payload_start = length_offset + 4;
    let payload_end = payload_start.checked_add(payload_len)?;
    let payload = trailing.get(payload_start..payload_end)?;
    Some((
        postcard::from_bytes(payload).ok()?,
        trailing.get(payload_end..)?,
    ))
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn decode_state_blob(
    bytes: &[u8],
) -> Option<(
    StateBlob,
    Option<vmm_devices::virtio::balloon::VirtioBalloonMmioState>,
    Option<SnapshotCompatibility>,
)> {
    let (mut blob, mut trailing) = postcard::take_from_bytes::<StateBlob>(bytes).ok()?;
    // Full live snapshots may pad the state area with zeroes so the following
    // RAM extent is block-aligned and can be range-reflinked from the pre-copy
    // stage. Zero padding is semantically empty and covered by the state CRC.
    if trailing.iter().all(|byte| *byte == 0) {
        return Some((blob, None, None));
    }
    let mut balloon = None;
    if trailing.starts_with(BALLOON_STATE_TRAILER_MAGIC) {
        let (decoded, remaining) = decode_trailer(trailing, BALLOON_STATE_TRAILER_MAGIC)?;
        balloon = Some(decoded);
        trailing = remaining;
    }
    if trailing.starts_with(SERIAL_STATE_TRAILER_MAGIC) {
        let (decoded, remaining) = decode_trailer(trailing, SERIAL_STATE_TRAILER_MAGIC)?;
        blob.serial_runtime = Some(decoded);
        trailing = remaining;
    }
    if trailing.starts_with(RNG_STATE_TRAILER_MAGIC) {
        let (decoded, remaining) = decode_trailer(trailing, RNG_STATE_TRAILER_MAGIC)?;
        blob.rng = Some(decoded);
        trailing = remaining;
    }
    if trailing.starts_with(VIRTIO_MEM_STATE_TRAILER_MAGIC) {
        let (decoded, remaining) = decode_trailer(trailing, VIRTIO_MEM_STATE_TRAILER_MAGIC)?;
        blob.virtio_mem = Some(decoded);
        trailing = remaining;
    }
    let mut compatibility = None;
    if trailing.starts_with(COMPATIBILITY_TRAILER_MAGIC) {
        let (decoded, remaining) = decode_trailer(trailing, COMPATIBILITY_TRAILER_MAGIC)?;
        compatibility = Some(decoded);
        trailing = remaining;
    }
    trailing
        .iter()
        .all(|byte| *byte == 0)
        .then_some((blob, balloon, compatibility))
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn encode_state_blob(
    blob: &StateBlob,
    balloon: Option<&vmm_devices::virtio::balloon::VirtioBalloonMmioState>,
) -> std::result::Result<Vec<u8>, postcard::Error> {
    let mut bytes = postcard::to_allocvec(blob)?;
    if let Some(balloon) = balloon {
        let payload = postcard::to_allocvec(balloon)?;
        let payload_len =
            u32::try_from(payload.len()).map_err(|_| postcard::Error::SerializeBufferFull)?;
        bytes.extend_from_slice(BALLOON_STATE_TRAILER_MAGIC);
        bytes.extend_from_slice(&payload_len.to_le_bytes());
        bytes.extend_from_slice(&payload);
    }
    if let Some(serial_runtime) = blob.serial_runtime.as_ref() {
        let payload = postcard::to_allocvec(serial_runtime)?;
        let payload_len =
            u32::try_from(payload.len()).map_err(|_| postcard::Error::SerializeBufferFull)?;
        bytes.extend_from_slice(SERIAL_STATE_TRAILER_MAGIC);
        bytes.extend_from_slice(&payload_len.to_le_bytes());
        bytes.extend_from_slice(&payload);
    }
    if let Some(rng) = blob.rng.as_ref() {
        let payload = postcard::to_allocvec(rng)?;
        let payload_len =
            u32::try_from(payload.len()).map_err(|_| postcard::Error::SerializeBufferFull)?;
        bytes.extend_from_slice(RNG_STATE_TRAILER_MAGIC);
        bytes.extend_from_slice(&payload_len.to_le_bytes());
        bytes.extend_from_slice(&payload);
    }
    if let Some(memory) = blob.virtio_mem.as_ref() {
        let payload = postcard::to_allocvec(memory)?;
        let len = u32::try_from(payload.len()).map_err(|_| postcard::Error::SerializeBufferFull)?;
        bytes.extend_from_slice(VIRTIO_MEM_STATE_TRAILER_MAGIC);
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&payload);
    }
    let compatibility = postcard::to_allocvec(&SnapshotCompatibility::current()?)?;
    let compatibility_len =
        u32::try_from(compatibility.len()).map_err(|_| postcard::Error::SerializeBufferFull)?;
    bytes.extend_from_slice(COMPATIBILITY_TRAILER_MAGIC);
    bytes.extend_from_slice(&compatibility_len.to_le_bytes());
    bytes.extend_from_slice(&compatibility);
    Ok(bytes)
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
#[allow(dead_code)] // retained for the fast-boot path; live snapshots use the vCPU thread capture
fn save_vcpu_state(vcpu: &kvm_ioctls::VcpuFd) -> Result<VcpuStateSave> {
    let regs = vcpu
        .get_regs()
        .map_err(|e| VmmError::Kvm(format!("KVM_GET_REGS for snapshot: {e}")))?;
    let sregs = vcpu
        .get_sregs()
        .map_err(|e| VmmError::Kvm(format!("KVM_GET_SREGS for snapshot: {e}")))?;
    Ok(VcpuStateSave {
        rip: regs.rip,
        rflags: regs.rflags,
        rsp: regs.rsp,
        rsi: regs.rsi,
        cr0: sregs.cr0,
        cr3: sregs.cr3,
        cr4: sregs.cr4,
        efer: sregs.efer,
        apic_base: sregs.apic_base,
    })
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn capture_virtio_blk_states(
    devs: &[Arc<vmm_devices::virtio::blk_transport::VirtioBlkMmio>],
) -> Result<Vec<Vec<u8>>> {
    devs.iter()
        .map(|dev| {
            let state = vmm_devices::persist::Persist::try_save(&**dev).map_err(|error| {
                VmmError::Snapshot(format!("capture virtio-blk state: {error}"))
            })?;
            postcard::to_allocvec(&state)
                .map_err(|error| VmmError::Snapshot(format!("serialize virtio-blk state: {error}")))
        })
        .collect()
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn capture_virtio_net_states(
    devs: &[Arc<vmm_devices::virtio::net_transport::VirtioNetMmio>],
) -> Result<Vec<Vec<u8>>> {
    devs.iter()
        .map(|dev| {
            let state = vmm_devices::persist::Persist::try_save(&**dev).map_err(|error| {
                VmmError::Snapshot(format!("capture virtio-net state: {error}"))
            })?;
            postcard::to_allocvec(&state)
                .map_err(|error| VmmError::Snapshot(format!("serialize virtio-net state: {error}")))
        })
        .collect()
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn restore_virtio_blk_states(
    devs: &mut [Arc<vmm_devices::virtio::blk_transport::VirtioBlkMmio>],
    states: &[Vec<u8>],
) -> Result<()> {
    if states.len() != devs.len() {
        return Err(VmmError::Snapshot(format!(
            "snapshot virtio-blk state count mismatch: expected {}, got {}",
            devs.len(),
            states.len(),
        )));
    }
    let decoded = states
        .iter()
        .enumerate()
        .map(|(index, bytes)| {
            postcard::from_bytes::<vmm_devices::virtio::blk_transport::VirtioBlkMmioState>(bytes)
                .map_err(|error| {
                    VmmError::Snapshot(format!(
                        "snapshot virtio-blk state {index} is malformed: {error}"
                    ))
                })
        })
        .collect::<Result<Vec<_>>>()?;
    for (dev, state) in devs.iter_mut().zip(decoded) {
        vmm_devices::persist::Persist::restore(dev, state);
    }
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn restore_virtio_net_states(
    devs: &mut [Arc<vmm_devices::virtio::net_transport::VirtioNetMmio>],
    states: &[Vec<u8>],
) -> Result<()> {
    if states.len() != devs.len() {
        return Err(VmmError::Snapshot(format!(
            "snapshot virtio-net state count mismatch: expected {}, got {}",
            devs.len(),
            states.len(),
        )));
    }
    let decoded = states
        .iter()
        .enumerate()
        .map(|(index, bytes)| {
            postcard::from_bytes::<vmm_devices::virtio::net_transport::VirtioNetMmioState>(bytes)
                .map_err(|error| {
                    VmmError::Snapshot(format!(
                        "snapshot virtio-net state {index} is malformed: {error}"
                    ))
                })
        })
        .collect::<Result<Vec<_>>>()?;
    for (index, (dev, state)) in devs.iter_mut().zip(decoded).enumerate() {
        // A guest that negotiated offloads sends and expects frames with
        // partial checksums and TSO; only a tap carrying a virtio-net header
        // can pass them, so do not resume it on one that cannot.
        let offloads =
            state.guest_features & vmm_devices::virtio::net_transport::net_features::OFFLOADS;
        if offloads != 0 && !dev.vnet_hdr() {
            return Err(VmmError::Snapshot(format!(
                "snapshot virtio-net {index} negotiated offloads {offloads:#x}, but its TAP was \
                 opened without IFF_VNET_HDR"
            )));
        }
        vmm_devices::persist::Persist::restore(dev, state);
    }
    Ok(())
}

/// Claim each migrated disk upper whose path still names the file that was
/// handed over (`uppers`, by device and inode, in volume order). A path that
/// fails the check stays unowned, so stopping the VM never removes it.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn adopt_migrated_overlays(
    config: &VmConfig,
    uppers: &[Option<(u64, u64)>],
) -> Vec<OwnedScratchFile> {
    use std::os::unix::fs::MetadataExt;
    let mut adopted = Vec::new();
    for (volume, handed) in config.volumes.iter().zip(uppers) {
        let (Some(path), Some(handed)) = (volume.overlay.as_deref(), handed) else {
            continue;
        };
        let owned = match OwnedScratchFile::adopt_private(path) {
            Ok(owned) => owned,
            Err(error) => {
                log::warn!("migrate: not adopting disk upper {path}: {error}");
                continue;
            }
        };
        match owned.file().metadata() {
            Ok(meta) if (meta.dev(), meta.ino()) == *handed => adopted.push(owned),
            _ => {
                log::warn!("migrate: {path} no longer names the upper handed over; not adopting it")
            }
        }
    }
    adopted
}

/// What a VM is rebuilt from besides its RAM and state blob.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
struct RebuildInputs<'a> {
    /// The snapshot file, beside which moved disks are looked for. `None` for
    /// a migration, whose state arrived over a socket.
    snapshot_path: Option<&'a str>,
    overlay: Option<String>,
    net_override: Option<Vec<crate::config::NetConfig>>,
    volume_override: Option<Vec<crate::config::VolumeConfig>>,
    target_memory_mib: Option<u64>,
    repair: Option<tarit_proto::CloneRepairPolicy>,
    /// A live migration's devices, open from the source. The guest keeps its
    /// VM generation: it is the same VM, not a copy.
    migration: Option<MigrationInputs>,
}

/// A VM rebuilt by [`rebuild_vm`], not yet installed.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
struct Rebuilt {
    config: VmConfig,
    /// The state blob re-encoded against `config`.
    state_blob: Vec<u8>,
    /// `None` for a memory-only snapshot, which restores paused.
    running: Option<RunningVm>,
    overlay_guard: OwnedOverlayGuard,
    config_ready: std::time::Duration,
}

/// Rebuild a VM over guest memory that already holds its RAM: decode and check
/// the state blob, settle its config, and, when the state carries vCPUs, build
/// and start the running VM. Shared by restore and live migration.
/// `started`, given for a migration, publishes the point of no return before
/// the vCPUs are released and records the instant they were.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn rebuild_vm(
    mem: &vmm_memory_backend::GuestMemory,
    state_blob: &[u8],
    snapshot_version: u16,
    inputs: RebuildInputs<'_>,
    start: std::time::Instant,
    started: Option<&MigrationStart<'_>>,
) -> Result<Rebuilt> {
    let RebuildInputs {
        snapshot_path,
        overlay,
        net_override,
        volume_override,
        target_memory_mib,
        repair,
        migration,
    } = inputs;
    let migrating = migration.is_some();
    if migrating && (repair.is_some() || target_memory_mib.is_some()) {
        return Err(VmmError::InvalidConfig(
            "a migrated VM takes no identity repair or memory growth".into(),
        ));
    }
    let mem_len = usize::try_from(mem.size_bytes)
        .map_err(|_| VmmError::Memory("restored memory too large".into()))?;

    // Deserialize the state blob (shared owned `StateBlob`) to recover the
    // kernel path/cmdline/vcpus, the attached volumes/net, and any captured
    // vCPU state for a faithful resume.
    let (mut saved, balloon_state, compatibility) =
        decode_state_blob(state_blob).ok_or_else(|| {
            VmmError::Snapshot("snapshot state blob is malformed or unsupported".into())
        })?;
    let has_compatibility_manifest = compatibility.is_some();
    validate_snapshot_compatibility(snapshot_version, compatibility.as_ref())?;

    let (kernel_path, cmdline, vcpus, volumes, net) = (
        saved.kernel_path.clone(),
        saved.cmdline.clone(),
        saved.vcpus,
        saved.volumes.clone(),
        saved.net.clone(),
    );
    let vcpus = u8::try_from(vcpus)
        .map_err(|_| VmmError::InvalidConfig(format!("snapshot vcpu count too large: {vcpus}")))?;

    // Recover the boot entry + the captured vCPU state (if this was a live
    // snapshot). With the full state we can reconstruct a *running* VM that
    // resumes exactly where it paused; without it we restore a paused,
    // memory-only image (the fast-boot / exec-via-fresh-boot fallback).
    let entry = saved.entry;
    let vcpu_full: Option<crate::vcpu_setup::VcpuFullState> =
        decode_snapshot_component(saved.vcpu_full.as_deref(), "BSP vCPU")?;
    let vm_full: Option<crate::kvm::VmFullState> =
        decode_snapshot_component(saved.vm_full.as_deref(), "VM")?;
    if has_compatibility_manifest && vcpu_full.is_some() && saved.serial_runtime.is_none() {
        return Err(VmmError::Snapshot(
            "live snapshot is missing complete UART runtime state".into(),
        ));
    }
    // AP vCPU states (SMP restore, phase B). Each entry is a postcard
    // VcpuFullState for AP id 1..N; empty for a uniprocessor snapshot.
    let ap_states: Vec<crate::vcpu_setup::VcpuFullState> = saved
        .vcpu_full_aps
        .iter()
        .enumerate()
        .map(|(index, bytes)| {
            postcard::from_bytes(bytes).map_err(|error| {
                VmmError::Snapshot(format!(
                    "snapshot AP vCPU {} state is malformed: {error}",
                    index + 1
                ))
            })
        })
        .collect::<Result<_>>()?;
    validate_restored_runtime_shape(
        &saved,
        balloon_state.is_some(),
        vcpu_full.is_some(),
        vm_full.is_some(),
        ap_states.len(),
        vcpus,
    )?;
    // UART register programming, so the restored serial re-arms the guest's
    // RX interrupt (post-restore exec fix). Default for pre-serial blobs.
    let serial_state = saved.serial.clone();
    let virtio_blk = saved.virtio_blk.clone();
    let virtio_net = saved.virtio_net.clone();
    let vsock_state = saved.vsock.clone();

    let mib = usize::try_from(crate::config::MIB).expect("MiB fits in usize");
    let mut config = VmConfig {
        kernel: crate::config::KernelConfig {
            path: kernel_path,
            cmdline,
            initramfs: None,
        },
        memory: crate::config::MemoryConfig {
            boot_size_mib: saved
                .virtio_mem
                .as_ref()
                .map(|m| m.boot_bytes / crate::config::MIB),
            size_mib: u64::try_from(mem_len / mib)
                .map_err(|_| VmmError::InvalidConfig("snapshot memory size too large".into()))?,
        },
        vcpus: crate::config::VcpuConfig { count: vcpus },
        volumes,
        net,
    };
    if migrating {
        // The source's own bindings stay: its TAP queues and disk files
        // arrive open with the migration, and nothing is reopened by path.
        if overlay.is_some() || net_override.is_some() || volume_override.is_some() {
            return Err(VmmError::InvalidConfig(
                "a migrated VM keeps the source's network and disks".into(),
            ));
        }
    } else {
        apply_restore_network_override(&mut config, net_override)?;
        apply_restore_volume_override(&mut config, volume_override)?;
        if let Some(snapshot_path) = snapshot_path {
            relocate_moved_snapshot_disks(&mut config, snapshot_path);
        }
    }
    let mut overlay_guard = match overlay.as_deref() {
        Some(target) => prepare_restore_overlay(&config, target)?,
        None => OwnedOverlayGuard::from_created(Vec::new()),
    };
    apply_restore_overlay(&mut config, overlay)?;
    if !migrating {
        overlay_guard.adopt(privatize_template_volumes(&mut config)?);
    }
    config.validate()?;

    // Keep the owned state blob aligned with the restored config. Future
    // snapshots start from this blob and only patch in live device/vCPU
    // state, so leaving the golden overlay here would make clone snapshots
    // point back at the shared golden upper layer.
    saved.volumes = config.volumes.clone();
    saved.net = config.net.clone();
    let state_blob = encode_state_blob(&saved, balloon_state.as_ref()).map_err(|error| {
        VmmError::Snapshot(format!("re-encode restored snapshot state: {error}"))
    })?;

    // With captured vCPU state, rebuild a *running* VM (fresh KVM VM over the
    // restored memory + devices, the vCPU state re-applied, and the vCPU
    // thread resumed). A live snapshot must fail closed if reconstruction
    // fails; publishing a paused memory-only VM would hide incompatibility
    // and expose partially restored state.
    let config_ready = start.elapsed();
    let running = match vcpu_full.as_ref() {
        Some(fs) => {
            let restored = RestoredRuntimeState {
                vcpu: fs,
                aps: &ap_states,
                vm: vm_full.as_ref(),
                serial: &serial_state,
                serial_runtime: saved.serial_runtime.as_ref(),
                virtio_blk: &virtio_blk,
                virtio_net: &virtio_net,
                vsock: vsock_state.as_ref(),
                balloon: balloon_state.as_ref(),
                memory: saved.virtio_mem.as_ref(),
                target_memory_mib,
                rng: saved.rng.as_ref(),
                migration,
                started,
            };
            Some(build_running_vm(mem.clone(), &config, restored, entry)?)
        }
        None if migrating => {
            return Err(VmmError::Snapshot(
                "migrated state carries no running vCPU state".into(),
            ));
        }
        None if repair.is_some() => {
            return Err(VmmError::Snapshot(
                "managed restore requires a live guest for identity repair".into(),
            ));
        }
        None if target_memory_mib.is_some() => {
            return Err(VmmError::InvalidConfig(
                "memory growth requires a live hotplug-ready snapshot".into(),
            ))
        }
        None => None,
    };
    Ok(Rebuilt {
        config,
        state_blob,
        running,
        overlay_guard,
        config_ready,
    })
}

/// Reconstruct a *running* VM from restored guest memory + a captured vCPU
/// state. Mirrors `create_live`'s KVM/device plumbing, but re-applies the saved
/// vCPU state instead of setting up a fresh boot entry, and does NOT rewrite the
/// kernel/GDT/ACPI tables (they are already present in the restored memory).
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
struct RestoredRuntimeState<'a> {
    vcpu: &'a crate::vcpu_setup::VcpuFullState,
    aps: &'a [crate::vcpu_setup::VcpuFullState],
    vm: Option<&'a crate::kvm::VmFullState>,
    serial: &'a vmm_devices::serial::SerialState,
    serial_runtime: Option<&'a vmm_devices::serial::SerialRuntimeState>,
    virtio_blk: &'a [Vec<u8>],
    virtio_net: &'a [Vec<u8>],
    vsock: Option<&'a vmm_devices::virtio::vsock::VirtioVsockMmioState>,
    balloon: Option<&'a vmm_devices::virtio::balloon::VirtioBalloonMmioState>,
    memory: Option<&'a vmm_devices::virtio::mem::VirtioMemMmioState>,
    target_memory_mib: Option<u64>,
    rng: Option<&'a vmm_devices::virtio::rng_transport::VirtioRngMmioState>,
    /// See [`RebuildInputs::migration`].
    migration: Option<MigrationInputs>,
    /// See [`rebuild_vm`].
    started: Option<&'a MigrationStart<'a>>,
}

/// A migration's point of no return, shared with the build that crosses it.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
pub(crate) struct MigrationStart<'a> {
    pub(crate) mark: &'a Mutex<MigrationMark>,
    /// `CLOCK_MONOTONIC` when the vCPUs were released.
    pub(crate) resumed_at_ns: std::cell::Cell<Option<u64>>,
}

/// Host resources a live migration brings for its devices: the source's open
/// TAP queues, by interface name, and each disk's files in device order (see
/// `BlkBackend::handoff_files`). Nothing is reopened by path.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
pub(crate) struct MigrationInputs {
    pub(crate) taps: Vec<(String, std::os::fd::OwnedFd)>,
    pub(crate) volumes: Vec<Vec<std::os::fd::OwnedFd>>,
    /// When the source read the guest's clocks. Each is moved forward by
    /// the time since.
    pub(crate) capture_times: vmm_migration::wire::CaptureTimes,
    /// What was built while pages arrived.
    pub(crate) prepared: Option<PreparedRestore>,
}

/// The parts of a restore that need only the memory layout, built by a
/// migration destination before the guest's blackout: the KVM VM with its
/// memory slots, and the guest agent's control socket.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
pub(crate) struct PreparedRestore {
    kvm: crate::kvm::PreparedVm,
    control_socket: crate::vsock_exec::BoundControlSocket,
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
impl PreparedRestore {
    pub(crate) fn new(mem: &vmm_memory_backend::GuestMemory) -> Result<Self> {
        reserve_descriptor_table();
        let kvm = crate::kvm::KvmVm::prepare(
            mem.clone(),
            crate::cpu_template::CpuTemplate::bare(),
            true,
        )?;
        let path = unique_runtime_socket_path()?;
        let _ = std::fs::remove_file(&path);
        let control_socket =
            crate::vsock_exec::BoundControlSocket::bind(&path).map_err(|error| {
                VmmError::Device(format!(
                    "bind vsock exec socket {}: {error}",
                    path.display()
                ))
            })?;
        Ok(Self {
            kvm,
            control_socket,
        })
    }
}

/// Grow this process's descriptor table before the blackout. Each time a
/// multithreaded process outgrows its table, the kernel waits out an RCU grace
/// period, milliseconds, before the call that needed the room returns. The
/// build opens dozens of descriptors, so the first build in a process would
/// otherwise wait mid-blackout. The table never shrinks.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn reserve_descriptor_table() {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let Ok(any) = vmm_sys_util::eventfd::EventFd::new(libc::EFD_CLOEXEC) else {
        return;
    };
    // The highest that RLIMIT_NOFILE allows, down to a modest table.
    for lowest in [1023, 511, 255, 127] {
        // SAFETY: F_DUPFD_CLOEXEC on a valid descriptor returns a new one,
        // owned and closed here, or -1.
        let fd = unsafe { libc::fcntl(any.as_raw_fd(), libc::F_DUPFD_CLOEXEC, lowest) };
        if fd >= 0 {
            // SAFETY: `fd` was just returned by fcntl and nothing else owns it.
            drop(unsafe { OwnedFd::from_raw_fd(fd) });
            return;
        }
    }
}

/// Real time since `captured_realtime_ns`, an instant on the source.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn since_capture_ns(captured_realtime_ns: u64) -> u64 {
    crate::live_migrate::realtime_ns().saturating_sub(captured_realtime_ns)
}

/// Back the guest kernel's load range with transparent huge pages before it
/// is loaded: the host allocates a few 2 MiB pages instead of thousands of
/// 4 KiB ones (about 10 ms -> 4 ms for a 20 MiB kernel), and the guest's kernel
/// is then mapped with huge pages, which shortens its boot as well. Only the
/// kernel's own range is advised, so guest RAM density is unchanged.
///
/// Only when the host has plenty of free 2 MiB blocks: with few, a huge page
/// fault compacts memory first and usually falls back to small pages anyway,
/// which made a burst of 20 concurrent boots 40% slower on a fragmented host.
/// `VMM_KERNEL_HUGEPAGES=0` turns it off entirely.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
pub fn back_kernel_with_huge_pages(
    mem: &vmm_memory_backend::GuestMemory,
    kernel: &std::path::Path,
) {
    // Free blocks wanted per 2 MiB page the kernel needs: room for a burst of
    // VMs booting at once without draining the free lists into compaction.
    const MARGIN: u64 = 16;
    if std::env::var("VMM_KERNEL_HUGEPAGES").as_deref() == Ok("0") {
        return;
    }
    let Some((start, end)) = vmm_loader::x86_64::elf_load_extent(kernel) else {
        return;
    };
    let needed = (end - start).div_ceil(2 * 1024 * 1024);
    let free = std::fs::read_to_string("/proc/buddyinfo")
        .map(|info| free_huge_page_blocks(&info))
        .unwrap_or(0);
    let advised = free >= needed * MARGIN && mem.advise_huge_pages(start, end - start);
    log::debug!(
        "kernel range {start:#x}..{end:#x}: {needed} huge pages needed, {free} free, advised {advised}"
    );
}

/// Free 2 MiB blocks across all zones in `/proc/buddyinfo` text (order 9 and
/// larger; a free order-n block holds 2^(n-9) of them).
#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn free_huge_page_blocks(buddyinfo: &str) -> u64 {
    const HUGE_ORDER: usize = 9;
    buddyinfo
        .lines()
        .flat_map(|line| {
            line.split_whitespace()
                .skip(4) // "Node 0, zone Normal"
                .enumerate()
                .filter(|(order, _)| *order >= HUGE_ORDER)
                .filter_map(|(order, count)| {
                    count
                        .parse::<u64>()
                        .ok()
                        .map(|count| count << (order - HUGE_ORDER))
                })
        })
        .sum()
}

/// Collect the startup reports of device workers started with `start_*`.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn wait_for_device_workers(
    blk: &mut [vmm_devices::virtio::blk_io_loop::BlkIoLoop],
    net: &mut [vmm_devices::virtio::net_io_loop::NetIoLoop],
    vsock: Option<&mut vmm_devices::virtio::vsock_io_loop::VsockPump>,
) -> Result<()> {
    for (i, worker) in blk.iter_mut().enumerate() {
        worker.wait_ready().map_err(|error| {
            VmmError::Device(format!("start block I/O worker for volume {i}: {error}"))
        })?;
    }
    for worker in net {
        worker
            .wait_ready()
            .map_err(|error| VmmError::Device(format!("start network I/O worker: {error}")))?;
    }
    if let Some(worker) = vsock {
        worker
            .wait_ready()
            .map_err(|error| VmmError::Device(format!("start vsock worker: {error}")))?;
    }
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn restore_vcpus(
    vm: &crate::kvm::KvmVm,
    bsp: &crate::vcpu_setup::VcpuFullState,
    aps: &[crate::vcpu_setup::VcpuFullState],
    captured_ns: Option<u64>,
) -> Result<Vec<(crate::vcpu::VcpuId, kvm_ioctls::VcpuFd)>> {
    // KVM_CREATE_VCPU records a zero TSC write for the new CPU. Interleaving
    // creation with MSR restore breaks KVM's matching of nearby IA32_TSC
    // writes once the guest is over a second old. Each restore then adds
    // setup latency to the skew between CPUs, disrupting local timers.
    let mut vcpus = Vec::with_capacity(aps.len() + 1);
    for i in 0..=aps.len() {
        let id = i as u8;
        let vcpu = vm.create_vcpu(id)?;
        if id == 0 {
            vm.setup_cpuid(&vcpu)?;
        } else {
            vm.apply_boot_cpuid(&vcpu, id)?;
        }
        vcpus.push((crate::vcpu::VcpuId(id), vcpu));
    }

    // A migrated guest's TSCs move forward by the blackout, all by the same
    // number of cycles. A guest whose clocksource is the TSC would otherwise
    // fall behind by the blackout on every move.
    let tsc_advance = match captured_ns {
        Some(ns) => {
            let khz = vcpus[0]
                .1
                .get_tsc_khz()
                .map_err(|error| VmmError::Kvm(format!("KVM_GET_TSC_KHZ: {error}")))?;
            let cycles = u128::from(since_capture_ns(ns)) * u128::from(khz) / 1_000_000;
            Some(u64::try_from(cycles).unwrap_or(u64::MAX))
        }
        None => None,
    };
    let tsc_advance = tsc_advance.unwrap_or(0);
    // Finish every LAPIC and register restore before any thread can run.
    for ((id, vcpu), state) in vcpus.iter().zip(std::iter::once(bsp).chain(aps)) {
        crate::vcpu_setup::restore_vcpu_full_state_advanced(vcpu, state, tsc_advance)?;
        vm.apply_cpu_template_msrs(vcpu)?;
        // Only guests using kvm-clock need this watchdog hint.
        if let Err(error) = vm.notify_restored_clock(vcpu) {
            log::warn!(
                "restored vCPU {} clock notification unavailable: {error}",
                id.0
            );
        }
    }
    Ok(vcpus)
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn build_running_vm(
    mem: vmm_memory_backend::GuestMemory,
    config: &VmConfig,
    mut restored: RestoredRuntimeState<'_>,
    entry: u64,
) -> Result<RunningVm> {
    use crate::vcpu_thread::VcpuThread;

    crate::vmgenid::require_snapshot_support(&mem)?;
    let mut handoff = restored.migration.take();
    let migrating = handoff.is_some();
    let capture_times = handoff.as_ref().map(|inputs| inputs.capture_times);
    let (prepared_kvm, mut prepared_socket) =
        match handoff.as_mut().and_then(|inputs| inputs.prepared.take()) {
            Some(PreparedRestore {
                kvm,
                control_socket,
            }) => (Some(kvm), Some(control_socket)),
            None => (None, None),
        };

    let full_boot = true;
    // Recreate the same devices at the same deterministic MMIO/IRQ layout
    // create_live used, so they line up with the ACPI tables already baked into
    // the restored guest memory. The ACPI table list is ignored here (the
    // restored memory already contains it) — only the devices + fds matter.
    let WiredDevices {
        devices,
        acpi_devices: _,
        mut blks,
        blk_irq_evts,
        blk_io_evts,
        blk_mmio_bases,
        nets,
        mut rng,
        rng_irq,
        vsock,
        balloon,
        memory,
    } = build_devices(
        config,
        &mem,
        handoff,
        prepared_socket.as_ref().map(|socket| socket.path()),
    )?;
    match (memory.as_ref(), restored.memory) {
        (Some(wired), Some(state)) => {
            wired
                .device
                .restore_checked(state.clone())
                .map_err(VmmError::Snapshot)?;
            if let Some(target) = restored.target_memory_mib {
                wired
                    .device
                    .prepare_restore_target_total_mib(target)
                    .map_err(VmmError::InvalidConfig)?;
            }
        }
        (None, None) if restored.target_memory_mib.is_none() => {}
        _ => {
            return Err(VmmError::InvalidConfig(
                "memory growth requires a hotplug-ready snapshot".into(),
            ))
        }
    }
    restore_virtio_blk_states(&mut blks, restored.virtio_blk)?;
    if let Some(state) = restored.rng {
        vmm_devices::persist::Persist::restore(&mut rng, state.clone());
    }
    let mut net_devices: Vec<_> = nets.iter().map(|n| n.dev.clone()).collect();
    restore_virtio_net_states(&mut net_devices, restored.virtio_net)?;
    let mut balloon = balloon;
    if let (Some(wired), Some(state)) = (balloon.as_mut(), restored.balloon) {
        vmm_devices::persist::Persist::restore(&mut wired.device, state.clone());
    }
    let mut irq_evts: Vec<vmm_sys_util::eventfd::EventFd> = blk_irq_evts;

    let kvm_vm = match prepared_kvm {
        Some(prepared) if prepared.maps(&mem) => prepared.with_devices(devices)?,
        Some(_) => {
            return Err(VmmError::Kvm(
                "the prepared VM maps different guest memory".into(),
            ))
        }
        None => crate::kvm::KvmVm::new_with_options(
            mem,
            devices,
            crate::cpu_template::CpuTemplate::bare(),
            full_boot,
        )?,
    };
    // Install the devices' interrupt routes in one update (the balloon's
    // resampler registration, which comes last, installs them).
    kvm_vm.defer_gsi_routing();
    // Keep handles to the balloon's eventfds for its irqfd registration,
    // which starts once every other GSI route is in place (below).
    let balloon_irqfd_fds = balloon
        .as_ref()
        .map(|wired| -> Result<_> {
            let clone = |evt: &vmm_sys_util::eventfd::EventFd| {
                evt.try_clone()
                    .map_err(|error| VmmError::Kvm(format!("balloon irq clone: {error}")))
            };
            Ok((
                clone(&wired.irq_evt)?,
                clone(&wired.resample_evt)?,
                wired.irq,
            ))
        })
        .transpose()?;

    // Track guest writes from the first restored instruction, so the next diff
    // snapshot contains only what changed since the snapshot restored here.
    let dirty_logging_from_start = match kvm_vm.enable_dirty_logging() {
        Ok(()) => kvm_vm.read_dirty().is_ok(),
        Err(error) => {
            log::warn!("restore: dirty logging unavailable ({error}); next diff will be full");
            false
        }
    };

    // Replace the snapshot's generation value before any restored vCPU can
    // execute. Old snapshots without the ACPI device were rejected above. A
    // migrated VM keeps its value: it moved, it was not copied.
    let vmgenid = if migrating {
        crate::vmgenid::VmGenId::keep()?
    } else {
        crate::vmgenid::VmGenId::new(&kvm_vm.mem)?
    };

    // Re-apply the guest's in-kernel IRQCHIP/PIT/clock over the freshly-created
    // ones, so the restored guest keeps its interrupt routing (a fresh IOAPIC
    // would be masked/default and post-restore device I/O would stall waiting
    // for interrupts). Must happen after the irqchip/PIT exist (new_with_options
    // created them) and before the vCPU runs.
    if let Some(vm_state) = restored.vm {
        if let Some(times) = capture_times {
            kvm_vm.restore_migrated_vm_state(vm_state, since_capture_ns(times.vm_ns))?;
        } else {
            kvm_vm.restore_vm_state(vm_state)?;
        }
    }

    kvm_vm.register_irqfd(vmgenid.eventfd(), crate::vmgenid::VMGENID_GSI)?;

    for (i, evt) in irq_evts.iter().enumerate() {
        let irq = 5 + i as u32;
        kvm_vm.register_irqfd(evt, irq)?;
    }
    let mut blk_io_loops = Vec::with_capacity(blks.len());
    for (i, ((device, io_evt), mmio_base)) in
        blks.iter().zip(blk_io_evts).zip(blk_mmio_bases).enumerate()
    {
        kvm_vm.register_ioeventfd_datamatch(mmio_base + 0x50, &io_evt, 0)?;
        use std::os::fd::AsRawFd;
        // A migrated VM may still go back to its source until its vCPUs
        // run: its workers touch nothing shared until then.
        let start_worker = if migrating {
            vmm_devices::virtio::blk_io_loop::start_blk_io_loop_held
        } else {
            vmm_devices::virtio::blk_io_loop::start_blk_io_loop
        };
        let io_loop = start_worker(Arc::clone(device), io_evt.as_raw_fd()).map_err(|error| {
            VmmError::Device(format!(
                "spawn restored block I/O worker for volume {i}: {error}"
            ))
        })?;
        blk_io_loops.push(io_loop);
        irq_evts.push(io_evt);
    }
    // i8042 irqfd (gsi 1), matching create_live's full-boot path.
    let i8042_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
        .map_err(|e| VmmError::Kvm(format!("EventFd: {e}")))?;
    let _ = kvm_vm.register_irqfd(&i8042_evt, 1);
    irq_evts.push(i8042_evt);

    let serial_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
        .map_err(|e| VmmError::Kvm(format!("EventFd: {e}")))?;
    kvm_vm.register_irqfd(&serial_evt, 4)?;
    let mut serial_dev = vmm_devices::serial::Serial::new(
        serial_evt
            .try_clone()
            .map_err(|e| VmmError::Kvm(format!("EventFd clone: {e}")))?,
    );
    // Replay the guest's captured UART programming so the restored serial
    // re-arms its RX interrupt; without this, host→guest bytes (exec commands)
    // raise no IRQ and the guest agent never wakes — exec hangs post-restore.
    serial_dev
        .try_restore_snapshot(restored.serial.clone(), restored.serial_runtime)
        .map_err(|error| VmmError::Snapshot(format!("restore UART state: {error}")))?;
    let serial = Arc::new(serial_dev);
    irq_evts.push(serial_evt);

    // virtio-net: mirror create_live — irqfd + RX/TX ioeventfd + host<->tap loop
    // per device, kept alive (loop before fds) in the returned RunningVm.
    let mut net_io_loops = Vec::new();
    let mut taps = Vec::new();
    for net in nets {
        let WiredNet {
            dev,
            tap,
            irq_evt,
            io_evt,
            irq,
            mmio_base,
        } = net;
        kvm_vm.register_irqfd(&irq_evt, irq)?;
        kvm_vm.register_queue_notify(mmio_base + 0x50, &io_evt, 2)?;
        let tap_fd = tap.fd;
        let kick_fd = {
            use std::os::fd::AsRawFd;
            io_evt.as_raw_fd()
        };
        // Frames waiting in a migrated VM's shared TAP stay there until its
        // vCPUs run here; until then the source may resume and need them.
        let start_worker = if migrating {
            vmm_devices::virtio::net_io_loop::start_net_io_loop_held
        } else {
            vmm_devices::virtio::net_io_loop::start_net_io_loop
        };
        let io_loop = start_worker(dev, tap_fd, kick_fd).map_err(|error| {
            VmmError::Device(format!("spawn restored network I/O worker: {error}"))
        })?;
        net_io_loops.push(io_loop);
        irq_evts.push(irq_evt);
        irq_evts.push(io_evt);
        taps.push(tap);
    }

    // Register the virtio-rng completion irqfd, matching create_live.
    if let Some((irq, evt)) = rng_irq {
        if let Err(e) = kvm_vm.register_irqfd(&evt, irq) {
            log::warn!("rng irqfd (gsi={irq}): {e}");
        }
        irq_evts.push(evt);
    }
    let memory_device = memory.as_ref().map(|wired| wired.device.clone());
    let memory_irqfd_fds = memory
        .as_ref()
        .map(|wired| -> Result<_> {
            let clone = |evt: &vmm_sys_util::eventfd::EventFd| {
                evt.try_clone()
                    .map_err(|error| VmmError::Kvm(format!("virtio-mem irq clone: {error}")))
            };
            Ok((
                clone(&wired.irq_evt)?,
                clone(&wired.resample_evt)?,
                wired.irq,
            ))
        })
        .transpose()?;
    let mut memory_irq_resample = match memory {
        Some(wired) => {
            let evt = wired
                .irq_evt
                .try_clone()
                .map_err(|e| VmmError::Kvm(e.to_string()))?;
            let loop_handle = LevelIrqResample::spawn(
                None,
                move || wired.device.has_pending_interrupt(),
                evt,
                wired.resample_evt,
            )?;
            irq_evts.push(wired.irq_evt);
            Some(loop_handle)
        }
        None => None,
    };
    let balloon_device = balloon.as_ref().map(|wired| wired.device.clone());
    let mut balloon_irq_resample = match balloon {
        Some(wired) => {
            let loop_handle = LevelIrqResample::spawn(
                None,
                move || wired.device.has_pending_interrupt(),
                wired
                    .irq_evt
                    .try_clone()
                    .map_err(|error| VmmError::Kvm(format!("balloon irq clone: {error}")))?,
                wired.resample_evt,
            )?;
            irq_evts.push(wired.irq_evt);
            Some(loop_handle)
        }
        None => None,
    };

    // Wire the virtio-vsock exec channel (matching create_live), so a restored
    // VM re-establishes exec-over-vsock when the guest agent re-dials.
    let (mut vsock_pump, vsock_exec, vsock_pty, vsock_reset) = match vsock {
        Some(wv) => {
            kvm_vm.register_irqfd(&wv.irq_evt, wv.irq)?;
            irq_evts.push(wv.irq_evt);
            kvm_vm.register_ioeventfd_datamatch(wv.mmio_base + 0x50, &wv.io_evt, 1)?;
            use std::os::fd::AsRawFd;
            let tx_kick_fd = wv.io_evt.as_raw_fd();
            let device = wv.device;
            // Restore the transport (queue addrs/cursors, features) now so the
            // pump can service the guest, but DEFER injecting connection RSTs
            // until the vCPU is resumed (below). An RST delivered while the vCPU
            // is still paused raises an RX completion interrupt the paused LAPIC
            // drops, so the guest never sees the reset and never re-dials.
            let reset = restored.vsock.map(|state| {
                device.restore_transport_state(state);
                (device.clone(), state.connections.clone())
            });
            let pump =
                vmm_devices::virtio::vsock_io_loop::start_vsock_pump(device.clone(), tx_kick_fd)
                    .map_err(|error| {
                        VmmError::Device(format!("spawn restored vsock worker: {error}"))
                    })?;
            let pump_wake = Some(pump.wake_evt().map_err(|error| {
                VmmError::Device(format!("clone restored vsock wake: {error}"))
            })?);
            let pty_wake =
                Some(pump.wake_evt().map_err(|error| {
                    VmmError::Device(format!("clone restored PTY wake: {error}"))
                })?);
            irq_evts.push(wv.io_evt);
            let exec = match prepared_socket.take() {
                Some(bound) => crate::vsock_exec::VsockExecChannel::serve(bound, pump_wake),
                None => crate::vsock_exec::VsockExecChannel::bind_with_pump_wake(
                    &wv.control_socket,
                    pump_wake,
                ),
            }
            .map_err(|error| {
                VmmError::Device(format!(
                    "bind restored vsock exec socket {}: {error}",
                    wv.control_socket.display()
                ))
            })?;
            let exec = Some(exec);
            let pty = Some(crate::vsock_pty::VsockPtyChannel::new(device, pty_wake));
            (Some(pump), exec, pty, reset)
        }
        None => (None, None, None, None),
    };

    // The resampler registration waits out an SRCU grace period, and every
    // GSI routing update waits for the same SRCU domain. Start it after the
    // last route is installed so the two do not queue behind each other; it
    // then overlaps vCPU startup and the guest's reconnect, and restore
    // finishes it before reporting success.
    for (fds, resample) in [
        (memory_irqfd_fds, memory_irq_resample.as_mut()),
        (balloon_irqfd_fds, balloon_irq_resample.as_mut()),
    ] {
        if let (Some((irq_evt, resample_evt, irq)), Some(resample)) = (fds, resample) {
            resample.registration =
                Some(kvm_vm.begin_irqfd_with_resample(&irq_evt, &resample_evt, irq)?);
        }
    }
    // The workers above started in parallel; each must have its sandbox
    // in place before the guest runs.
    wait_for_device_workers(&mut blk_io_loops, &mut net_io_loops, vsock_pump.as_mut())?;
    kvm_vm.commit_gsi_routing()?;
    let restored_vcpus = restore_vcpus(
        &kvm_vm,
        restored.vcpu,
        restored.aps,
        capture_times.map(|times| times.vcpus_ns),
    )?;

    // A failed thread spawn or sandbox install cancels the unreleased gate;
    // no CPU can reach KVM_RUN until every worker is ready. Parked-thread Drop
    // also observes stop without relying on the controller releasing the gate.
    let start = crate::vcpu_start::VcpuStartGate::new(restored_vcpus.len());
    let mut restored_vcpus = restored_vcpus.into_iter();
    let (bsp_id, bsp) = restored_vcpus.next().expect("restored BSP was staged");
    let vcpu_thread = VcpuThread::spawn_parked(
        bsp_id,
        bsp,
        kvm_vm.mmio_bus.clone(),
        serial.clone(),
        start.participant(),
    )?;
    let mut ap_threads = Vec::with_capacity(restored.aps.len());
    for (id, ap) in restored_vcpus {
        ap_threads.push(VcpuThread::spawn_parked(
            id,
            ap,
            kvm_vm.mmio_bus.clone(),
            serial.clone(),
            start.participant(),
        )?);
    }
    if let Some(migration) = restored.started {
        if crate::live_migrate::inject_failure("before_start") {
            return Err(VmmError::Snapshot(
                "injected failure before the vCPUs were released".into(),
            ));
        }
        if crate::live_migrate::inject_failure("stall_before_start") {
            // Hold short of cutover until fenced, as a slow destination might.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            while matches!(
                *migration.mark.lock().unwrap_or_else(|e| e.into_inner()),
                MigrationMark::Receiving { .. }
            ) && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
        // The point of no return, published before any vCPU can run: from
        // here a status call says the VM ran on this side. The same lock
        // refuses a migration the source's caller has fenced.
        let mut mark = migration.mark.lock().unwrap_or_else(|e| e.into_inner());
        match *mark {
            MigrationMark::Receiving { id, .. } => *mark = MigrationMark::StartedHere { id },
            _ => {
                return Err(VmmError::Snapshot(
                    "the migration was fenced before it started here".into(),
                ))
            }
        }
    }
    start
        .release_when_ready(std::time::Duration::from_secs(5))
        .map_err(VmmError::Kvm)?;
    if let Some(migration) = restored.started {
        migration
            .resumed_at_ns
            .set(Some(crate::live_migrate::monotonic_ns()));
    }
    // Held workers (a migration's) may now touch the shared disk and TAP.
    for worker in &blk_io_loops {
        worker.release_hold();
    }
    for worker in &net_io_loops {
        worker.release_hold();
    }

    // The target was staged before vCPUs started. Signal only after every saved
    // LAPIC is installed, so restore cannot overwrite an injected config IRQ.
    // Replay saved pending causes even when there was no target override.
    if let Some(device) = memory_device.as_ref() {
        device
            .reassert_pending_interrupt()
            .map_err(|error| VmmError::Device(format!("reassert virtio-mem interrupt: {error}")))?;
    }

    // Notify only after the restored vCPUs are live. Injecting a GED edge into
    // a paused LAPIC can be lost, while injecting during early cold boot can
    // reach a kernel whose interrupt handlers are not ready. The synchronous
    // guest repair barrier still prevents workload admission until entropy is
    // repaired, so there is no race with customer code here.
    if !migrating {
        vmgenid.notify_after_restore()?;
    }
    irq_evts.push(vmgenid.into_eventfd());

    // The guest vCPU(s) are live again. Inject an RST for each connection that
    // was open at snapshot time so the guest's vsock layer tears the stale
    // stream down and the agent re-dials the host exec channel (the host side
    // already re-accepts the new connection). Done here, post-resume, so the RX
    // completion interrupt lands on a running vCPU instead of a paused LAPIC.
    if let Some((dev, conns)) = &vsock_reset {
        let resets = dev
            .reset_restored_connections(conns)
            .map_err(|error| VmmError::Device(format!("reset restored vsock streams: {error}")))?;
        if resets > 0 {
            log::info!("vsock restore: injected RST for {resets} restored stream(s)");
        }
    }

    // A snapshot captures each vCPU (and its LAPIC) as it parks, before the
    // I/O workers drain. A completion interrupt raised in between is in the
    // device's status register and the used ring but in no saved LAPIC, so
    // without a new one the guest waits on that I/O forever. Raise every
    // still-pending device interrupt again now that the vCPUs run.
    for blk in &blks {
        blk.reassert_pending_interrupt()
            .map_err(|error| VmmError::Device(format!("reassert block interrupt: {error}")))?;
    }
    for net in &net_devices {
        net.reassert_pending_interrupt()
            .map_err(|error| VmmError::Device(format!("reassert network interrupt: {error}")))?;
    }
    if let Some((dev, _)) = &vsock_reset {
        dev.reassert_pending_interrupt()
            .map_err(|error| VmmError::Device(format!("reassert vsock interrupt: {error}")))?;
    }
    if let Some(balloon) = &balloon_device {
        balloon
            .reassert_pending_interrupt()
            .map_err(|error| VmmError::Device(format!("reassert balloon interrupt: {error}")))?;
    }
    rng.reassert_pending_interrupt()
        .map_err(|error| VmmError::Device(format!("reassert RNG interrupt: {error}")))?;
    serial.reassert_pending_interrupt();

    Ok(RunningVm {
        kvm_vm,
        vcpu_thread,
        ap_threads,
        loaded_entry: entry,
        blk_io_loops,
        net_io_loops,
        blk_devices: blks,
        net_devices,
        memory_device,
        memory_irq_resample,
        balloon_device,
        rng_device: Some(rng),
        balloon_irq_resample,
        taps,
        vsock_pump,
        vsock_exec,
        vsock_pty,
        keep_alive_fds: irq_evts,
        dirty_logging_from_start,
    })
}

/// Build the virtio device list (block + net) shared by `create_live` and
/// `build_running_vm`, at a single deterministic MMIO/IRQ/ACPI layout so the
/// two paths cannot drift. Block devices come first at GSI 5.., then net at
/// GSI 5+volumes.len().., each at MMIO base 0xd000_0000 + slot*0x1000.
///
/// Returns the boxed devices (for `KvmVm::new_with_options`), the ACPI DSDT
/// entries (base,len,gsi) create_live bakes into guest memory, the per-volume
/// completion irqfds (GSI 5.., registered by the caller), and the net wiring
/// (device + tap + irqfd/ioeventfd EventFds) the caller registers + spawns.
/// (virtio-rng is intentionally not wired here yet; see build_devices.)
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
struct WiredDevices {
    devices: Vec<(
        vmm_devices::bus::MmioRange,
        Box<dyn vmm_devices::bus::MmioDevice>,
    )>,
    acpi_devices: Vec<(u64, u64, u32, bool)>,
    blks: Vec<Arc<vmm_devices::virtio::blk_transport::VirtioBlkMmio>>,
    blk_irq_evts: Vec<vmm_sys_util::eventfd::EventFd>,
    blk_io_evts: Vec<vmm_sys_util::eventfd::EventFd>,
    blk_mmio_bases: Vec<u64>,
    nets: Vec<WiredNet>,
    rng: Arc<vmm_devices::virtio::rng_transport::VirtioRngMmio>,
    /// virtio-rng completion irqfd (gsi, EventFd), registered by the caller.
    rng_irq: Option<(u32, vmm_sys_util::eventfd::EventFd)>,
    /// virtio-vsock exec device (pump + control-socket accept wired by caller).
    vsock: Option<WiredVsock>,
    balloon: Option<WiredBalloon>,
    memory: Option<WiredMemory>,
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
struct WiredNet {
    dev: Arc<vmm_devices::virtio::net_transport::VirtioNetMmio>,
    tap: vmm_net::tap::Tap,
    irq_evt: vmm_sys_util::eventfd::EventFd,
    io_evt: vmm_sys_util::eventfd::EventFd,
    irq: u32,
    mmio_base: u64,
}

/// A wired virtio-vsock device: the exec channel between host and guest. The
/// guest agent dials the host over vsock; the device bridges that to
/// `control_socket`, which the controller accepts on to run exec commands.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
struct WiredVsock {
    device: Arc<vmm_devices::virtio::vsock::VirtioVsockMmio>,
    irq_evt: vmm_sys_util::eventfd::EventFd,
    irq: u32,
    /// ioeventfd for the TX QUEUE_NOTIFY, so the guest's kick lands on the pump
    /// thread instead of trapping to the (seccomped) vCPU thread.
    io_evt: vmm_sys_util::eventfd::EventFd,
    mmio_base: u64,
    control_socket: std::path::PathBuf,
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
struct WiredBalloon {
    device: Arc<vmm_devices::virtio::balloon::VirtioBalloonMmio>,
    irq_evt: vmm_sys_util::eventfd::EventFd,
    resample_evt: vmm_sys_util::eventfd::EventFd,
    irq: u32,
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
struct WiredMemory {
    device: Arc<vmm_devices::virtio::mem::VirtioMemMmio>,
    irq_evt: vmm_sys_util::eventfd::EventFd,
    resample_evt: vmm_sys_util::eventfd::EventFd,
    irq: u32,
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
pub struct LevelIrqResample {
    /// The irqfd registration, until it is finished.
    registration: Option<crate::kvm::PendingIrqfd>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    /// Wakes the thread so teardown does not wait out its poll timeout.
    wake: vmm_sys_util::eventfd::EventFd,
    handle: Option<std::thread::JoinHandle<()>>,
}

/// Kernel `ip=` fragment that configures the guest's eth0 at boot from a
/// NIC's `guest_ip` (a plain address, as config validation requires). The
/// gateway and netmask come from the host side of the TAP (the address the
/// operator assigned to it, e.g. `172.16.0.1/24`); a TAP without an IPv4
/// address gives a /24 and no gateway.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn guest_ip_boot_fragment(net: &crate::config::NetConfig) -> Option<String> {
    let guest: std::net::Ipv4Addr = net.guest_ip.as_deref()?.parse().ok()?;
    let tap = tap_ipv4(&net.tap);
    let mask = tap
        .map(|(_, mask)| mask)
        .unwrap_or(std::net::Ipv4Addr::new(255, 255, 255, 0));
    Some(format_ip_fragment(
        guest,
        tap.map(|(gateway, _)| gateway),
        mask,
    ))
}

#[cfg(any(
    test,
    all(target_arch = "x86_64", target_os = "linux", feature = "boot")
))]
fn format_ip_fragment(
    guest: std::net::Ipv4Addr,
    gateway: Option<std::net::Ipv4Addr>,
    mask: std::net::Ipv4Addr,
) -> String {
    let gateway = gateway.map(|g| g.to_string()).unwrap_or_default();
    format!("ip={guest}::{gateway}:{mask}::eth0:off")
}

/// IPv4 address and netmask assigned to a host interface, if any.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn tap_ipv4(name: &str) -> Option<(std::net::Ipv4Addr, std::net::Ipv4Addr)> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ {
        return None;
    }
    // SAFETY: plain socket creation; the fd is closed below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return None;
    }
    let query = |request: libc::c_ulong| -> Option<std::net::Ipv4Addr> {
        // SAFETY: ifreq is plain old data; zeroed is a valid value.
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dst, src) in ifr.ifr_name.iter_mut().zip(name.bytes()) {
            *dst = src as libc::c_char;
        }
        // SAFETY: valid socket fd and a properly sized, NUL-terminated ifreq.
        if unsafe { libc::ioctl(fd, request as _, &mut ifr) } != 0 {
            return None;
        }
        // SAFETY: for SIOCGIFADDR/SIOCGIFNETMASK the kernel fills a sockaddr_in.
        let sin = unsafe {
            *(&ifr.ifr_ifru.ifru_addr as *const libc::sockaddr as *const libc::sockaddr_in)
        };
        Some(std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
    };
    let result = query(libc::SIOCGIFADDR).zip(query(libc::SIOCGIFNETMASK));
    // SAFETY: closing the fd opened above.
    unsafe { libc::close(fd) };
    result
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
impl LevelIrqResample {
    fn spawn(
        registration: Option<crate::kvm::PendingIrqfd>,
        pending: impl Fn() -> bool + Send + 'static,
        irq_evt: vmm_sys_util::eventfd::EventFd,
        resample_evt: vmm_sys_util::eventfd::EventFd,
    ) -> Result<Self> {
        use std::os::fd::AsRawFd;
        use std::sync::atomic::{AtomicBool, Ordering};

        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let wake = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
            .map_err(|error| VmmError::Kvm(format!("virtio IRQ resample wake: {error}")))?;
        let wake_thread = wake
            .try_clone()
            .map_err(|error| VmmError::Kvm(format!("virtio IRQ resample wake: {error}")))?;
        let handle = std::thread::Builder::new()
            .name("virtio-level-irq-resample".into())
            .spawn(move || {
                vmm_jailer::seccomp::SeccompProfile::helper().install_or_exit();
                while !stop_thread.load(Ordering::Acquire) {
                    let mut pollfds = [
                        libc::pollfd {
                            fd: resample_evt.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: wake_thread.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    // SAFETY: pollfds holds two initialized entries and the
                    // thread owns both eventfds for its entire lifetime.
                    let ready = unsafe { libc::poll(pollfds.as_mut_ptr(), 2, 100) };
                    if ready <= 0 || pollfds[0].revents == 0 {
                        continue;
                    }
                    let _ = resample_evt.read();
                    if pending() {
                        if let Err(error) = vmm_devices::virtio::signal_irq(&irq_evt) {
                            log::error!("virtio IRQ resample failed: {error}");
                            break;
                        }
                    }
                }
            })
            .map_err(|error| VmmError::Kvm(format!("spawn virtio IRQ resample: {error}")))?;
        Ok(Self {
            registration,
            stop,
            wake,
            handle: Some(handle),
        })
    }

    /// Wait for the irqfd registration started alongside this loop.
    fn finish_registration(&mut self) -> Result<()> {
        match self.registration.as_mut() {
            Some(pending) => pending.finish(),
            None => Ok(()),
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
impl Drop for LevelIrqResample {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        self.stop.store(true, Ordering::Release);
        let _ = self.wake.write(1);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn build_devices(
    config: &VmConfig,
    mem: &vmm_memory_backend::GuestMemory,
    handoff: Option<MigrationInputs>,
    bound_control_socket: Option<&Path>,
) -> Result<WiredDevices> {
    use vmm_devices::bus::{MmioDevice, MmioRange};
    use vmm_devices::virtio::blk_transport::VirtioBlkMmio;
    use vmm_devices::virtio::net_transport::VirtioNetMmio;
    use vmm_devices::virtio::rng::VirtioRng;
    use vmm_devices::virtio::rng_transport::VirtioRngMmio;

    const MMIO_START: u64 = 0xd000_0000;
    let gm = mem.inner.clone();
    let host_dirty = mem.host_dirty_tracker();
    let mut devices: Vec<(MmioRange, Box<dyn MmioDevice>)> = Vec::new();
    let mut acpi_devices: Vec<(u64, u64, u32, bool)> = Vec::new();
    let mut blks: Vec<Arc<VirtioBlkMmio>> = Vec::new();
    let mut blk_irq_evts: Vec<vmm_sys_util::eventfd::EventFd> = Vec::new();
    let mut blk_io_evts: Vec<vmm_sys_util::eventfd::EventFd> = Vec::new();
    let mut blk_mmio_bases = Vec::new();
    let mut nets: Vec<WiredNet> = Vec::new();
    // A migration's disks and TAPs arrive open; they must match the devices
    // the migrated state describes, one for one.
    let (mut handoff_taps, mut handoff_volumes) = match handoff {
        Some(handoff) => {
            if handoff.volumes.len() != config.volumes.len()
                || handoff.taps.len() != config.net.len()
            {
                return Err(VmmError::InvalidConfig(format!(
                    "migration handed over {} disks and {} TAPs for {} disks and {} NICs",
                    handoff.volumes.len(),
                    handoff.taps.len(),
                    config.volumes.len(),
                    config.net.len()
                )));
            }
            (Some(handoff.taps), Some(handoff.volumes.into_iter()))
        }
        None => (None, None),
    };

    for (i, vol) in config.volumes.iter().enumerate() {
        let irq = 5 + i as u32;
        let mmio_base = MMIO_START + (i as u64) * 0x1000;
        let backend = match handoff_volumes.as_mut().and_then(Iterator::next) {
            Some(files) => vmm_devices::virtio::blk_backend::BlkBackend::from_handoff(
                files.into_iter().map(std::fs::File::from).collect(),
                vol.read_only,
                &vol.path,
            ),
            None => crate::volume::open_volume_backend(vol),
        }
        .map_err(|e| VmmError::Device(format!("blk backend {}: {e}", vol.path)))?;
        let transport = Arc::new(VirtioBlkMmio::new(irq, backend));
        transport.set_guest_memory(gm.clone());
        transport.set_guest_dirty_tracker(host_dirty.clone());
        let irq_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
            .map_err(|e| VmmError::Kvm(format!("EventFd: {e}")))?;
        let io_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
            .map_err(|e| VmmError::Kvm(format!("EventFd: {e}")))?;
        transport.set_irq_evt(
            irq_evt
                .try_clone()
                .map_err(|e| VmmError::Kvm(format!("EventFd clone: {e}")))?,
        );
        devices.push((
            MmioRange::new(mmio_base, 0x1000),
            Box::new(transport.clone()),
        ));
        acpi_devices.push((mmio_base, 0x1000, irq, true));
        blks.push(transport);
        blk_irq_evts.push(irq_evt);
        blk_io_evts.push(io_evt);
        blk_mmio_bases.push(mmio_base);
        log::info!("volume {i}: {} at mmio 0x{mmio_base:x} irq {irq}", vol.path);
    }

    for (j, net) in config.net.iter().enumerate() {
        let slot = config.volumes.len() + j;
        let irq = 5 + slot as u32;
        let mmio_base = MMIO_START + (slot as u64) * 0x1000;
        let mac = parse_guest_mac(net.guest_mac.as_deref(), j);
        let tap = match handoff_taps.as_mut() {
            Some(taps) => {
                let index = taps
                    .iter()
                    .position(|(name, _)| *name == net.tap)
                    .ok_or_else(|| {
                        VmmError::InvalidConfig(format!(
                            "migration handed over no TAP named {}",
                            net.tap
                        ))
                    })?;
                let (_, fd) = taps.swap_remove(index);
                // from_inherited_fd checks the queue is this TAP.
                vmm_net::tap::Tap::from_inherited_fd(
                    std::os::fd::IntoRawFd::into_raw_fd(fd),
                    &net.tap,
                )
            }
            None => inherited_tap_fd(&net.tap)?
                .map(|fd| vmm_net::tap::Tap::from_inherited_fd(fd, &net.tap))
                .unwrap_or_else(|| vmm_net::tap::Tap::create(&net.tap)),
        }
        .map_err(|e| VmmError::Device(format!("tap {}: {e}", net.tap)))?;
        let dev = Arc::new(VirtioNetMmio::new(irq, mac));
        dev.set_guest_memory(gm.clone());
        dev.set_guest_dirty_tracker(host_dirty.clone());
        dev.set_tap_fd(tap.fd, tap.vnet_hdr);
        let irq_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
            .map_err(|e| VmmError::Kvm(format!("EventFd: {e}")))?;
        let io_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
            .map_err(|e| VmmError::Kvm(format!("EventFd: {e}")))?;
        dev.set_irq_evt(
            irq_evt
                .try_clone()
                .map_err(|e| VmmError::Kvm(format!("EventFd clone: {e}")))?,
        );
        devices.push((MmioRange::new(mmio_base, 0x1000), Box::new(dev.clone())));
        acpi_devices.push((mmio_base, 0x1000, irq, true));
        log::info!(
            "net {j}: tap={} mac={:02x?} at mmio 0x{mmio_base:x} irq {irq}",
            net.tap,
            mac
        );
        nets.push(WiredNet {
            dev,
            tap,
            irq_evt,
            io_evt,
            irq,
            mmio_base,
        });
    }

    // virtio-rng at the slot after all block + net devices (entropy for
    // restored/cloned guests to reseed their CRNG). It is bounded and serviced
    // synchronously on the MMIO bus, so it needs only a completion irqfd.
    let rng_slot = config.volumes.len() + config.net.len();
    let rng_irq_num = 5 + rng_slot as u32;
    let rng_mmio = MMIO_START + (rng_slot as u64) * 0x1000;
    let rng_dev = Arc::new(VirtioRngMmio::new(rng_irq_num, VirtioRng::new()));
    rng_dev.set_guest_memory(gm.clone());
    rng_dev.set_guest_dirty_tracker(host_dirty.clone());
    let rng_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
        .map_err(|e| VmmError::Kvm(format!("EventFd: {e}")))?;
    rng_dev.set_irq_evt(
        rng_evt
            .try_clone()
            .map_err(|e| VmmError::Kvm(format!("EventFd clone: {e}")))?,
    );
    devices.push((MmioRange::new(rng_mmio, 0x1000), Box::new(rng_dev.clone())));
    acpi_devices.push((rng_mmio, 0x1000, rng_irq_num, true));
    log::info!("virtio-rng at mmio 0x{rng_mmio:x} irq {rng_irq_num}");

    // virtio-vsock: the exec channel. Placed at the slot after rng. The guest
    // agent dials the host (CID 2) over vsock; the device bridges that to a
    // per-VM control socket the controller accepts on, giving exec its own
    // framed stream (no ttyS0 console interleaving, clean reconnect on restore).
    use vmm_devices::virtio::vsock::VirtioVsockMmio;
    const VSOCK_GUEST_CID: u64 = 3;
    let vsock_slot = rng_slot + 1;
    let vsock_irq = 5 + vsock_slot as u32;
    let vsock_mmio = MMIO_START + (vsock_slot as u64) * 0x1000;
    let control_socket = match bound_control_socket {
        Some(path) => path.to_path_buf(),
        None => {
            let path = unique_runtime_socket_path()?;
            let _ = std::fs::remove_file(&path);
            path
        }
    };
    let vsock_dev = Arc::new(VirtioVsockMmio::new(vsock_irq, VSOCK_GUEST_CID));
    vsock_dev.set_guest_memory(gm.clone());
    vsock_dev.set_guest_dirty_tracker(host_dirty.clone());
    if let Err(e) = vsock_dev.connect_uds(&control_socket) {
        log::warn!("vsock connect_uds({}): {e}", control_socket.display());
    }
    let vsock_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
        .map_err(|e| VmmError::Kvm(format!("EventFd: {e}")))?;
    vsock_dev.set_irq_evt(
        vsock_evt
            .try_clone()
            .map_err(|e| VmmError::Kvm(format!("EventFd clone: {e}")))?,
    );
    let vsock_io_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
        .map_err(|e| VmmError::Kvm(format!("EventFd: {e}")))?;
    devices.push((
        MmioRange::new(vsock_mmio, 0x1000),
        Box::new(vsock_dev.clone()),
    ));
    acpi_devices.push((vsock_mmio, 0x1000, vsock_irq, true));
    log::info!(
        "virtio-vsock at mmio 0x{vsock_mmio:x} irq {vsock_irq} guest_cid {VSOCK_GUEST_CID} → {}",
        control_socket.display()
    );

    // Keep the established block/net/rng/vsock slots stable for snapshot
    // compatibility. Balloon is appended after vsock and starts at target 0;
    // the control API can change the target after boot.
    use vmm_devices::virtio::balloon::VirtioBalloonMmio;
    let balloon_slot = vsock_slot + 1;
    let balloon_irq = 5 + balloon_slot as u32;
    let balloon_mmio = MMIO_START + (balloon_slot as u64) * 0x1000;
    let balloon_device = Arc::new(
        VirtioBalloonMmio::new(balloon_irq, mem.clone(), 0)
            .map_err(|error| VmmError::Device(format!("virtio-balloon: {error}")))?,
    );
    let balloon_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
        .map_err(|error| VmmError::Kvm(format!("balloon EventFd: {error}")))?;
    let balloon_resample_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
        .map_err(|error| VmmError::Kvm(format!("balloon resample EventFd: {error}")))?;
    balloon_device.set_irq_evt(
        balloon_evt
            .try_clone()
            .map_err(|error| VmmError::Kvm(format!("balloon EventFd clone: {error}")))?,
    );
    devices.push((
        MmioRange::new(balloon_mmio, 0x1000),
        Box::new(balloon_device.clone()),
    ));
    // Virtio-mmio interrupts are active-high level interrupts. Balloon needs
    // this particularly because config and used-ring causes can overlap.
    acpi_devices.push((balloon_mmio, 0x1000, balloon_irq, false));
    log::info!("virtio-balloon at mmio 0x{balloon_mmio:x} irq {balloon_irq}");

    let memory = if config.memory.boot_size_mib.is_some() {
        let slot = balloon_slot + 1;
        let irq = 5 + slot as u32;
        if irq >= 24 {
            return Err(VmmError::InvalidConfig(
                "virtio-mem exceeds IOAPIC IRQ capacity".into(),
            ));
        }
        let base = MMIO_START + slot as u64 * 0x1000;
        let device = Arc::new(
            vmm_devices::virtio::mem::VirtioMemMmio::new(irq, mem.clone())
                .map_err(VmmError::Device)?,
        );
        let irq_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
            .map_err(|e| VmmError::Kvm(e.to_string()))?;
        let resample_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK)
            .map_err(|e| VmmError::Kvm(e.to_string()))?;
        device.set_irq_evt(
            irq_evt
                .try_clone()
                .map_err(|e| VmmError::Kvm(e.to_string()))?,
        );
        devices.push((MmioRange::new(base, 0x1000), Box::new(device.clone())));
        acpi_devices.push((base, 0x1000, irq, false));
        Some(WiredMemory {
            device,
            irq_evt,
            resample_evt,
            irq,
        })
    } else {
        None
    };

    Ok(WiredDevices {
        memory,
        devices,
        acpi_devices,
        blks,
        blk_irq_evts,
        blk_io_evts,
        blk_mmio_bases,
        nets,
        rng: rng_dev,
        rng_irq: Some((rng_irq_num, rng_evt)),
        vsock: Some(WiredVsock {
            device: vsock_dev,
            irq_evt: vsock_evt,
            irq: vsock_irq,
            io_evt: vsock_io_evt,
            mmio_base: vsock_mmio,
            control_socket,
        }),
        balloon: Some(WiredBalloon {
            device: balloon_device,
            irq_evt: balloon_evt,
            resample_evt: balloon_resample_evt,
            irq: balloon_irq,
        }),
    })
}

/// Parse a `xx:xx:xx:xx:xx:xx` MAC, falling back to a deterministic locally
/// administered address (02:00:00:00:00:NN) if absent or malformed.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn inherited_tap_fd(tap_name: &str) -> Result<Option<i32>> {
    let Some(spec) = std::env::var_os("VMM_TAP_FDS") else {
        return Ok(None);
    };
    let spec = spec
        .into_string()
        .map_err(|_| VmmError::Device("VMM_TAP_FDS is not valid UTF-8".into()))?;
    parse_inherited_tap_fd(tap_name, &spec).map(Some)
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn parse_inherited_tap_fd(tap_name: &str, spec: &str) -> Result<i32> {
    let mut matched = None;
    for entry in spec.split(',').filter(|entry| !entry.is_empty()) {
        let (name, raw_fd) = entry
            .split_once('=')
            .ok_or_else(|| VmmError::Device(format!("invalid VMM_TAP_FDS entry {entry:?}")))?;
        let fd = raw_fd
            .parse::<i32>()
            .map_err(|_| VmmError::Device(format!("invalid inherited TAP fd in {entry:?}")))?;
        if name == tap_name && matched.replace(fd).is_some() {
            return Err(VmmError::Device(format!(
                "duplicate inherited TAP mapping for {tap_name}"
            )));
        }
    }
    matched.ok_or_else(|| {
        VmmError::Device(format!(
            "VMM_TAP_FDS is set but has no inherited descriptor for {tap_name}"
        ))
    })
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn parse_guest_mac(spec: Option<&str>, index: usize) -> [u8; 6] {
    let default = [0x02, 0x00, 0x00, 0x00, 0x00, (index as u8).wrapping_add(1)];
    let Some(s) = spec else {
        return default;
    };
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        log::warn!("net mac {s:?}: expected 6 colon-separated bytes; using default");
        return default;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        match u8::from_str_radix(p.trim(), 16) {
            Ok(b) => mac[i] = b,
            Err(_) => {
                log::warn!("net mac {s:?}: bad byte {p:?}; using default");
                return default;
            }
        }
    }
    mac
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
fn serialize_state_blob(
    entry: u64,
    mem_size: u64,
    vcpu_state: &VcpuStateSave,
    config: &VmConfig,
) -> Vec<u8> {
    let blob = StateBlob {
        entry,
        mem_size,
        vcpu: vcpu_state.clone(),
        kernel_path: config.kernel.path.clone(),
        cmdline: config.kernel.cmdline.clone(),
        vcpus: config.vcpus.count as u64,
        volumes: config.volumes.clone(),
        net: config.net.clone(),
        vcpu_full: None,
        vcpu_full_aps: Vec::new(),
        vm_full: None,
        serial: Default::default(),
        virtio_blk: Vec::new(),
        virtio_net: Vec::new(),
        vsock: None,
        serial_runtime: None,
        virtio_mem: None,
        rng: None,
    };

    encode_state_blob(&blob, None).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    #[ignore = "requires /dev/kvm"]
    fn smp_restore_keeps_an_older_guests_tsc_synchronized() {
        use crate::cpu_template::CpuTemplate;
        use crate::kvm::KvmVm;
        use crate::vcpu_setup::capture_vcpu_full_state;
        use vmm_memory_backend::GuestMemory;

        let new_vm = || {
            KvmVm::new_with_options(
                GuestMemory::new(16 << 20).unwrap(),
                vec![],
                CpuTemplate::bare(),
                true,
            )
            .unwrap()
        };
        let source = new_vm();
        let mut states = Vec::new();
        for id in 0..4 {
            let cpu = source.create_vcpu(id).unwrap();
            source.apply_boot_cpuid(&cpu, id).unwrap();
            let mut state = capture_vcpu_full_state(&cpu).unwrap();
            // Simulate a two-second guest with 10 ms of accumulated lag
            // per AP. This is well inside KVM's one-second matching window.
            let khz = u64::from(cpu.get_tsc_khz().unwrap());
            state.msrs.iter_mut().find(|m| m.0 == 0x10).unwrap().1 =
                khz * (2000 - 10 * u64::from(id));
            states.push(state);
        }
        let dest = new_vm();
        let cpus = restore_vcpus(&dest, &states[0], &states[1..], None).unwrap();
        assert_eq!(cpus.len(), 4);
        let read = |i: usize| {
            let mut msrs = kvm_bindings::Msrs::from_entries(&[kvm_bindings::kvm_msr_entry {
                index: 0x10,
                ..Default::default()
            }])
            .unwrap();
            assert_eq!(cpus[i].1.get_msrs(&mut msrs).unwrap(), 1);
            msrs.as_slice()[0].data
        };
        for i in 1..cpus.len() {
            let before = read(0);
            let ap = read(i);
            let after = read(0);
            assert!(
                (before..=after).contains(&ap),
                "CPU {i}: {before} {ap} {after}"
            );
        }
    }

    #[test]
    fn readiness_requires_current_nonce_and_privileged_transport() {
        let token = "0123456789abcdef";
        assert!(
            privileged_agent_probe_reply(b"VMM_PROBE_OK:0123456789abcdef:TRANSPORT=2", token)
                .unwrap()
        );
        for reply in [
            b"VMM_PROBE_OK:0123456789abcdef".as_slice(),
            b"VMM_PROBE_OK:0123456789abcdef:TRANSPORT=1".as_slice(),
        ] {
            assert!(privileged_agent_probe_reply(reply, token)
                .unwrap_err()
                .to_string()
                .contains("AGENT_TRANSPORT_INCOMPATIBLE"));
        }
        for reply in [
            b"VMM_PROBE_OK:fedcba9876543210:TRANSPORT=2".as_slice(),
            b"VMM_PROBE_OK:fedcba9876543210".as_slice(),
            b"VMM_AGENT_READY".as_slice(),
        ] {
            assert!(!privileged_agent_probe_reply(reply, token).unwrap());
        }
    }

    /// A guest as the readiness wait sees it, about 2 ms per read of its output.
    /// Its agent has the serial port open from read `opens_at` on; a question
    /// asked before that is lost.
    struct ProbedGuest {
        reads: std::cell::Cell<usize>,
        opens_at: usize,
        asked_at: std::cell::RefCell<Vec<usize>>,
        output: std::cell::RefCell<Vec<u8>>,
    }

    impl ProbedGuest {
        fn new(opens_at: usize) -> Self {
            Self {
                reads: 0.into(),
                opens_at,
                asked_at: Vec::new().into(),
                output: Vec::new().into(),
            }
        }

        fn print(&self, text: &str) {
            self.output.borrow_mut().extend_from_slice(text.as_bytes());
        }

        fn ask(&self, token: &str) {
            self.asked_at.borrow_mut().push(self.reads.get());
            if self.reads.get() >= self.opens_at {
                self.print(&format!(
                    "VMM_PROBE_OK:{token}:TRANSPORT=2\nVMM_PROBE_OK:{token}\n"
                ));
            }
        }

        fn read_output(&self) -> Vec<u8> {
            self.reads.set(self.reads.get() + 1);
            if self.reads.get() == self.opens_at {
                self.print("VMM_AGENT_READY\n");
            }
            self.output.take()
        }

        /// Ask once and wait, as `exec` does for the empty command.
        fn probe(&self, token: &str, timeout_ms: u64) -> Result<bool> {
            self.ask(token);
            await_probe_reply(
                token,
                std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms),
                || self.read_output(),
                || self.ask(token),
            )
        }
    }

    #[test]
    fn a_readiness_question_lost_during_boot_is_asked_again() {
        let guest = ProbedGuest::new(5);
        assert!(guest.probe("0123456789abcdef", 10_000).unwrap());
        assert_eq!(*guest.asked_at.borrow(), [0, 5]);

        // The agent is up already, as after a resume.
        let guest = ProbedGuest::new(0);
        assert!(guest.probe("0123456789abcdef", 10_000).unwrap());
        assert_eq!(*guest.asked_at.borrow(), [0]);
    }

    /// The agent's vsock and serial workers are separate processes. When the
    /// first has dialed in, the second may still need 20 ms to open the port:
    /// only the ready line on the port itself says that a question is read.
    #[test]
    fn a_readiness_question_is_not_repeated_before_the_serial_port_is_open() {
        let guest = ProbedGuest::new(10);
        assert!(guest.probe("0123456789abcdef", 10_000).unwrap());
        assert_eq!(*guest.asked_at.borrow(), [0, 10]);
    }

    #[test]
    fn a_guest_that_prints_the_ready_line_is_asked_at_most_once_more() {
        let guest = ProbedGuest::new(usize::MAX);
        guest.print(&"VMM_AGENT_READY\r\n".repeat(50));
        assert!(!guest.probe("0123456789abcdef", 100).unwrap());
        assert_eq!(guest.asked_at.borrow().len(), 2);

        // Without the line there is one question, and no answer is made up.
        let guest = ProbedGuest::new(usize::MAX);
        guest.print("login: VMM_AGENT_READY?\n");
        assert!(!guest.probe("0123456789abcdef", 100).unwrap());
        assert_eq!(*guest.asked_at.borrow(), [0]);
    }

    #[test]
    fn a_late_second_answer_does_not_answer_the_next_readiness_question() {
        let (earlier, later) = ("0123456789abcdef", "0123456789abcdf0");
        let guest = ProbedGuest::new(0);
        guest.ask(earlier);
        guest.ask(earlier);
        // Both answers arrive only now, and the guest reads nothing any more.
        let late = ProbedGuest::new(usize::MAX);
        late.output.replace(guest.output.take());
        assert!(!late.probe(later, 100).unwrap());
        assert!(late.output.borrow().is_empty());

        // The right answer behind them still counts.
        guest.ask(earlier);
        assert!(guest.probe(later, 10_000).unwrap());
    }

    #[test]
    fn free_huge_page_blocks_counts_order_nine_and_up() {
        let info = "Node 0, zone      DMA      2      1      0      0      0      0      0      0      1      2      2\n\
                    Node 0, zone    DMA32   8196   4538   3208   2649   1798   1230    537    168     17      2      0\n\
                    Node 0, zone   Normal  78576  37189  20208  13349   7715   4641   1790    675     70     16      3\n";
        // order 9 + 2 x order 10: DMA 2 + 4, DMA32 2 + 0, Normal 16 + 6.
        assert_eq!(free_huge_page_blocks(info), 30);
        assert_eq!(free_huge_page_blocks(""), 0);
    }

    #[test]
    fn clone_repair_reports_only_a_recognized_stage_from_the_failed_request() {
        assert_eq!(last_clone_repair_stage(""), None);
        assert_eq!(last_clone_repair_stage("stage=unrecognized\n"), None);
        assert_eq!(
            last_clone_repair_stage("stage=clock\nstage=entropy\nother stderr\n"),
            Some("entropy")
        );
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn hotplug_snapshot_trailer_preserves_layout_and_validates_maximum() {
        let memory = vmm_memory_backend::GuestMemory::new_hotplug(512 << 20, 256 << 20).unwrap();
        let device = vmm_devices::virtio::mem::VirtioMemMmio::new(10, memory).unwrap();
        device.set_target_total_mib(512).unwrap();
        let rng = vmm_devices::virtio::rng_transport::VirtioRngMmio::new(
            7,
            vmm_devices::virtio::rng::VirtioRng::new(),
        );
        let blob = StateBlob {
            virtio_mem: Some(vmm_devices::persist::Persist::save(&device)),
            rng: Some(vmm_devices::persist::Persist::save(&rng)),
            ..Default::default()
        };
        let encoded = encode_state_blob(&blob, None).unwrap();
        let (decoded, _, _) = decode_state_blob(&encoded).unwrap();
        assert_eq!(decoded.virtio_mem, blob.virtio_mem);
        // Both trailers decode when present together (rng first).
        assert_eq!(decoded.rng, blob.rng);
        assert!(validate_restored_runtime_shape(&blob, false, false, false, 0, 1).is_err());
        let restored = allocate_snapshot_memory(512 << 20, &encoded).unwrap();
        assert_eq!(restored.low_size_bytes, 256 << 20);
        assert_eq!(restored.gpa_to_offset(1 << 32), Some(256 << 20));
        assert!(allocate_snapshot_memory(640 << 20, &encoded).is_err());
        let mut truncated = encoded.clone();
        truncated.truncate(truncated.len() - 4);
        assert!(decode_state_blob(&truncated).is_none());
    }

    #[test]
    fn repair_ack_requires_the_current_incarnation_and_requested_hook() {
        let id = "ab".repeat(16);
        let plain = format!("TARIT_CLONE_REPAIR_V3_OK {id}");
        let hooked = format!("TARIT_CLONE_REPAIR_V3_HOOK_OK {id}");
        assert!(clone_repair_acknowledged(&plain, &id, false));
        assert!(clone_repair_acknowledged(&hooked, &id, true));
        assert!(!clone_repair_acknowledged(&plain, &id, true));
        assert!(!clone_repair_acknowledged(&hooked, &"cd".repeat(16), true));
        assert!(!clone_repair_acknowledged(
            &format!("{hooked} extra"),
            &id,
            true
        ));
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn clone_repair_v3_command_has_fixed_width_realtime_suffix() {
        let nonce = "ab".repeat(48);
        let command = build_clone_repair_v3_command(
            &nonce,
            std::time::Duration::new(0x0102_0304_0506_0708, 0x0102_0304),
        );
        assert_eq!(
            command,
            format!("__TARIT_CLONE_REPAIR_V3__{nonce}010203040506070801020304")
        );
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn inherited_tap_mapping_requires_the_requested_tap() {
        let error = parse_inherited_tap_fd("tap-wanted", "tap-other=17").unwrap_err();
        assert!(error.to_string().contains("tap-wanted"));
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn inherited_tap_mapping_returns_the_exact_descriptor() {
        assert_eq!(
            parse_inherited_tap_fd("tap-wanted", "tap-other=17,tap-wanted=23").unwrap(),
            23
        );
    }
    use crate::config::{
        KernelConfig, MemoryConfig, NetConfig, VcpuConfig, VmConfig, VolumeConfig,
    };
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;

    #[cfg(unix)]
    fn write_private(path: &Path, bytes: &[u8]) {
        let mut options = std::fs::OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut file = options.open(path).expect("create private test file");
        std::io::Write::write_all(&mut file, bytes).expect("write private test file");
        file.sync_all().expect("sync private test file");
    }

    fn cfg() -> VmConfig {
        VmConfig {
            kernel: KernelConfig {
                path: "/vmlinux".into(),
                cmdline: "console=ttyS0".into(),
                initramfs: None,
            },
            memory: MemoryConfig {
                size_mib: 128,
                boot_size_mib: None,
            },
            vcpus: VcpuConfig { count: 2 },
            volumes: vec![],
            net: vec![],
        }
    }

    fn controller_in_state(state: VmState) -> VmmController {
        let controller = VmmController::new();
        *controller.lock() = Some(VmInstance {
            state,
            generation: next_vm_generation(),
            created_at: std::time::Instant::now(),
            last_snapshot: None,
            base_identity: None,
            restore_base: None,
            transient_files: VmTransientFiles::default(),
            dirty_logging: false,
            config: cfg(),
            guest_mem: None,
            state_blob: None,
            mem_dump: Some(vec![0; 4096]),
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            lazy_restore: None,
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            running: None,
            runtime_dir: RuntimeDirUse::acquire(),
        });
        controller
    }

    #[test]
    fn occupied_restore_rejects_before_snapshot_io_and_preserves_the_instance() {
        for state in [
            VmState::Created,
            VmState::Running,
            VmState::Paused,
            VmState::Suspended,
            VmState::Stopped,
        ] {
            let controller = controller_in_state(state);
            let generation = controller.lock().as_ref().unwrap().generation;
            for _ in 0..2 {
                let error = controller
                    .restore_with_memory_target(
                        "/nonexistent/restore-must-not-open-this",
                        None,
                        None,
                        None,
                        tarit_proto::RestoreMemoryPolicy::default(),
                        None,
                        None,
                    )
                    .unwrap_err();
                assert!(error.to_string().contains("VM already exists"), "{error}");
                let slot = controller.lock();
                let vm = slot.as_ref().unwrap();
                assert_eq!(vm.generation, generation);
                assert_eq!(vm.state, state);
                assert_eq!(vm.mem_dump.as_ref().unwrap(), &vec![0; 4096]);
            }
            // Failure released its lifecycle reservation, so teardown is usable.
            controller.stop().unwrap();
            assert!(controller.lock().is_none());
        }
    }

    #[test]
    fn pause_group_rolls_back_every_target_and_reports_uncertainty() {
        struct Target {
            id: usize,
            fail_request: bool,
            fail_pause: bool,
            fail_resume: bool,
            log: Arc<Mutex<Vec<(usize, &'static str)>>>,
        }
        impl Target {
            fn step(&self, name: &'static str, fail: bool) -> Result<()> {
                self.log.lock().unwrap().push((self.id, name));
                if fail {
                    Err(VmmError::Snapshot(format!("injected {name}")))
                } else {
                    Ok(())
                }
            }
        }
        impl SnapshotPauseTarget for Target {
            fn request_pause(&self) -> Result<()> {
                self.step("request", self.fail_request)
            }
            fn wait_paused(&self) -> Result<()> {
                self.step("pause", self.fail_pause)
            }
            fn resume_target(&self) {
                self.step("resume", false).unwrap();
            }
            fn wait_resumed(&self) -> Result<()> {
                self.step("rollback", self.fail_resume)
            }
        }
        for request_failure in [true, false] {
            for rollback_failure in [true, false] {
                let log = Arc::new(Mutex::new(Vec::new()));
                let targets = (0..3)
                    .map(|id| Target {
                        id,
                        fail_request: request_failure && id == 1,
                        fail_pause: !request_failure && id == 1,
                        fail_resume: rollback_failure && id == 2,
                        log: log.clone(),
                    })
                    .collect::<Vec<_>>();
                let refs = targets.iter().collect::<Vec<_>>();
                let (error, confirmed) = pause_vcpu_group(&refs).unwrap_err();
                assert_eq!(confirmed, !rollback_failure);
                let controller = controller_in_state(VmState::Running);
                let mut slot = controller.lock();
                let vm = slot.as_mut().unwrap();
                let error = resolve_vcpu_pause(vm, Err((error, confirmed))).unwrap_err();
                assert_eq!(
                    vm.state,
                    if confirmed {
                        VmState::Running
                    } else {
                        VmState::Stopped
                    }
                );
                drop(slot);
                assert!(error.to_string().contains(if request_failure {
                    "injected request"
                } else {
                    "injected pause"
                }));
                assert_eq!(
                    error.to_string().contains("failed to confirm"),
                    rollback_failure
                );
                let log = log.lock().unwrap();
                let resume_start = log.iter().position(|(_, step)| *step == "resume").unwrap();
                assert_eq!(
                    &log[resume_start..],
                    &[
                        (0, "resume"),
                        (1, "resume"),
                        (2, "resume"),
                        (0, "rollback"),
                        (1, "rollback"),
                        (2, "rollback")
                    ]
                );
                if !request_failure {
                    assert_eq!(&log[..3], &[(0, "request"), (1, "request"), (2, "request")]);
                }
            }
        }
    }

    #[test]
    fn unconfirmed_vcpu_resume_stops_instead_of_recording_paused() {
        struct Target {
            id: usize,
            fail_resume: bool,
            log: Arc<Mutex<Vec<(usize, &'static str)>>>,
        }
        impl SnapshotPauseTarget for Target {
            fn request_pause(&self) -> Result<()> {
                unreachable!("resume only")
            }
            fn wait_paused(&self) -> Result<()> {
                unreachable!("resume only")
            }
            fn resume_target(&self) {
                self.log.lock().unwrap().push((self.id, "resume"));
            }
            fn wait_resumed(&self) -> Result<()> {
                self.log.lock().unwrap().push((self.id, "confirm"));
                if self.fail_resume {
                    Err(VmmError::Snapshot("injected resume timeout".into()))
                } else {
                    Ok(())
                }
            }
        }
        for (initial_state, unconfirmed) in [
            (VmState::Paused, false),
            (VmState::Paused, true),
            (VmState::Running, false),
            (VmState::Running, true),
        ] {
            let log = Arc::new(Mutex::new(Vec::new()));
            let targets = (0..3)
                .map(|id| Target {
                    id,
                    fail_resume: unconfirmed && id == 1,
                    log: log.clone(),
                })
                .collect::<Vec<_>>();
            let refs = targets.iter().collect::<Vec<_>>();
            let controller = controller_in_state(initial_state);
            let mut slot = controller.lock();
            let vm = slot.as_mut().unwrap();
            let result = resolve_vcpu_resume(vm, resume_vcpu_group(&refs));
            assert_eq!(result.is_err(), unconfirmed);
            // Success leaves the state to the caller; failure is terminal.
            assert_eq!(
                vm.state,
                if unconfirmed {
                    VmState::Stopped
                } else {
                    initial_state
                }
            );
            drop(slot);
            assert_eq!(
                &log.lock().unwrap()[..3],
                &[(0, "resume"), (1, "resume"), (2, "resume")],
                "every vCPU is released before any acknowledgement is awaited"
            );
            if unconfirmed {
                assert!(controller.pause().is_err());
                assert!(controller
                    .snapshot(false)
                    .unwrap_err()
                    .to_string()
                    .contains("stopped"));
                assert!(controller
                    .suspend()
                    .unwrap_err()
                    .to_string()
                    .contains("stopped"));
            }
        }
    }

    #[test]
    fn live_snapshot_source_is_paused_only_while_every_vcpu_holds_its_pause() {
        // (pause still requested, parked, thread exited)
        let running = (false, false, false);
        let held = (true, true, false);
        let unconfirmed = (false, true, false);
        let exited = (false, true, true);
        assert_eq!(
            live_source_vcpus([running, running]),
            LiveSourceVcpus::Released
        );
        assert_eq!(live_source_vcpus([held, held]), LiveSourceVcpus::Held);
        // Main recorded Paused for each of these.
        let uncertain: [&[(bool, bool, bool)]; 4] = [
            &[running, unconfirmed],
            &[unconfirmed, unconfirmed],
            &[held, exited],
            &[exited],
        ];
        for vcpus in uncertain {
            assert_eq!(
                live_source_vcpus(vcpus.iter().copied()),
                LiveSourceVcpus::Uncertain
            );
        }

        for (vcpus, expected) in [
            (LiveSourceVcpus::Released, VmState::Running),
            (LiveSourceVcpus::Held, VmState::Paused),
            (LiveSourceVcpus::Uncertain, VmState::Stopped),
        ] {
            let controller = controller_in_state(VmState::Running);
            settle_live_snapshot_source(controller.lock().as_mut().unwrap(), vcpus);
            assert_eq!(controller.lock().as_ref().unwrap().state, expected);
        }
    }

    #[test]
    fn uncertain_pause_is_terminal_and_rejects_state_capture() {
        let controller = controller_in_state(VmState::Running);
        stop_after_uncertain_pause(controller.lock().as_mut().unwrap());
        assert_eq!(controller.lock().as_ref().unwrap().state, VmState::Stopped);
        assert!(controller.pause().is_err());
        assert!(controller.resume().is_err());
        assert!(controller
            .snapshot(false)
            .unwrap_err()
            .to_string()
            .contains("stopped"));
        assert!(controller
            .suspend()
            .unwrap_err()
            .to_string()
            .contains("stopped"));
        assert_eq!(controller.lock().as_ref().unwrap().state, VmState::Stopped);
        controller.stop().unwrap();
        assert!(controller.lock().is_none());
    }

    fn net(tap: &str, mac: &str, ip: &str) -> NetConfig {
        NetConfig {
            tap: tap.into(),
            guest_mac: Some(mac.into()),
            guest_ip: Some(ip.into()),
            port_forwards: Vec::new(),
        }
    }

    #[test]
    fn restore_networks_require_an_explicit_valid_replacement() {
        let mut config = cfg();
        config.net = vec![net("tap-old", "02:00:00:00:00:01", "10.0.0.2")];
        let error = apply_restore_network_override(&mut config, None).unwrap_err();
        assert!(error.to_string().contains("explicit net replacement"));

        let error = apply_restore_network_override(&mut config, Some(Vec::new())).unwrap_err();
        assert!(error.to_string().contains("does not match"));

        apply_restore_network_override(
            &mut config,
            Some(vec![net("tap-new", "02:00:00:00:00:02", "10.0.0.3")]),
        )
        .unwrap();
        assert_eq!(config.net[0].tap, "tap-new");
        assert_eq!(config.net[0].guest_ip.as_deref(), Some("10.0.0.3"));
    }

    // A regular snapshot's disk capture must work without reflink (sparse
    // extent copy), leave the live upper untouched, and be marked as a
    // template so restores never write it.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn snapshot_overlay_capture_copies_extents_and_marks_a_template() {
        use std::os::unix::fs::FileExt as _;
        let dir = private_runtime_dir().unwrap();
        let live = dir.join(format!("t-live-{}.cow", std::process::id()));
        {
            let file = std::fs::OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .open(&live)
                .unwrap();
            file.set_len(64 << 20).unwrap();
            file.write_all_at(&[0xAB; 4096], 4096).unwrap();
            file.write_all_at(&[0xCD; 4096], 32 << 20).unwrap();
        }
        let captured = capture_snapshot_overlay(&live).unwrap();
        let mut page = [0u8; 4096];
        captured.file().read_exact_at(&mut page, 4096).unwrap();
        assert_eq!(page, [0xAB; 4096]);
        captured.file().read_exact_at(&mut page, 32 << 20).unwrap();
        assert_eq!(page, [0xCD; 4096]);
        captured.file().read_exact_at(&mut page, 16 << 20).unwrap();
        assert_eq!(page, [0; 4096], "holes stay zero");
        assert!(is_disk_template(captured.path()));
        assert!(!is_disk_template(&live), "the live upper is not a template");

        // A disk written directly is captured whole, from outside the VMM's
        // private directories, and is also a template.
        let shared = std::env::temp_dir().join(format!("t-direct-{}.img", std::process::id()));
        {
            let file = std::fs::File::create(&shared).unwrap();
            file.set_len(8 << 20).unwrap();
            file.write_all_at(&[0x5A; 4096], 1 << 20).unwrap();
        }
        let disk = capture_snapshot_disk(&shared).unwrap();
        disk.file().read_exact_at(&mut page, 1 << 20).unwrap();
        assert_eq!(page, [0x5A; 4096]);
        assert!(is_disk_template(disk.path()));

        // Restore gives every template volume a private upper and leaves
        // plain overlays, read-only disks and the templates themselves alone.
        let captured_path = captured.path().to_string_lossy().into_owned();
        let disk_path = disk.path().to_string_lossy().into_owned();
        let mut config = cfg();
        config.volumes = vec![
            VolumeConfig {
                path: "/base/rootfs.ext4".into(),
                read_only: false,
                overlay: Some(captured_path.clone()),
                inherited_fd: None,
            },
            VolumeConfig {
                path: disk_path.clone(),
                read_only: false,
                overlay: None,
                inherited_fd: None,
            },
            VolumeConfig {
                path: "/base/data.ext4".into(),
                read_only: false,
                overlay: Some(live.to_string_lossy().into_owned()),
                inherited_fd: None,
            },
            VolumeConfig {
                path: disk_path.clone(),
                read_only: true,
                overlay: None,
                inherited_fd: None,
            },
        ];
        let private = privatize_template_volumes(&mut config).unwrap();
        assert_eq!(private.len(), 2);
        let seeded = config.volumes[0].overlay.clone().unwrap();
        assert_ne!(seeded, captured_path);
        let seeded_file = std::fs::File::open(&seeded).unwrap();
        seeded_file.read_exact_at(&mut page, 4096).unwrap();
        assert_eq!(page, [0xAB; 4096], "template upper is copied");
        assert!(!is_disk_template(Path::new(&seeded)));
        assert_eq!(
            config.volumes[1].path, disk_path,
            "template disk stays the lower"
        );
        let empty_upper = config.volumes[1].overlay.clone().unwrap();
        assert!(
            vmm_devices::virtio::blk_backend::BlkBackend::open_cow(
                Path::new(&disk_path),
                Path::new(&empty_upper),
            )
            .is_ok(),
            "the template disk gets an initialized private upper"
        );
        assert_eq!(
            config.volumes[2].overlay.as_deref(),
            Some(live.to_str().unwrap()),
            "a plain overlay is not a template"
        );
        assert!(
            config.volumes[3].overlay.is_none(),
            "read-only disks need no upper"
        );

        for file in private.iter().chain([&captured, &disk]) {
            remove_owned_scratch_file(file);
        }
        let _ = std::fs::remove_file(&live);
        let _ = std::fs::remove_file(&shared);
    }

    // The snapshot state must name the captured overlay while keeping every
    // other field.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn snapshot_state_points_at_the_captured_overlay() {
        let blob = StateBlob {
            mem_size: 1 << 20,
            vcpus: 2,
            volumes: vec![
                VolumeConfig {
                    path: "/base/rootfs.ext4".into(),
                    read_only: false,
                    overlay: Some("/live/rootfs.cow".into()),
                    inherited_fd: None,
                },
                VolumeConfig {
                    path: "/data.ext4".into(),
                    read_only: true,
                    overlay: None,
                    inherited_fd: None,
                },
            ],
            ..Default::default()
        };
        let encoded = encode_state_blob(&blob, None).unwrap();
        let rewritten = with_snapshot_volumes(
            &encoded,
            &[
                (0, CapturedDisk::Overlay("/snap/captured.cow".into())),
                (1, CapturedDisk::Disk("/snap/data.img".into())),
            ],
        )
        .unwrap();
        let (decoded, _, _) = decode_state_blob(&rewritten).unwrap();
        assert_eq!(decoded.volumes[0].path, "/base/rootfs.ext4");
        assert_eq!(
            decoded.volumes[0].overlay.as_deref(),
            Some("/snap/captured.cow")
        );
        assert_eq!(decoded.volumes[1].path, "/snap/data.img");
        assert!(decoded.volumes[1].overlay.is_none());
        assert_eq!((decoded.mem_size, decoded.vcpus), (1 << 20, 2));
        assert!(
            with_snapshot_volumes(&encoded, &[(5, CapturedDisk::Overlay("/x.cow".into()))])
                .is_err()
        );
    }

    // A snapshot moved together with its captured overlay still finds it.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn moved_snapshot_finds_its_overlay_beside_it() {
        let dir = private_runtime_dir().unwrap();
        let name = format!("t-moved-{}.cow", std::process::id());
        let beside = dir.join(&name);
        std::fs::write(&beside, b"").unwrap();
        let mut config = cfg();
        config.volumes = vec![VolumeConfig {
            path: "/base/rootfs.ext4".into(),
            read_only: false,
            overlay: Some(format!("/gone/{name}")),
            inherited_fd: None,
        }];
        let snapshot = dir.join("t-moved.snap");
        relocate_moved_snapshot_disks(&mut config, snapshot.to_str().unwrap());
        assert_eq!(
            config.volumes[0].overlay.as_deref(),
            Some(beside.to_str().unwrap())
        );
        let _ = std::fs::remove_file(&beside);
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn unpopulated_anonymous_pages_are_written_as_zero_without_being_read() {
        const PAGE: usize = 4096;
        let pages = 512;
        // SAFETY: a fresh private anonymous mapping owned by this test.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                pages * PAGE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        assert_ne!(addr, libc::MAP_FAILED);
        // SAFETY: the mapping above is pages * PAGE bytes and live until munmap.
        let mem = unsafe { std::slice::from_raw_parts_mut(addr.cast::<u8>(), pages * PAGE) };
        mem[3 * PAGE] = 1;
        mem[300 * PAGE + 7] = 2;
        mem[511 * PAGE..].fill(3);
        // A touched-but-zero page is populated and must still be checked.
        mem[100 * PAGE] = 5;
        mem[100 * PAGE] = 0;

        let populated = populated_pages(mem.as_ptr(), mem.len()).expect("pagemap");
        assert!(populated[3] && populated[300] && populated[511] && populated[100]);
        assert!(!populated[200], "never-touched pages are unpopulated");

        let file = tempfile::tempfile().unwrap();
        let crc =
            write_sparse_at_with_crc(&file, 0, mem, Some(&populated), &mut |_| Ok(())).unwrap();
        // Check before this test reads `mem` itself: reading would populate it.
        let after = populated_pages(mem.as_ptr(), mem.len()).expect("pagemap");
        assert!(
            !after[200],
            "the writer must not fault in unpopulated pages"
        );
        assert_eq!(crc, crc32fast::hash(mem));
        file.set_len(mem.len() as u64).unwrap();
        let mut back = vec![0u8; mem.len()];
        std::os::unix::fs::FileExt::read_exact_at(&file, &mut back, 0).unwrap();
        assert_eq!(back, mem);
        // SAFETY: unmapping exactly the mapping created above.
        unsafe { libc::munmap(addr, pages * PAGE) };
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn deferred_snapshot_of_file_backed_ram_matches_a_full_read() {
        use std::io::Write as _;
        const PAGE: usize = 4096;
        let pages = 256;

        // A base image with data, zero pages and a hole, plus a newer run
        // layered over part of it, as a chain restore maps them.
        let mut base = tempfile::tempfile().unwrap();
        let mut image = vec![0u8; pages * PAGE];
        for page in 0..pages {
            if page % 3 != 0 {
                image[page * PAGE..(page + 1) * PAGE].fill((page % 251) as u8 + 1);
            }
        }
        base.write_all(&image).unwrap();
        base.set_len((pages * PAGE + PAGE) as u64).unwrap(); // trailing hole
        let mut diff = tempfile::tempfile().unwrap();
        diff.write_all(&vec![0xd1u8; 8 * PAGE]).unwrap();

        let mem = vmm_memory_backend::GuestMemory::new((pages * PAGE) as u64).unwrap();
        mem.map_file_private(&base, 0).unwrap();
        mem.map_file_range_private(&diff, 0, (40 * PAGE) as u64, (8 * PAGE) as u64)
            .unwrap();
        // Guest writes, a guest write of zeros, and a balloon discard.
        mem.write_phys((5 * PAGE) as u64, &[0xee; 100]).unwrap();
        mem.write_phys((41 * PAGE) as u64, &[0x77; PAGE]).unwrap();
        mem.write_phys((7 * PAGE) as u64, &[0u8; PAGE]).unwrap();
        mem.discard_range((100 * PAGE) as u64, (10 * PAGE) as u64)
            .unwrap();
        mem.write_phys((105 * PAGE) as u64, &[0x55; 10]).unwrap();

        // SAFETY: `mem` owns this mapping for the whole test.
        let ram = unsafe { std::slice::from_raw_parts(mem.as_ptr(), pages * PAGE) };
        let populated = populated_pages(ram.as_ptr(), ram.len()).expect("pagemap");
        assert!(!populated[200], "page 200 untouched before the snapshot");
        let state = b"state-blob".to_vec();
        let out = tempfile::NamedTempFile::new().unwrap();
        let pending = write_snapshot_memory_deferred(
            out.as_file(),
            &state,
            ram,
            &populated,
            &mem.file_backed_ranges(),
            &mut |_| Ok(()),
        )
        .unwrap();
        let after = populated_pages(ram.as_ptr(), ram.len()).expect("pagemap");
        assert!(
            !after[200],
            "the paused half must not fault in untouched pages"
        );
        finish_deferred_snapshot(out.as_file(), pending, &mut |_| Ok(())).unwrap();

        // Exactly what reading every byte of guest RAM would have written.
        let expected = ram.to_vec();
        let restored = eager_restore_snapshot(out.path().to_str().unwrap()).expect("restores");
        // The reader returns the state with its page-alignment padding.
        assert!(restored.state_blob.starts_with(&state));
        assert!(restored.state_blob[state.len()..].iter().all(|b| *b == 0));
        let mut back = vec![0u8; pages * PAGE];
        restored.mem.read_phys(0, &mut back).unwrap();
        assert_eq!(back, expected);
        let mut header = [0u8; 32];
        std::os::unix::fs::FileExt::read_exact_at(out.as_file(), &mut header, 0).unwrap();
        let mem_crc = u32::from_le_bytes(header[28..32].try_into().unwrap());
        assert_eq!(mem_crc, crc32fast::hash(&expected));
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn restore_refuses_offloads_on_a_tap_without_a_vnet_header() {
        use vmm_devices::bus::MmioDevice as _;
        use vmm_devices::virtio::net_transport::{net_features, VirtioNetMmio};
        let source = VirtioNetMmio::new(6, [0; 6]);
        source.set_vnet_hdr(true);
        source
            .mmio_write(
                vmm_devices::virtio::regs::reg::GUEST_FEATURES,
                net_features::OFFLOADS as u64,
                4,
            )
            .unwrap();
        let state = postcard::to_allocvec(&vmm_devices::persist::Persist::save(&source)).unwrap();

        let mut plain = vec![Arc::new(VirtioNetMmio::new(6, [0; 6]))];
        let error =
            restore_virtio_net_states(&mut plain, std::slice::from_ref(&state)).unwrap_err();
        assert!(error.to_string().contains("IFF_VNET_HDR"), "{error}");

        let with_header = Arc::new(VirtioNetMmio::new(6, [0; 6]));
        with_header.set_vnet_hdr(true);
        let mut devs = vec![with_header];
        restore_virtio_net_states(&mut devs, &[state]).unwrap();
        assert_eq!(devs[0].negotiated_offloads(), net_features::OFFLOADS);
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn full_snapshot_identity(path: &Path) -> Option<[u8; 32]> {
        full_snapshot_identity_of(&open_snapshot_input(path).ok()?)
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn write_full_snapshot_for_test(path: &Path, state: &[u8], mem: &[u8]) {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        let populated = vec![true; mem.len() / 4096];
        let pending =
            write_snapshot_memory_deferred(&file, state, mem, &populated, &[], &mut |_| Ok(()))
                .unwrap();
        finish_deferred_snapshot(&file, pending, &mut |_| Ok(())).unwrap();
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    #[ignore = "requires permitted userfaultfd; run explicitly on Linux"]
    fn lazy_snapshot_writers_preserve_balloon_reclaim_and_current_bytes() {
        use std::io::Write as _;
        use vmm_memory_backend::{
            dirty::DirtyBitmap, uffd_restore::start_lazy_restore, GuestMemory,
        };
        const PAGE: usize = 4096;
        const LEN: usize = 16 * PAGE;
        let memory = GuestMemory::new(LEN as u64).unwrap();
        // SAFETY: this is the live page-aligned mapping owned by memory.
        assert_eq!(
            unsafe {
                libc::madvise(
                    memory.as_ptr() as *mut libc::c_void,
                    LEN,
                    libc::MADV_NOHUGEPAGE,
                )
            },
            0
        );
        let mut source = tempfile::tempfile().unwrap();
        source.write_all(&vec![0x5a; LEN]).unwrap();
        let lazy = start_lazy_restore(
            memory.as_ptr() as *mut u8,
            LEN,
            &source,
            0,
            LEN as u64,
            None,
        )
        .expect("explicit UFFD regression requires permitted userfaultfd");
        memory.set_lazy_page_discard(lazy.page_discard());
        memory.read_phys(PAGE as u64, &mut [0; PAGE]).unwrap();
        memory.write_phys((3 * PAGE) as u64, &[0xa5; PAGE]).unwrap();
        memory
            .discard_range(PAGE as u64, (2 * PAGE) as u64)
            .unwrap();
        // Reusing a discarded page must preserve its new guest bytes too.
        memory
            .discard_range((4 * PAGE) as u64, PAGE as u64)
            .unwrap();
        memory.write_phys((4 * PAGE) as u64, &[0xb6; PAGE]).unwrap();
        let before = memory.populated_pages().unwrap();
        assert!(!before[1] && !before[2] && before[3] && before[4]);
        let reader = crate::snapshot_memory::LazySnapshotReader::new(&memory)
            .expect("lazy RAM with a readable page map");
        // SAFETY: the mapping stays live and no guest/device workers run here.
        let raw = unsafe { std::slice::from_raw_parts(memory.as_ptr(), LEN) };
        let mut expected = vec![0x5a; LEN];
        expected[PAGE..3 * PAGE].fill(0);
        expected[3 * PAGE..4 * PAGE].fill(0xa5);
        expected[4 * PAGE..5 * PAGE].fill(0xb6);
        let reference = tempfile::NamedTempFile::new().unwrap();
        write_full_snapshot_for_test(reference.path(), b"state", &expected);
        let full = tempfile::NamedTempFile::new().unwrap();
        write_lazy_snapshot_to_file(full.as_file(), b"state", raw, &reader, &mut |_| Ok(()))
            .unwrap();
        assert_eq!(
            std::fs::read(full.path()).unwrap(),
            std::fs::read(reference.path()).unwrap()
        );
        assert_eq!(memory.populated_pages().unwrap(), before);

        let mut dirty = DirtyBitmap::new();
        for page in 1..=4 {
            dirty.mark((page * PAGE) as u64);
        }
        let base = tempfile::NamedTempFile::new().unwrap();
        write_full_snapshot_for_test(base.path(), b"state", &vec![0x5a; LEN]);
        let identity = full_snapshot_identity(base.path()).unwrap();
        let (base_file, offset, crc) =
            open_snapshot_base(base.path().to_str().unwrap(), &identity, LEN).unwrap();
        let output = tempfile::NamedTempFile::new().unwrap();
        let pending = write_snapshot_memory_from_base(
            output.as_file(),
            b"state",
            raw,
            &dirty,
            base_file,
            offset,
            crc,
            Some(&reader),
            &mut |_| Ok(()),
        )
        .unwrap();
        finish_deferred_snapshot(output.as_file(), pending, &mut |_| Ok(())).unwrap();
        assert_eq!(
            std::fs::read(output.path()).unwrap(),
            std::fs::read(reference.path()).unwrap()
        );
        assert_eq!(memory.populated_pages().unwrap(), before);

        let diff = tempfile::NamedTempFile::new().unwrap();
        let diff_reference = tempfile::NamedTempFile::new().unwrap();
        write_diff_snapshot_to_file(
            diff.as_file(),
            "parent",
            b"state",
            raw,
            &dirty,
            Some(&reader),
        )
        .unwrap();
        write_diff_snapshot_to_file(
            diff_reference.as_file(),
            "parent",
            b"state",
            &expected,
            &dirty,
            None,
        )
        .unwrap();
        assert_eq!(
            std::fs::read(diff.path()).unwrap(),
            std::fs::read(diff_reference.path()).unwrap()
        );
        assert_eq!(memory.populated_pages().unwrap(), before);
        let live = tempfile::NamedTempFile::new().unwrap();
        crate::live_snapshot::copy_page_run(&memory, Some(&reader), live.as_file(), 0, 16).unwrap();
        assert_eq!(std::fs::read(live.path()).unwrap(), expected);
        assert_eq!(memory.populated_pages().unwrap(), before);
        memory.clear_lazy_page_discard();
        drop(lazy);
    }

    /// InstaVM runs the vmm in a jail without /proc, so the page map of a
    /// lazily restored guest cannot be read there. A paused snapshot must then
    /// read RAM in full, as it did before the page map was consulted, and not
    /// fail. The test reruns itself in a private mount namespace with /proc
    /// unmounted and snapshots a paused lazily restored VM through the
    /// controller.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    #[ignore = "requires root (a private mount namespace) and permitted userfaultfd"]
    fn lazy_snapshot_without_proc_reads_ram_in_full() {
        const CHILD: &str = "TARIT_TEST_LAZY_SNAPSHOT_WITHOUT_PROC";
        if let Some(marker) = std::env::var_os(CHILD) {
            lazy_snapshot_without_proc_child();
            std::fs::write(marker, b"done").unwrap();
            return;
        }
        use std::os::unix::process::CommandExt as _;
        // The child writes this only after its assertions, so a filter that
        // matched no test cannot pass.
        let marker = tempfile::NamedTempFile::new().unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "controller::tests::lazy_snapshot_without_proc_reads_ram_in_full",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, marker.path());
        // SAFETY: the hook runs between fork and exec and only makes raw
        // syscalls on static C strings; it neither allocates nor locks.
        unsafe {
            child.pre_exec(|| {
                let fail = |rc: libc::c_int| {
                    if rc == 0 {
                        Ok(())
                    } else {
                        Err(std::io::Error::last_os_error())
                    }
                };
                fail(libc::unshare(libc::CLONE_NEWNS))?;
                fail(libc::mount(
                    c"none".as_ptr(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                ))?;
                fail(libc::umount2(c"/proc".as_ptr(), libc::MNT_DETACH))
            });
        }
        let status = child.status().expect("rerun the test without /proc");
        assert!(status.success(), "snapshot without /proc: {status}");
        assert_eq!(std::fs::read(marker.path()).unwrap(), b"done");
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn lazy_snapshot_without_proc_child() {
        use std::io::Write as _;
        use vmm_memory_backend::{uffd_restore::start_lazy_restore, GuestMemory};
        const PAGE: usize = 4096;
        const LEN: usize = 16 * PAGE;
        assert!(
            std::fs::File::open("/proc/self/pagemap").is_err(),
            "the child must run without /proc"
        );
        let memory = GuestMemory::new(LEN as u64).unwrap();
        // SAFETY: this is the live page-aligned mapping owned by memory.
        assert_eq!(
            unsafe {
                libc::madvise(
                    memory.as_ptr() as *mut libc::c_void,
                    LEN,
                    libc::MADV_NOHUGEPAGE,
                )
            },
            0
        );
        let mut source = tempfile::tempfile().unwrap();
        source.write_all(&vec![0x5a; LEN]).unwrap();
        let lazy = start_lazy_restore(
            memory.as_ptr() as *mut u8,
            LEN,
            &source,
            0,
            LEN as u64,
            None,
        )
        .expect("permitted userfaultfd");
        memory.set_lazy_page_discard(lazy.page_discard());
        assert!(
            crate::snapshot_memory::LazySnapshotReader::new(&memory).is_none(),
            "without a page map the snapshot reads RAM in full"
        );
        memory.write_phys((3 * PAGE) as u64, &[0xa5; PAGE]).unwrap();
        memory
            .discard_range(PAGE as u64, (2 * PAGE) as u64)
            .unwrap();
        let mut expected = vec![0x5a; LEN];
        expected[PAGE..3 * PAGE].fill(0);
        expected[3 * PAGE..4 * PAGE].fill(0xa5);

        let controller = VmmController::new();
        *controller.lock() = Some(VmInstance {
            state: VmState::Paused,
            generation: next_vm_generation(),
            created_at: std::time::Instant::now(),
            last_snapshot: None,
            base_identity: None,
            restore_base: None,
            transient_files: VmTransientFiles::default(),
            dirty_logging: false,
            config: cfg(),
            guest_mem: Some(memory),
            state_blob: Some(b"state".to_vec()),
            mem_dump: None,
            lazy_restore: Some(lazy),
            running: None,
            runtime_dir: RuntimeDirUse::acquire(),
        });
        let path = controller
            .snapshot(false)
            .expect("a paused snapshot without a page map");
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[..4], b"VMSN");
        let state_len = u64::from_le_bytes(bytes[8..16].try_into().unwrap()) as usize;
        let mem_len = u64::from_le_bytes(bytes[20..28].try_into().unwrap()) as usize;
        assert_eq!(mem_len, LEN);
        assert!(
            bytes[32 + state_len..] == expected[..],
            "the full read keeps the source, discarded and written pages"
        );
        controller.stop().unwrap();
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn snapshot_from_base_is_identical_to_a_full_snapshot() {
        use vmm_memory_backend::dirty::DirtyBitmap;
        const PAGE: usize = 4096;
        let pages = 256;
        let mut mem = vec![0u8; pages * PAGE];
        for page in 0..pages {
            if page % 4 != 0 {
                mem[page * PAGE..(page + 1) * PAGE].fill((page % 251) as u8 + 1);
            }
        }
        let base = tempfile::NamedTempFile::new().unwrap();
        write_full_snapshot_for_test(base.path(), b"base-state", &mem);
        let identity = full_snapshot_identity(base.path()).expect("a full snapshot");

        // Changes since the base: data in a zero page, a page zeroed, a run,
        // the last page, and a page marked dirty but rewritten unchanged.
        let mut dirty = DirtyBitmap::new();
        for (page, byte) in [
            (0, 0xa1u8),
            (5, 0),
            (10, 0xb2),
            (11, 0xb3),
            (12, 0xb4),
            (255, 0xc5),
        ] {
            mem[page * PAGE..(page + 1) * PAGE].fill(byte);
            dirty.mark((page * PAGE) as u64);
        }
        dirty.mark((20 * PAGE) as u64);

        let (file, offset, crc) =
            open_snapshot_base(base.path().to_str().unwrap(), &identity, mem.len())
                .expect("the base matches");
        let out = tempfile::NamedTempFile::new().unwrap();
        let pending = write_snapshot_memory_from_base(
            out.as_file(),
            b"new-state",
            &mem,
            &dirty,
            file,
            offset,
            crc,
            None,
            &mut |_| Ok(()),
        )
        .unwrap();
        finish_deferred_snapshot(out.as_file(), pending, &mut |_| Ok(())).unwrap();
        let full = tempfile::NamedTempFile::new().unwrap();
        write_full_snapshot_for_test(full.path(), b"new-state", &mem);
        assert_eq!(
            std::fs::read(out.path()).unwrap(),
            std::fs::read(full.path()).unwrap(),
            "same bytes as a full snapshot of the same memory"
        );
        let restored = eager_restore_snapshot(out.path().to_str().unwrap()).expect("restores");
        let mut back = vec![0u8; mem.len()];
        restored.mem.read_phys(0, &mut back).unwrap();
        assert_eq!(back, mem);
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn snapshot_from_a_base_whose_memory_changed_fails() {
        use std::os::unix::fs::FileExt;
        let mem = vec![7u8; 16 * 4096];
        let base = tempfile::NamedTempFile::new().unwrap();
        write_full_snapshot_for_test(base.path(), b"state", &mem);
        let identity = full_snapshot_identity(base.path()).unwrap();
        let (file, offset, crc) =
            open_snapshot_base(base.path().to_str().unwrap(), &identity, mem.len()).unwrap();
        // The header still matches, but a clean page's bytes do not.
        base.as_file()
            .write_all_at(&[9u8; 4096], offset + 3 * 4096)
            .unwrap();
        let out = tempfile::NamedTempFile::new().unwrap();
        let dirty = vmm_memory_backend::dirty::DirtyBitmap::new();
        let pending = write_snapshot_memory_from_base(
            out.as_file(),
            b"state",
            &mem,
            &dirty,
            file,
            offset,
            crc,
            None,
            &mut |_| Ok(()),
        )
        .unwrap();
        let error = finish_deferred_snapshot(out.as_file(), pending, &mut |_| Ok(())).unwrap_err();
        assert!(error.to_string().contains("CRC"), "{error}");
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn snapshot_base_must_be_the_exact_last_full_snapshot() {
        let mem = vec![7u8; 16 * 4096];
        let base = tempfile::NamedTempFile::new().unwrap();
        write_full_snapshot_for_test(base.path(), b"state", &mem);
        let path = base.path().to_str().unwrap();
        let identity = full_snapshot_identity(base.path()).unwrap();
        assert!(open_snapshot_base(path, &identity, mem.len()).is_some());

        // A different snapshot, or one of another size, is not the base.
        let other = tempfile::NamedTempFile::new().unwrap();
        write_full_snapshot_for_test(other.path(), b"state", &vec![8u8; 16 * 4096]);
        let other_identity = full_snapshot_identity(other.path()).unwrap();
        assert!(open_snapshot_base(path, &other_identity, mem.len()).is_none());
        assert!(open_snapshot_base(path, &identity, mem.len() + 4096).is_none());

        // A truncated copy with the same header is not the base either.
        let truncated = tempfile::NamedTempFile::new().unwrap();
        std::fs::copy(base.path(), truncated.path()).unwrap();
        let len = truncated.as_file().metadata().unwrap().len();
        truncated.as_file().set_len(len - 4096).unwrap();
        let truncated_path = truncated.path().to_str().unwrap();
        assert!(open_snapshot_base(truncated_path, &identity, mem.len()).is_none());

        // Diff snapshots (non-zero flags) never identify as a base.
        let mut header = std::fs::read(base.path()).unwrap();
        header[6] = 1;
        std::fs::write(truncated.path(), &header).unwrap();
        assert!(full_snapshot_identity(truncated.path()).is_none());
    }

    #[test]
    fn zero_runs_fold_into_a_crc_as_if_hashed() {
        let mut prefix = vec![0u8; 4097];
        for (index, byte) in prefix.iter_mut().enumerate() {
            *byte = (index % 251) as u8 + 1;
        }
        for prefix_len in [0, 1, 3, 4096, 4097] {
            for zeros in [
                0u64,
                1,
                7,
                4095,
                4096,
                4097,
                8191,
                3 * 4096 + 17,
                (1 << 20) + 3,
                5 << 20,
            ] {
                let mut crc = crc32fast::Hasher::new();
                crc.update(&prefix[..prefix_len]);
                combine_zeros(&mut crc, zeros);
                crc.update(b"tail");
                let mut bytes = prefix[..prefix_len].to_vec();
                bytes.resize(prefix_len + zeros as usize, 0);
                bytes.extend_from_slice(b"tail");
                assert_eq!(
                    crc.finalize(),
                    crc32fast::hash(&bytes),
                    "{prefix_len}-byte prefix, {zeros} zeros"
                );
            }
        }
    }

    /// `region_crc` of every window equals hashing the bytes read back.
    #[cfg(target_os = "linux")]
    fn assert_region_crcs_match_reads(file: &std::fs::File, windows: &[(u64, u64)]) {
        let bytes = {
            let mut bytes = vec![0u8; file.metadata().unwrap().len() as usize];
            std::os::unix::fs::FileExt::read_exact_at(file, &mut bytes, 0).unwrap();
            bytes
        };
        for &(offset, len) in windows {
            let expected = crc32fast::hash(&bytes[offset as usize..][..len as usize]);
            // A small buffer splits data extents across reads.
            for buffer_len in [1000, 1 << 20] {
                let region = region_crc(file, offset, len, &mut vec![0u8; buffer_len]).unwrap();
                assert_eq!(
                    region.crc, expected,
                    "window {offset}+{len}, {buffer_len}-byte buffer"
                );
                assert!(region.data_bytes <= len, "window {offset}+{len}");
            }
            let mut memory = vec![0u8; len as usize];
            let into = RegionInto::ZeroedMemory(&mut memory);
            let region = read_region(file, offset, len, into).unwrap();
            assert_eq!(region.crc, expected, "window {offset}+{len} into memory");
            assert!(
                memory == bytes[offset as usize..][..len as usize],
                "window {offset}+{len} into memory"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn region_crc_of_a_sparse_file_reads_only_data_and_equals_a_full_read() {
        use std::os::unix::fs::FileExt;

        const LEN: u64 = 64 * 4096 + 1000;
        let file = tempfile::tempfile().unwrap();
        file.set_len(LEN).unwrap();
        // A hole first; data mid-page, over whole pages, across a page
        // boundary and in the last bytes of the file.
        file.write_all_at(&[0x11; 100], 5000).unwrap();
        file.write_all_at(&[0x22; 2 * 4096], 8 * 4096).unwrap();
        file.write_all_at(&[0x33; 6], 20 * 4096 - 3).unwrap();
        file.write_all_at(&[0x44; 7], LEN - 7).unwrap();

        let whole = region_crc(&file, 0, LEN, &mut vec![0u8; 1 << 20]).unwrap();
        assert!(
            whole.data_bytes <= 8 * 4096,
            "holes must not be read: read {} of {LEN} bytes",
            whole.data_bytes
        );
        // Nor may memory be touched for them.
        let mut memory = vec![0xee; LEN as usize];
        read_region(&file, 0, LEN, RegionInto::ZeroedMemory(&mut memory)).unwrap();
        assert!(memory[30 * 4096..60 * 4096]
            .iter()
            .all(|byte| *byte == 0xee));
        assert_eq!(memory[8 * 4096..10 * 4096], [0x22; 2 * 4096]);
        let short = RegionInto::ZeroedMemory(&mut memory[1..]);
        assert!(read_region(&file, 0, LEN, short).is_err());
        assert_region_crcs_match_reads(
            &file,
            &[
                (0, LEN),
                (1, LEN - 1),
                (4095, 10_000),
                (4097, 9 * 4096),
                (5050, 40),
                (10 * 4096, 5 * 4096),
                (11 * 4096 + 5, 3000),
                (20 * 4096 - 1, 2),
                (LEN - 100, 100),
                (LEN - 7, 7),
                (LEN - 3, 0),
                (0, 0),
            ],
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn region_crc_of_fully_sparse_and_fully_written_files() {
        use std::os::unix::fs::FileExt;

        let len = 3 * 1024 * 1024 + 5;
        let sparse = tempfile::tempfile().unwrap();
        sparse.set_len(len).unwrap();
        let region = region_crc(&sparse, 0, len, &mut vec![0u8; 1 << 20]).unwrap();
        assert_eq!(region.crc, crc32fast::hash(&vec![0u8; len as usize]));
        assert_eq!(region.data_bytes, 0, "a hole is not read");
        assert_region_crcs_match_reads(&sparse, &[(0, len), (4097, len - 4097), (7, 4096)]);

        let mut bytes = vec![0u8; 3 * 4096 + 77];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = (index % 253) as u8;
        }
        let dense = tempfile::tempfile().unwrap();
        dense.write_all_at(&bytes, 0).unwrap();
        let region = region_crc(&dense, 0, bytes.len() as u64, &mut vec![0u8; 1000]).unwrap();
        assert_eq!(region.crc, crc32fast::hash(&bytes));
        assert_eq!(region.data_bytes, bytes.len() as u64);
        assert_region_crcs_match_reads(&dense, &[(1, 5000), (4096, 4096 + 77)]);

        // Past the end of the file counts as a hole: the snapshot writer
        // hashes trailing zero pages before it extends the file over them.
        let mut padded = bytes.clone();
        padded.resize(bytes.len() + 9000, 0);
        let region = region_crc(&dense, 0, padded.len() as u64, &mut vec![0u8; 4096]).unwrap();
        assert_eq!(region.crc, crc32fast::hash(&padded));
    }

    /// The verified-RAM xattr of `path`, if set.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn ram_verified_xattr(path: &Path) -> Option<Vec<u8>> {
        use std::os::unix::ffi::OsStrExt;

        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let mut value = [0u8; 160];
        // SAFETY: NUL-terminated path and name, and a writable buffer of the
        // stated length.
        let n = unsafe {
            libc::getxattr(
                path.as_ptr(),
                RAM_VERIFIED_XATTR.as_ptr(),
                value.as_mut_ptr().cast(),
                value.len(),
            )
        };
        (n >= 0).then(|| value[..n as usize].to_vec())
    }

    /// A sparse 2 MiB-RAM full snapshot with no verified-RAM xattr, and its
    /// header.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    fn unverified_full_snapshot() -> (tempfile::NamedTempFile, FullSnapshotHeader) {
        use std::io::Read;

        let mut mem = vec![0u8; 2 << 20];
        mem[5 * 4096..7 * 4096].fill(0x5a);
        mem[300 * 4096 + 17] = 1;
        let snapshot = tempfile::NamedTempFile::new().unwrap();
        // snapshot-verify enforces the same state/CPU compatibility boundary
        // as restore. Do not use arbitrary CRC-valid bytes as a state blob.
        let blob = StateBlob {
            mem_size: mem.len() as u64,
            vcpus: 1,
            ..Default::default()
        };
        let state = encode_state_blob(&blob, None).unwrap();
        write_full_snapshot_for_test(snapshot.path(), &state, &mem);
        let path = std::ffi::CString::new(snapshot.path().to_str().unwrap()).unwrap();
        // SAFETY: NUL-terminated path and name.
        unsafe { libc::removexattr(path.as_ptr(), RAM_VERIFIED_XATTR.as_ptr()) };
        assert_eq!(ram_verified_xattr(snapshot.path()), None);

        let mut file = open_snapshot_input(snapshot.path()).unwrap();
        let file_len = file.metadata().unwrap().len();
        file.read_exact(&mut [0u8; 4]).unwrap();
        let (header, _) = read_full_snapshot_state(&mut file, file_len, "test").unwrap();
        (snapshot, header)
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn snapshot_verify_records_the_key_restores_honour() {
        use std::os::unix::fs::FileExt;

        let (snapshot, header) = unverified_full_snapshot();
        let layout = header.layout;
        let checked = verify_full_snapshot(snapshot.path(), false).unwrap();
        assert_eq!(checked.mem_len, 2 << 20);
        assert!(!checked.recorded);
        assert!(
            checked.data_bytes < layout.mem_len / 4,
            "RAM holes must not be read: read {} bytes",
            checked.data_bytes
        );
        assert_eq!(ram_verified_xattr(snapshot.path()), None, "not recorded");

        let recorded = verify_full_snapshot(snapshot.path(), true).unwrap();
        assert!(recorded.recorded);
        let file = open_snapshot_input(snapshot.path()).unwrap();
        let key =
            ram_verified_key(&file, layout.mem_offset, layout.mem_len, header.mem_crc).unwrap();
        assert_eq!(
            ram_verified_xattr(snapshot.path()).as_deref(),
            Some(key.as_bytes())
        );

        // Corrupt a RAM byte but keep the file's identity (inode, size,
        // mtime). A restore trusts the record and skips the scan; that is
        // how it skips scanning a snapshot it may only read.
        let modified = file.metadata().unwrap().modified().unwrap();
        snapshot
            .as_file()
            .write_all_at(&[0xff], layout.mem_offset + 5 * 4096)
            .unwrap();
        snapshot
            .as_file()
            .set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
        verify_ram_crc_once(&file, "test", &layout, header.mem_crc)
            .expect("a recorded file version skips the scan");
        // snapshot-verify always scans.
        let error = verify_full_snapshot(snapshot.path(), false).unwrap_err();
        assert!(error.to_string().contains("memory CRC mismatch"), "{error}");
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn snapshot_verify_rejects_current_file_without_a_compatibility_manifest() {
        let snapshot = tempfile::NamedTempFile::new().unwrap();
        // Postcard alone is valid state but omits the required trailer that
        // encode_state_blob normally appends. All container CRCs are valid.
        let mem = vec![0; 2 << 20];
        let state = postcard::to_allocvec(&StateBlob {
            mem_size: mem.len() as u64,
            vcpus: 1,
            ..Default::default()
        })
        .unwrap();
        write_full_snapshot_for_test(snapshot.path(), &state, &mem);
        let path = std::ffi::CString::new(snapshot.path().to_str().unwrap()).unwrap();
        // SAFETY: NUL-terminated path and name; discard the writer's record.
        unsafe { libc::removexattr(path.as_ptr(), RAM_VERIFIED_XATTR.as_ptr()) };
        let error = verify_full_snapshot(snapshot.path(), true).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("compatibility manifest is missing"),
            "{error}"
        );
        assert_eq!(ram_verified_xattr(snapshot.path()), None);
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn snapshot_verify_rejects_damage_and_records_nothing() {
        use std::os::unix::fs::FileExt;

        let (snapshot, header) = unverified_full_snapshot();
        snapshot
            .as_file()
            .write_all_at(&[0xff], header.layout.mem_offset + 300 * 4096)
            .unwrap();
        let error = verify_full_snapshot(snapshot.path(), true).unwrap_err();
        assert!(error.to_string().contains("memory CRC mismatch"), "{error}");
        assert_eq!(ram_verified_xattr(snapshot.path()), None);

        let (snapshot, header) = unverified_full_snapshot();
        snapshot
            .as_file()
            .write_all_at(b"X", header.layout.state_offset)
            .unwrap();
        let error = verify_full_snapshot(snapshot.path(), true).unwrap_err();
        assert!(error.to_string().contains("state CRC mismatch"), "{error}");
        assert_eq!(ram_verified_xattr(snapshot.path()), None);

        let diff = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(diff.path(), b"VMSD\x02\x00").unwrap();
        let error = verify_full_snapshot(diff.path(), true).unwrap_err();
        assert!(
            error.to_string().contains("not a full (VMSN) snapshot"),
            "{error}"
        );
        assert_eq!(ram_verified_xattr(diff.path()), None);
    }

    #[test]
    fn paused_snapshot_reports_its_ram_in_small_writes() {
        // A guest that filled its RAM: one run without a zero page, a hole,
        // then a run that ends in a partial page.
        let mut ram = vec![0x5au8; 3 * MAX_RAM_WRITE + 5 * 4096 + 7];
        let hole = MAX_RAM_WRITE * 2 + 4096..MAX_RAM_WRITE * 2 + 3 * 4096;
        ram[hole.clone()].fill(0);
        let file = tempfile::tempfile().unwrap();
        let mut reports = Vec::new();
        write_sparse_at_with_crc(&file, 8192, &ram, None, &mut |bytes| {
            reports.push(bytes as usize);
            Ok(())
        })
        .unwrap();
        assert_eq!(reports.iter().sum::<usize>(), ram.len() - hole.len());
        assert!(reports.iter().all(|bytes| *bytes <= MAX_RAM_WRITE));
        let mut back = vec![0u8; ram.len()];
        std::os::unix::fs::FileExt::read_exact_at(&file, &mut back, 8192).unwrap();
        assert!(back == ram, "the image reads back exactly");

        // A failed writeback fails the snapshot.
        let mut fail = |_| Err(std::io::Error::other("no space"));
        let error = write_snapshot_to_file(&file, b"state", &ram, None, false, &mut fail)
            .expect_err("the writeback failed");
        assert!(error.to_string().contains("no space"), "{error}");
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn paused_snapshot_of_file_backed_ram_reports_both_halves() {
        use std::io::Write as _;
        let len = 3 * MAX_RAM_WRITE;
        let mut base = tempfile::tempfile().unwrap();
        base.write_all(&vec![0x11; len]).unwrap();
        let mem = vmm_memory_backend::GuestMemory::new(len as u64).unwrap();
        mem.map_file_private(&base, 0).unwrap();
        // The guest rewrote all but the first quarter.
        let kept = len / 4;
        mem.write_phys(kept as u64, &vec![0x22; len - kept])
            .unwrap();
        // SAFETY: `mem` owns this mapping for the whole test.
        let ram = unsafe { std::slice::from_raw_parts(mem.as_ptr(), len) };
        let mut populated = vec![true; len / 4096];
        populated[..kept / 4096].fill(false);
        let out = tempfile::NamedTempFile::new().unwrap();
        let mut reports = Vec::new();
        let mut report = |bytes: u64| {
            reports.push(bytes as usize);
            Ok(())
        };
        let ranges = mem.file_backed_ranges();
        let pending = write_snapshot_memory_deferred(
            out.as_file(),
            b"state",
            ram,
            &populated,
            &ranges,
            &mut report,
        )
        .unwrap();
        assert_eq!(reports.iter().sum::<usize>(), len - kept);
        assert!(reports.iter().all(|bytes| *bytes <= MAX_RAM_WRITE));
        let mut copied = 0;
        finish_deferred_snapshot(out.as_file(), pending, &mut |bytes| {
            copied += bytes as usize;
            Ok(())
        })
        .unwrap();
        assert_eq!(copied, kept);
        let restored = eager_restore_snapshot(out.path().to_str().unwrap()).unwrap();
        let mut back = vec![0u8; ram.len()];
        restored.mem.read_phys(0, &mut back).unwrap();
        assert!(back == ram, "the image reads back exactly");
    }

    #[test]
    fn sparse_writes_skip_zero_pages_and_read_back_exactly() {
        use std::os::unix::fs::MetadataExt;

        // Data in the first page, a lone page, a byte mid-run and a partial
        // last page: every run boundary the writer has.
        let mut data = vec![0u8; 64 * 4096 + 100];
        data[..10].fill(1);
        data[4096..8192].fill(7);
        data[40 * 4096 + 5] = 9;
        data[64 * 4096 + 99] = 3;
        let file = tempfile::tempfile().unwrap();
        file.set_len(0).unwrap();
        let crc = write_sparse_at_with_crc(&file, 8192, &data, None, &mut |_| Ok(())).unwrap();
        assert_eq!(
            crc,
            crc32fast::hash(&data),
            "CRC covers zero and data pages"
        );
        file.set_len(8192 + data.len() as u64).unwrap();
        let mut back = vec![0u8; data.len()];
        std::os::unix::fs::FileExt::read_exact_at(&file, &mut back, 8192).unwrap();
        assert_eq!(back, data);
        let allocated = file.metadata().unwrap().blocks() * 512;
        assert!(
            allocated <= 4 * 4096,
            "zero pages must stay holes: {allocated}"
        );
    }

    // A chain written in one directory and moved to another under the same
    // names still restores: the recorded parent path is stale.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn moved_diff_chain_finds_its_parent_beside_the_tip() {
        use vmm_memory_backend::dirty::DirtyBitmap;
        let pid = std::process::id();
        let first = private_runtime_dir()
            .unwrap()
            .join(format!("t-chain-a-{pid}"));
        let moved = private_runtime_dir()
            .unwrap()
            .join(format!("t-chain-b-{pid}"));
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&moved).unwrap();
        let mib = usize::try_from(crate::config::MIB).expect("MiB fits usize");
        let mem = vec![0x31u8; mib];
        let base = first.join("base.snap");
        write_snapshot_file(base.to_str().unwrap(), b"b", &mem, false).unwrap();
        let mut next = mem.clone();
        next[..4096].fill(0x42);
        let mut dirty = DirtyBitmap::new();
        dirty.mark(0);
        let tip = first.join("tip.snap");
        write_diff_snapshot_file(
            tip.to_str().unwrap(),
            base.to_str().unwrap(),
            b"t",
            &next,
            &dirty,
        )
        .unwrap();
        for name in ["base.snap", "tip.snap"] {
            std::fs::rename(first.join(name), moved.join(name)).unwrap();
        }
        let (gm, state, _) =
            load_snapshot_chain_with(moved.join("tip.snap").to_str().unwrap(), RamLoad::Map)
                .unwrap();
        assert_eq!(state, b"t");
        let mut page = [0u8; 4096];
        gm.read_phys(0, &mut page).unwrap();
        assert_eq!(page, [0x42; 4096]);
        let _ = std::fs::remove_dir_all(&first);
        let _ = std::fs::remove_dir_all(&moved);
    }

    #[test]
    fn guest_ip_fragment_matches_kernel_ip_syntax() {
        use std::net::Ipv4Addr;
        assert_eq!(
            format_ip_fragment(
                Ipv4Addr::new(172, 16, 0, 2),
                Some(Ipv4Addr::new(172, 16, 0, 1)),
                Ipv4Addr::new(255, 255, 255, 0)
            ),
            "ip=172.16.0.2::172.16.0.1:255.255.255.0::eth0:off"
        );
        assert_eq!(
            format_ip_fragment(
                Ipv4Addr::new(10, 0, 0, 5),
                None,
                Ipv4Addr::new(255, 255, 255, 252)
            ),
            "ip=10.0.0.5:::255.255.255.252::eth0:off"
        );
    }

    #[test]
    fn restore_inherited_volumes_require_exact_fresh_descriptors() {
        let mut config = cfg();
        config.volumes = vec![
            VolumeConfig {
                path: "/base/rootfs.ext4".into(),
                read_only: false,
                overlay: Some("/golden/rootfs.cow".into()),
                inherited_fd: None,
            },
            VolumeConfig {
                path: "volume:data".into(),
                read_only: false,
                overlay: None,
                inherited_fd: Some(41),
            },
        ];

        assert!(apply_restore_volume_override(&mut config.clone(), None).is_err());
        assert!(apply_restore_volume_override(&mut config.clone(), Some(Vec::new())).is_err());
        assert!(apply_restore_volume_override(
            &mut config.clone(),
            Some(vec![VolumeConfig {
                path: "volume:other".into(),
                read_only: false,
                overlay: None,
                inherited_fd: Some(52),
            }])
        )
        .is_err());

        apply_restore_volume_override(
            &mut config,
            Some(vec![VolumeConfig {
                path: "volume:data".into(),
                read_only: false,
                overlay: None,
                inherited_fd: Some(52),
            }]),
        )
        .unwrap();
        assert_eq!(config.volumes[0].inherited_fd, None);
        assert_eq!(config.volumes[1].inherited_fd, Some(52));
    }

    #[test]
    fn restore_network_replacement_rejects_duplicate_host_bindings() {
        let mut config = cfg();
        config.net = vec![
            net("tap-old-a", "02:00:00:00:00:01", "10.0.0.2"),
            net("tap-old-b", "02:00:00:00:00:02", "10.0.0.3"),
        ];
        let duplicate = net("tap-new", "02:00:00:00:00:03", "10.0.0.4");
        assert!(apply_restore_network_override(
            &mut config,
            Some(vec![duplicate.clone(), duplicate])
        )
        .is_err());
    }

    #[test]
    fn status_without_vm_errors() {
        let c = VmmController::new();
        assert!(c.status().is_err());
    }

    #[test]
    fn suspended_vm_can_resume_and_reenter_pause_resume_cycle() {
        let controller = controller_in_state(VmState::Suspended);

        controller.resume().expect("resume suspended VM");
        assert_eq!(
            controller.status().expect("running status").state,
            VmState::Running
        );

        controller.pause().expect("pause resumed VM");
        assert_eq!(
            controller.status().expect("paused status").state,
            VmState::Paused
        );

        controller.resume().expect("resume paused VM");
        assert_eq!(
            controller.status().expect("resumed status").state,
            VmState::Running
        );
    }

    #[test]
    fn snapshot_preserves_paused_controller_state() {
        let controller = controller_in_state(VmState::Paused);

        controller.snapshot(false).expect("snapshot paused VM");

        assert_eq!(
            controller.status().expect("paused status").state,
            VmState::Paused
        );
    }

    #[cfg(not(feature = "boot"))]
    #[test]
    fn status_reports_config_after_create() {
        let c = VmmController::new();
        // create() populates the slot on any target (the non-boot path sets
        // state=Created); it does not need KVM.
        c.create(cfg()).unwrap();
        let s = c.status().unwrap();
        assert_eq!(s.vcpus, 2);
        assert_eq!(s.mem_mib, 128);
        assert_eq!(s.volumes, 0);
        assert_eq!(s.nets, 0);
        assert_eq!(s.kernel, "/vmlinux");
        // No live vCPU thread on the non-boot path.
        assert!(!s.vcpu_alive);
    }

    #[cfg(not(feature = "boot"))]
    #[test]
    fn status_errors_again_after_stop() {
        let c = VmmController::new();
        c.create(cfg()).unwrap();
        assert!(c.status().is_ok());
        c.stop().unwrap();
        assert!(c.status().is_err());
    }

    #[cfg(not(feature = "boot"))]
    #[test]
    fn unacknowledged_snapshot_is_removed_when_vm_stops() {
        let c = VmmController::new();
        c.create(cfg()).unwrap();
        let snapshot = c.snapshot(false).expect("create snapshot");
        let path = PathBuf::from(&snapshot);

        c.stop().expect("stop VM");

        assert!(
            !path.exists(),
            "the VM must remove a snapshot until its ownership is explicitly released"
        );
    }

    #[cfg(not(feature = "boot"))]
    #[test]
    fn exact_release_disarms_only_the_owned_snapshot() {
        let c = VmmController::new();
        c.create(cfg()).unwrap();
        let snapshot = c.snapshot(false).expect("create snapshot");
        let path = PathBuf::from(&snapshot);
        let identity = OwnedScratchFile::identity_for(&path).expect("snapshot identity");

        c.release_scratch(&snapshot, identity)
            .expect("release the exact owned snapshot");
        c.stop().expect("stop VM");

        assert!(
            path.exists(),
            "a released snapshot must outlive its source VM"
        );
        std::fs::remove_file(path).expect("clean up released snapshot");
    }

    #[test]
    fn restore_overlay_replaces_saved_golden_overlay() {
        let mut config = cfg();
        config.volumes = vec![VolumeConfig {
            path: "/base/rootfs.ext4".into(),
            read_only: true,
            overlay: Some("/golden/rootfs.overlay".into()),
            inherited_fd: None,
        }];

        assert_eq!(
            restore_overlay_seed(&config, Some("/clones/a.overlay"))
                .expect("derive golden overlay seed"),
            Some((
                PathBuf::from("/golden/rootfs.overlay"),
                PathBuf::from("/clones/a.overlay")
            ))
        );
        apply_restore_overlay(&mut config, Some("/clones/a.overlay".into())).unwrap();

        assert_eq!(config.volumes[0].path, "/base/rootfs.ext4");
        assert_eq!(
            config.volumes[0].overlay.as_deref(),
            Some("/clones/a.overlay")
        );
    }

    #[test]
    fn sparse_restore_overlay_rejects_an_empty_data_extent() {
        let error = validate_sparse_extent(0, 4096, 4096, 8192)
            .expect_err("SEEK_HOLE must advance beyond SEEK_DATA");

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn sparse_restore_overlay_rejects_a_backward_data_extent() {
        let error = validate_sparse_extent(4096, 0, 4096, 8192)
            .expect_err("SEEK_DATA must not move backwards from the current offset");

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn fresh_boot_exec_is_only_allowed_for_created_vms() {
        assert!(VmmController::fresh_boot_exec_allowed(VmState::Created));
        assert!(!VmmController::fresh_boot_exec_allowed(VmState::Running));
        assert!(!VmmController::fresh_boot_exec_allowed(VmState::Paused));
        assert!(!VmmController::fresh_boot_exec_allowed(VmState::Suspended));
        assert!(!VmmController::fresh_boot_exec_allowed(VmState::Stopped));
    }

    #[test]
    fn fresh_boot_timeout_rounds_up_to_a_full_second() {
        assert_eq!(VmmController::fresh_boot_timeout_secs(0), 10);
        assert_eq!(VmmController::fresh_boot_timeout_secs(1), 1);
        assert_eq!(VmmController::fresh_boot_timeout_secs(1_000), 1);
        assert_eq!(VmmController::fresh_boot_timeout_secs(1_001), 2);
    }

    #[test]
    fn restore_overlay_seed_is_a_private_copy_of_the_golden_upper() {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;

        let dir = private_runtime_dir().expect("private test runtime");
        let unique = format!(
            "restore-overlay-seed-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time after Unix epoch")
                .as_nanos()
        );
        let golden = dir.join(format!("{unique}-golden.cow"));
        let clone = dir.join(format!("{unique}-clone.cow"));
        let cleanup = [golden.clone(), clone.clone()];
        let golden_bytes = b"golden writable upper state";

        write_private(&golden, golden_bytes);
        seed_restore_overlay(&golden, &clone).expect("seed clone upper");

        assert_eq!(
            std::fs::read(&clone).expect("read clone upper"),
            golden_bytes,
            "a clone must start from the golden writable upper state"
        );
        #[cfg(unix)]
        assert_ne!(
            std::fs::metadata(&golden).expect("golden metadata").ino(),
            std::fs::metadata(&clone).expect("clone metadata").ino(),
            "the clone must not share the golden writable backing file"
        );

        std::fs::write(&clone, b"clone-private-state").expect("mutate clone upper");
        assert_eq!(
            std::fs::read(&golden).expect("reread golden upper"),
            golden_bytes,
            "clone writes must not modify the reusable golden upper state"
        );

        for path in cleanup {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Runs `clone` with every reflink ending after `bytes`, as success.
    fn with_clone_ending_after<T>(bytes: usize, clone: impl FnOnce() -> T) -> T {
        TEST_CLONE_ENDS_AFTER.with(|end| end.set(Some(bytes)));
        let result = clone();
        TEST_CLONE_ENDS_AFTER.with(|end| end.set(None));
        result
    }

    /// Older kernels report success for a reflink a full disk ended halfway.
    #[test]
    fn a_reflink_that_ended_halfway_is_no_copy_of_a_disk() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = private_runtime_dir()
            .unwrap()
            .join(format!("t-short-clone-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let source = dir.join("source.cow");
        let bytes = vec![7u8; 128 * 1024];
        write_private(&source, &bytes);
        let left = || std::fs::read_dir(&dir).unwrap().count();
        type Copy = fn(&Path, &Path) -> Result<OwnedScratchFile>;
        let copies: &[Copy] = &[
            seed_restore_overlay,
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            |source, _| capture_snapshot_overlay(source),
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            |source, _| capture_live_overlay(source),
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
            |source, _| capture_snapshot_disk(source),
        ];
        for copy in copies {
            let run = |end| with_clone_ending_after(end, || copy(&source, &dir.join("copy.cow")));
            for end in [0, 64 * 1024, bytes.len() - 1] {
                let error = run(end).unwrap_err().to_string();
                assert!(error.contains("the reflink ended after"), "{error}");
                assert_eq!(left(), 1, "a partial copy was left");
            }
            let whole = run(bytes.len()).unwrap();
            assert_eq!(std::fs::read(whole.path()).unwrap(), bytes);
            remove_owned_scratch_file(&whole);
            assert_eq!(std::fs::read(&source).unwrap(), bytes);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_restore_overlay_seed_preserves_a_preexisting_target() {
        let dir = private_runtime_dir().expect("private test runtime");
        let unique = format!(
            "restore-overlay-existing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time after Unix epoch")
                .as_nanos()
        );
        let golden = dir.join(format!("{unique}-golden.cow"));
        let clone = dir.join(format!("{unique}-clone.cow"));
        let existing_bytes = b"another clone owns this overlay";
        write_private(&golden, b"golden state");
        write_private(&clone, existing_bytes);

        seed_restore_overlay(&golden, &clone).expect_err("existing target must reject seeding");

        assert_eq!(
            std::fs::read(&clone).expect("existing clone overlay must remain"),
            existing_bytes
        );
        let _ = std::fs::remove_file(golden);
        let _ = std::fs::remove_file(clone);
    }

    #[test]
    fn preseeded_restore_overlay_never_reopens_saved_source() {
        let dir = private_runtime_dir().expect("private test runtime");
        let unique = format!(
            "restore-overlay-preseeded-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time after Unix epoch")
                .as_nanos()
        );
        let missing_source = dir.join(format!("{unique}-deleted-source.cow"));
        let target = dir.join(format!("{unique}-target.cow"));
        let checkpoint = b"snapshot-owned checkpoint";
        write_private(&target, checkpoint);

        let mut config = cfg();
        config.volumes = vec![VolumeConfig {
            path: "/base/rootfs.ext4".into(),
            read_only: true,
            overlay: Some(missing_source.display().to_string()),
            inherited_fd: None,
        }];
        let guard = prepare_restore_overlay(&config, target.to_str().unwrap())
            .expect("adopt the orchestrator-preseeded target");

        assert_eq!(
            std::fs::read(&target).expect("read adopted target"),
            checkpoint,
            "VMM must not overwrite the preseeded target from saved metadata"
        );
        drop(guard);
        assert!(
            !target.exists(),
            "failed restore cleanup must remove the exact adopted target"
        );
    }

    #[test]
    fn restore_overlay_refuses_to_adopt_the_golden_overlay() {
        let dir = private_runtime_dir().expect("private test runtime");
        let unique = format!(
            "restore-overlay-golden-adopt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time after Unix epoch")
                .as_nanos()
        );
        let golden = dir.join(format!("{unique}-golden.cow"));
        let golden_bytes = b"reusable golden upper state";
        write_private(&golden, golden_bytes);

        let mut config = cfg();
        config.volumes = vec![VolumeConfig {
            path: "/base/rootfs.ext4".into(),
            read_only: true,
            overlay: Some(golden.display().to_string()),
            inherited_fd: None,
        }];

        let err = match prepare_restore_overlay(&config, golden.to_str().unwrap()) {
            Ok(_) => panic!("golden overlay must never be adopted as a restore target"),
            Err(err) => err,
        };
        assert!(matches!(err, VmmError::InvalidConfig(_)));
        assert_eq!(
            std::fs::read(&golden).expect("golden overlay must survive"),
            golden_bytes
        );
        let _ = std::fs::remove_file(golden);
    }

    #[test]
    fn restore_overlay_wraps_direct_rw_volume() {
        let mut config = cfg();
        config.volumes = vec![VolumeConfig {
            path: "/base/rootfs.ext4".into(),
            read_only: false,
            overlay: None,
            inherited_fd: None,
        }];

        apply_restore_overlay(&mut config, Some("/clones/b.overlay".into())).unwrap();

        assert_eq!(config.volumes[0].path, "/base/rootfs.ext4");
        assert_eq!(
            config.volumes[0].overlay.as_deref(),
            Some("/clones/b.overlay")
        );
    }

    #[test]
    fn restore_overlay_errors_without_snapshot_volume() {
        let mut config = cfg();
        let err = apply_restore_overlay(&mut config, Some("/clones/orphan.overlay".into()))
            .expect_err("overlay without a disk should fail");

        assert!(matches!(err, VmmError::InvalidConfig(_)));
    }

    #[test]
    fn concurrent_lifecycle_operations_are_rejected_deterministically() {
        let controller = VmmController::new();
        let _guard = controller
            .begin_lifecycle(LifecycleOp::Restore)
            .expect("first lifecycle operation must start");

        let error = controller
            .begin_lifecycle(LifecycleOp::Snapshot)
            .expect_err("concurrent lifecycle operation must be rejected");

        assert!(error.to_string().contains("restore"));
    }

    #[test]
    fn lifecycle_guard_releases_after_drop() {
        let controller = VmmController::new();
        {
            let _guard = controller
                .begin_lifecycle(LifecycleOp::Suspend)
                .expect("suspend guard must start");
        }
        controller
            .begin_lifecycle(LifecycleOp::Resume)
            .expect("a later lifecycle operation must be allowed after drop");
    }

    #[test]
    fn full_snapshot_layout_places_memory_after_header_and_state() {
        let mut hdr = [0u8; FULL_SNAPSHOT_REST_HEADER_LEN];
        hdr[0..2].copy_from_slice(&1u16.to_le_bytes());
        hdr[2..4].copy_from_slice(&0u16.to_le_bytes());
        hdr[4..12].copy_from_slice(&123u64.to_le_bytes());
        hdr[16..24].copy_from_slice(&(64 * 1024 * 1024u64).to_le_bytes());

        let layout = full_snapshot_layout_from_header(&hdr);

        assert_eq!(layout.state_offset, 32);
        assert_eq!(layout.state_len, 123);
        assert_eq!(layout.mem_offset, 32 + 123);
        assert_eq!(layout.mem_len, 64 * 1024 * 1024);
    }

    #[test]
    fn snapshot_kind_detects_lazy_full_vs_diff_fallback() {
        let mut hdr = [0u8; FULL_SNAPSHOT_REST_HEADER_LEN];
        hdr[0..2].copy_from_slice(&1u16.to_le_bytes());
        hdr[4..12].copy_from_slice(&7u64.to_le_bytes());
        hdr[16..24].copy_from_slice(&4096u64.to_le_bytes());

        let full = snapshot_file_kind_from_header(b"VMSN", Some(&hdr)).unwrap();
        assert!(matches!(full, SnapshotFileKind::LazyFull(_)));

        hdr[2..4].copy_from_slice(&FULL_SNAPSHOT_DIFF_FLAG.to_le_bytes());
        let diff_flagged = snapshot_file_kind_from_header(b"VMSN", Some(&hdr)).unwrap();
        assert_eq!(diff_flagged, SnapshotFileKind::EagerOnly);

        let diff_chain_tip = snapshot_file_kind_from_header(b"VMSD", None).unwrap();
        assert_eq!(diff_chain_tip, SnapshotFileKind::EagerOnly);
    }

    #[test]
    fn diff_page_range_validation_rejects_pages_outside_base_memory() {
        validate_diff_page_range(0, 4096, 4096).unwrap();

        let err = validate_diff_page_range(4096, 1, 4096).unwrap_err();
        assert!(err.to_string().contains("outside base guest memory"));

        let err = validate_diff_page_range(u64::MAX, 2, 4096).unwrap_err();
        assert!(
            err.to_string().contains("too large") || err.to_string().contains("overflow"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn diff_payload_budget_rejects_large_eager_restore_inputs() {
        let total = validate_diff_payload_budget(0, MAX_EAGER_DIFF_BYTES as usize).unwrap();
        assert_eq!(total, MAX_EAGER_DIFF_BYTES);

        let err = validate_diff_payload_budget(MAX_EAGER_DIFF_BYTES, 1).unwrap_err();
        assert!(err.to_string().contains("diff payload too large"));
    }

    #[test]
    fn suspend_layout_reuses_full_snapshot_memory_payload() {
        let layout = full_snapshot_layout_for_lengths(123, 2 * 4096).unwrap();

        assert_eq!(layout.state_offset, FULL_SNAPSHOT_HEADER_LEN);
        assert_eq!(layout.state_len, 123);
        assert_eq!(layout.mem_offset, FULL_SNAPSHOT_HEADER_LEN + 123);
        assert_eq!(layout.mem_len, 2 * 4096);
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn a_sparse_staged_image_publishes_the_same_bytes_and_hashes_as_a_dense_one() {
        use sha2::{Digest as _, Sha256};
        use std::os::unix::fs::FileExt;

        let dir = private_runtime_dir().unwrap();
        let nonce = format!(
            "sparse-live-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let source_path = dir.join(format!("{nonce}-memory.raw"));
        let output_path = dir.join(format!("{nonce}-snapshot.snap"));
        let source = OwnedScratchFile::create_new(&source_path).unwrap();
        let output = OwnedScratchFile::create_new(&output_path).unwrap();
        // 9 MiB plus a partial chunk: mostly holes, with data that starts and
        // ends inside chunks and a non-zero tail.
        let len = 9 * 1024 * 1024 + 4096 + 11;
        let mut memory = vec![0u8; len];
        for (at, size) in [
            (100_000usize, 5000usize),
            (4 * 1024 * 1024 + 7, 70_000),
            (len - 3000, 3000),
        ] {
            for (index, byte) in memory[at..at + size].iter_mut().enumerate() {
                *byte = (index as u8).wrapping_mul(13).wrapping_add(1);
            }
            source
                .file()
                .write_all_at(&memory[at..at + size], at as u64)
                .unwrap();
        }
        source.file().set_len(len as u64).unwrap();

        let manifest = write_scratch_snapshot_file_from_memory_file(
            &output,
            b"sparse state",
            source.file(),
            len as u64,
            false,
        )
        .unwrap();

        let bytes = std::fs::read(&output_path).unwrap();
        let padded_state_len = u64::from_le_bytes(bytes[8..16].try_into().unwrap()) as usize;
        let mem_offset = 32 + padded_state_len;
        assert_eq!(&bytes[mem_offset..], memory);
        assert_eq!(
            u32::from_le_bytes(bytes[28..32].try_into().unwrap()),
            crc32fast::hash(&memory)
        );
        let ram = manifest.artifact(tarit_proto::ArtifactKind::Ram).unwrap();
        let expected: Vec<[u8; 32]> = memory
            .chunks(tarit_proto::INTEGRITY_CHUNK_SIZE as usize)
            .map(|chunk| Sha256::digest(chunk).into())
            .collect();
        assert_eq!(ram.chunk_hashes, expected);
        let _ = std::fs::remove_file(&source_path);
        let _ = std::fs::remove_file(&output_path);
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn ranges_overlap_finds_data_around_a_range() {
        let extents = [(10, 20), (40, 50)];
        assert!(!super::ranges_overlap(&extents, 0, 10));
        assert!(super::ranges_overlap(&extents, 0, 11));
        assert!(!super::ranges_overlap(&extents, 20, 20));
        assert!(super::ranges_overlap(&extents, 45, 100));
        assert!(!super::ranges_overlap(&extents, 50, 100));
        assert!(!super::ranges_overlap(&[], 0, 100));
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn streamed_live_memory_snapshot_preserves_layout_and_crc() {
        use std::io::Write;

        let dir = private_runtime_dir().unwrap();
        let nonce = format!(
            "streamed-live-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let source_path = dir.join(format!("{nonce}-memory.raw"));
        let output_path = dir.join(format!("{nonce}-snapshot.snap"));
        let source = OwnedScratchFile::create_new(&source_path).unwrap();
        let output = OwnedScratchFile::create_new(&output_path).unwrap();
        let memory: Vec<u8> = (0..(2 * 1024 * 1024 + 37))
            .map(|index| (index as u8).wrapping_mul(31))
            .collect();
        let state = b"coherent live state";
        source
            .file()
            .try_clone()
            .unwrap()
            .write_all(&memory)
            .unwrap();

        let manifest = write_scratch_snapshot_file_from_memory_file(
            &output,
            state,
            source.file(),
            memory.len() as u64,
            false,
        )
        .unwrap();

        let bytes = std::fs::read(&output_path).unwrap();
        assert_eq!(&bytes[..4], b"VMSN");
        let padded_state_len = u64::from_le_bytes(bytes[8..16].try_into().unwrap()) as usize;
        let mem_offset = 32 + padded_state_len;
        assert_eq!(
            mem_offset % 4096,
            0,
            "live RAM extent must be range-reflink aligned"
        );
        assert_eq!(
            u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            crc32fast::hash(&bytes[32..mem_offset])
        );
        assert_eq!(
            u64::from_le_bytes(bytes[20..28].try_into().unwrap()),
            memory.len() as u64
        );
        assert_eq!(
            u32::from_le_bytes(bytes[28..32].try_into().unwrap()),
            crc32fast::hash(&memory)
        );
        assert_eq!(&bytes[32..32 + state.len()], state);
        assert!(bytes[32 + state.len()..mem_offset]
            .iter()
            .all(|byte| *byte == 0));
        assert_eq!(&bytes[mem_offset..], memory);
        let metadata = manifest
            .artifact(tarit_proto::ArtifactKind::SnapshotMetadata)
            .unwrap();
        let ram = manifest.artifact(tarit_proto::ArtifactKind::Ram).unwrap();
        assert_eq!(metadata.len, mem_offset as u64);
        assert_eq!(ram.len, memory.len() as u64);
        for (chunk, expected) in memory
            .chunks(tarit_proto::INTEGRITY_CHUNK_SIZE as usize)
            .zip(&ram.chunk_hashes)
        {
            use sha2::{Digest as _, Sha256};
            assert_eq!(*expected, <[u8; 32]>::from(Sha256::digest(chunk)));
        }

        remove_owned_scratch_file(&source);
        remove_owned_scratch_file(&output);
    }

    #[cfg(unix)]
    #[test]
    fn runtime_namespace_rejects_symlink_and_writable_ancestors_without_chmod() {
        use std::os::unix::{
            fs::MetadataExt,
            fs::{symlink, PermissionsExt},
        };
        let base = tempfile::tempdir().unwrap();
        let victim = tempfile::tempdir().unwrap();
        let selector_parent = tempfile::tempdir().unwrap();
        let selector = selector_parent.path().join("selected-temp");
        symlink(base.path(), &selector).unwrap();
        let selected = private_runtime_dir_in(&selector, 122).unwrap();
        assert_eq!(
            selected,
            std::fs::canonicalize(base.path())
                .unwrap()
                .join(runtime_namespace_name())
                .join("vmm-122")
        );
        std::fs::set_permissions(
            selector_parent.path(),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert!(private_runtime_dir_in(&selector, 121).is_err());
        assert!(!base
            .path()
            .join(runtime_namespace_name())
            .join("vmm-121")
            .exists());
        std::fs::set_permissions(
            selector_parent.path(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::remove_dir(&selected).unwrap();
        std::fs::remove_dir(selected.parent().unwrap()).unwrap();
        let namespace = base.path().join(runtime_namespace_name());
        symlink(victim.path(), &namespace).unwrap();
        let before = std::fs::metadata(victim.path()).unwrap().mode();
        assert!(private_runtime_dir_in(base.path(), 123).is_err());
        assert_eq!(std::fs::metadata(victim.path()).unwrap().mode(), before);
        assert!(!victim.path().join("vmm-123").exists());
        std::fs::remove_file(&namespace).unwrap();
        std::fs::create_dir(&namespace).unwrap();
        std::fs::set_permissions(&namespace, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(private_runtime_dir_in(base.path(), 123).is_err());
        assert_eq!(std::fs::metadata(&namespace).unwrap().mode() & 0o777, 0o777);
        std::fs::set_permissions(&namespace, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = private_runtime_dir_in(base.path(), 123).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        assert_eq!(private_runtime_dir_in(base.path(), 123).unwrap(), dir);
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(private_runtime_dir_in(base.path(), 124).is_err());
        assert!(!namespace.join("vmm-124").exists());
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        symlink(victim.path(), &dir).unwrap();
        assert!(private_runtime_dir_in(base.path(), 123).is_err());
        assert_eq!(std::fs::metadata(victim.path()).unwrap().mode(), before);
    }

    /// InstaVM's `vmm serve --jail <root> --uid <jail uid>`: after chroot and
    /// the uid drop, the runtime base is `/tmp` (jail uid, 0700) and its only
    /// ancestor is the jail's `/`, which InstaVM's `prepare_jail` chmods to
    /// 0755 but does not chown: on a worker it belongs to InstaVM's service
    /// user (uid 800), neither root nor the jail uid. A rule that refuses
    /// this fails every InstaVM create.
    #[cfg(unix)]
    #[test]
    fn instavm_jail_layout_is_accepted() {
        const JAIL_UID: u32 = 10_123;
        const SERVICE_UID: u32 = 800;
        let dir = |uid: u32, mode: u32| RuntimePathMeta {
            uid,
            mode: 0o40000 | mode, // S_IFDIR | permission bits
            is_dir: true,
            is_symlink: false,
        };
        // First untrusted component of `base` for a filesystem given as
        // (path, meta) pairs.
        let check = |base: &str, layout: &[(&str, RuntimePathMeta)], in_jail: bool| {
            let found = [true, false].map(|allow_symlinks| {
                first_untrusted_runtime_ancestor(
                    Path::new(base),
                    JAIL_UID,
                    allow_symlinks,
                    in_jail,
                    |path| {
                        Ok(layout
                            .iter()
                            .find(|(p, _)| Path::new(p) == path)
                            .unwrap_or_else(|| panic!("no fake meta for {}", path.display()))
                            .1)
                    },
                )
                .unwrap()
                .map(|path| path.display().to_string())
            });
            let [with_symlinks, without_symlinks] = found;
            assert_eq!(with_symlinks, without_symlinks, "symlink pass differs");
            with_symlinks
        };
        let jail_tmp = dir(JAIL_UID, 0o700);
        let with_root = |root: RuntimePathMeta| [("/", root), ("/tmp", jail_tmp)];
        let refused_at = |path: &str| Some(path.to_string());

        // Root-owned or jail-uid-owned roots: accepted, in a jail or not.
        for root in [dir(0, 0o755), dir(JAIL_UID, 0o755)] {
            for in_jail in [true, false] {
                assert_eq!(check("/tmp", &with_root(root), in_jail), None);
            }
        }
        // InstaVM's real root (service user, 0755): accepted only as the
        // root of a jail this process entered.
        let service_root = dir(SERVICE_UID, 0o755);
        assert_eq!(check("/tmp", &with_root(service_root), true), None);
        assert_eq!(
            check("/tmp", &with_root(service_root), false),
            refused_at("/")
        );
        // A group- or world-writable root is refused whoever owns it, in a
        // jail too (only a root-owned sticky root stays allowed, as before).
        for owner in [0, JAIL_UID, SERVICE_UID] {
            for mode in [0o775, 0o757, 0o777, 0o770] {
                for in_jail in [true, false] {
                    assert_eq!(
                        check("/tmp", &with_root(dir(owner, mode)), in_jail),
                        refused_at("/"),
                        "owner {owner} mode {mode:o} in_jail {in_jail}"
                    );
                }
            }
        }
        assert_eq!(
            check("/tmp", &with_root(dir(SERVICE_UID, 0o1777)), true),
            refused_at("/")
        );
        assert_eq!(check("/tmp", &with_root(dir(0, 0o1777)), true), None);
        // Only `/` is relaxed: a third-party-owned directory below it is
        // refused even in a jail, and so is a third-party-owned temp dir.
        let deep = [
            ("/", service_root),
            ("/var", dir(SERVICE_UID, 0o755)),
            ("/var/tmp", jail_tmp),
        ];
        assert_eq!(check("/var/tmp", &deep, true), refused_at("/var"));
        let deep_root_owned = [
            ("/", service_root),
            ("/var", dir(0, 0o755)),
            ("/var/tmp", jail_tmp),
        ];
        assert_eq!(check("/var/tmp", &deep_root_owned, true), None);
        let foreign_tmp = [("/", service_root), ("/tmp", dir(SERVICE_UID, 0o755))];
        assert_eq!(check("/tmp", &foreign_tmp, true), refused_at("/tmp"));
        let shared_tmp = [("/", service_root), ("/tmp", dir(JAIL_UID, 0o1777))];
        assert_eq!(check("/tmp", &shared_tmp, true), refused_at("/tmp"));

        // The namespace and per-process directories it then creates keep the
        // strict rule: the jail uid's, mode exactly 0700.
        assert!(runtime_directory_is_private(dir(JAIL_UID, 0o700), JAIL_UID));
        assert!(!runtime_directory_is_private(
            dir(JAIL_UID, 0o755),
            JAIL_UID
        ));
        assert!(!runtime_directory_is_private(
            dir(SERVICE_UID, 0o700),
            JAIL_UID
        ));
    }

    /// The real InstaVM sequence on a real filesystem. InstaVM's
    /// `prepare_jail` (sandbox `app/domain/firecracker/tarit_driver.py`)
    /// chmods the jail's `/` to 0755 but does not chown it: on a worker it is
    /// owned by InstaVM's service user (uid 800), neither root nor the jail
    /// uid, with group = the jail gid. `/tmp` is the jail uid's, 0700. The
    /// child enters it through `vmm_jailer::jail`, as `vmm serve --jail` does
    /// (chroot, then drop to the jail uid), and resolves the runtime
    /// directory. Needs root (chroot, chown, setuid).
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root: chroot + setuid into an InstaVM-shaped jail"]
    fn instavm_jail_layout_is_accepted_after_chroot_and_uid_drop() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        const CHILD_ENV: &str = "VMM_RUNTIME_JAIL_CHILD";
        const JAIL_UID: u32 = 10_123;
        const JAIL_GID: u32 = 10_123;
        // The service user that prepares the jail: neither root nor the jail uid.
        const LAUNCHER_UID: u32 = 10_800;
        if let Some(jail) = std::env::var_os(CHILD_ENV) {
            vmm_jailer::jail(&vmm_jailer::jailer::JailerConfig {
                chroot_dir: jail.into_string().unwrap(),
                uid: JAIL_UID,
                gid: JAIL_GID,
                cgroup: String::new(),
                cgroup_limits: None,
                rlimit_nofile: 4096,
                rlimit_as: 0,
                netns: String::new(),
                isolate_network: true,
            })
            .expect("enter the jail as vmm serve --jail does");
            std::env::remove_var("TMPDIR");
            let dir = private_runtime_dir().expect("InstaVM jail layout refused");
            assert_eq!(
                dir,
                PathBuf::from(format!("/tmp/.vmm-runtime-{JAIL_UID}"))
                    .join(format!("vmm-{}", std::process::id()))
            );
            for path in [dir.parent().unwrap(), dir.as_path()] {
                let meta = std::fs::symlink_metadata(path).unwrap();
                assert_eq!(meta.uid(), JAIL_UID, "{}", path.display());
                assert_eq!(meta.mode() & 0o777, 0o700, "{}", path.display());
            }
            return;
        }
        // SAFETY: geteuid has no preconditions.
        assert_eq!(unsafe { libc::geteuid() }, 0, "run this test as root");
        let jail = tempfile::tempdir().unwrap();
        let tmp = jail.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        std::os::unix::fs::chown(jail.path(), Some(LAUNCHER_UID), Some(JAIL_GID)).unwrap();
        std::fs::set_permissions(jail.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::chown(&tmp, Some(JAIL_UID), Some(JAIL_GID)).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "controller::tests::instavm_jail_layout_is_accepted_after_chroot_and_uid_drop",
                "--include-ignored",
                "--nocapture",
            ])
            .env(CHILD_ENV, jail.path())
            .status()
            .unwrap();
        assert!(status.success(), "jailed child failed: {status}");
    }

    #[test]
    fn suspend_image_path_is_process_local_and_private() {
        let path = PathBuf::from(unique_suspend_snapshot_path().unwrap());

        let name = path.file_name().and_then(|s| s.to_str()).unwrap();
        assert!(name.starts_with(".vmm-suspend-"));
        assert!(name.ends_with(".snap"));
        assert!(path.is_absolute());
        assert!(path
            .components()
            .any(|c| c.as_os_str() == runtime_namespace_name().as_str()));
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn state_blob_without_balloon_field_remains_decodable() {
        #[derive(serde::Serialize)]
        struct LegacyStateBlob {
            entry: u64,
            mem_size: u64,
            vcpu: VcpuStateSave,
            kernel_path: String,
            cmdline: String,
            vcpus: u64,
            volumes: Vec<crate::config::VolumeConfig>,
            net: Vec<crate::config::NetConfig>,
            vcpu_full: Option<Vec<u8>>,
            vcpu_full_aps: Vec<Vec<u8>>,
            vm_full: Option<Vec<u8>>,
            serial: vmm_devices::serial::SerialState,
            virtio_blk: Vec<Vec<u8>>,
            virtio_net: Vec<Vec<u8>>,
            vsock: Option<vmm_devices::virtio::vsock::VirtioVsockMmioState>,
        }

        let bytes = postcard::to_allocvec(&LegacyStateBlob {
            entry: 0x100000,
            mem_size: 128 * crate::config::MIB,
            vcpu: VcpuStateSave::default(),
            kernel_path: "kernel".into(),
            cmdline: "console=ttyS0".into(),
            vcpus: 1,
            volumes: Vec::new(),
            net: Vec::new(),
            vcpu_full: None,
            vcpu_full_aps: Vec::new(),
            vm_full: None,
            serial: Default::default(),
            virtio_blk: Vec::new(),
            virtio_net: Vec::new(),
            vsock: None,
        })
        .unwrap();
        let (mut decoded, balloon, compatibility) = decode_state_blob(&bytes).unwrap();
        assert_eq!(decoded.kernel_path, "kernel");
        assert!(balloon.is_none());
        assert!(compatibility.is_none());
        let mut zero_padded = bytes.clone();
        zero_padded.resize(4096, 0);
        let (decoded_padded, padded_balloon, padded_compatibility) =
            decode_state_blob(&zero_padded).unwrap();
        assert_eq!(decoded_padded.kernel_path, "kernel");
        assert!(padded_balloon.is_none());
        assert!(padded_compatibility.is_none());

        let balloon_state = vmm_devices::virtio::balloon::VirtioBalloonMmioState::default();
        let serial_runtime = vmm_devices::serial::SerialRuntimeState {
            interrupt_identification: 4,
            line_status: 0x61,
            modem_status: 0xb0,
            in_buffer: b"pending".to_vec(),
        };
        decoded.serial_runtime = Some(serial_runtime.clone());
        let rng = vmm_devices::virtio::rng_transport::VirtioRngMmio::new(
            7,
            vmm_devices::virtio::rng::VirtioRng::new(),
        );
        let rng_state = vmm_devices::persist::Persist::save(&rng);
        decoded.rng = Some(rng_state.clone());
        let mut encoded = encode_state_blob(&decoded, Some(&balloon_state)).unwrap();
        encoded.resize(4096, 0);
        let (decoded_with_trailer, decoded_balloon, decoded_compatibility) =
            decode_state_blob(&encoded).unwrap();
        assert_eq!(decoded_with_trailer.kernel_path, "kernel");
        assert_eq!(decoded_with_trailer.serial_runtime, Some(serial_runtime));
        assert_eq!(decoded_with_trailer.rng, Some(rng_state.clone()));
        assert_eq!(decoded_balloon, Some(balloon_state));
        decoded_compatibility.unwrap().validate().unwrap();

        // The rng trailer also stands alone (no balloon or serial before it).
        let mut rng_only = decode_state_blob(&bytes).unwrap().0;
        rng_only.rng = Some(rng_state.clone());
        let encoded = encode_state_blob(&rng_only, None).unwrap();
        let (decoded_rng_only, no_balloon, _) = decode_state_blob(&encoded).unwrap();
        assert_eq!(decoded_rng_only.rng, Some(rng_state));
        assert!(no_balloon.is_none() && decoded_rng_only.serial_runtime.is_none());
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn compatibility_report_matches_what_restore_enforces() {
        let report = compatibility_report().unwrap();
        let current = SnapshotCompatibility::current().unwrap();
        assert_eq!(report.state_abi, current.state_abi);
        assert_eq!(report.device_model_abi, current.device_model_abi);
        assert_eq!(report.architecture, current.architecture);
        assert_eq!(report.cpu_template_digest, current.cpu_template_digest);
        assert_eq!(report.snapshot_version_written, SNAPSHOT_VERSION);
        assert!(report.snapshot_versions_read.contains(&SNAPSHOT_VERSION));
        assert!(privileged_agent_probe_reply(
            format!("VMM_PROBE_OK:t:TRANSPORT={}", report.agent_transport).as_bytes(),
            "t"
        )
        .unwrap());
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn snapshot_compatibility_rejects_build_and_template_boundaries() {
        let current = SnapshotCompatibility::current().unwrap();
        current.validate().unwrap();

        let mut incompatible_state = current.clone();
        incompatible_state.state_abi += 1;
        assert!(incompatible_state
            .validate()
            .unwrap_err()
            .to_string()
            .contains("state ABI"));

        let mut incompatible_devices = current.clone();
        incompatible_devices.device_model_abi += 1;
        assert!(incompatible_devices
            .validate()
            .unwrap_err()
            .to_string()
            .contains("device-model ABI"));

        let mut incompatible_template = current;
        incompatible_template.cpu_template = "different-template".into();
        assert!(incompatible_template
            .validate()
            .unwrap_err()
            .to_string()
            .contains("CPU template"));

        validate_snapshot_compatibility(LEGACY_SNAPSHOT_VERSION, None).unwrap();
        assert!(validate_snapshot_compatibility(SNAPSHOT_VERSION, None)
            .unwrap_err()
            .to_string()
            .contains("manifest is missing"));
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn live_restore_shape_rejects_partial_runtime_state() {
        let mut saved = StateBlob::default();

        let partial_memory_only = validate_restored_runtime_shape(&saved, false, false, true, 0, 1)
            .unwrap_err()
            .to_string();
        assert!(partial_memory_only.contains("partial live runtime state"));

        let partial_balloon = validate_restored_runtime_shape(&saved, true, false, false, 0, 1)
            .unwrap_err()
            .to_string();
        assert!(partial_balloon.contains("partial live runtime state"));

        let missing_vm = validate_restored_runtime_shape(&saved, true, true, false, 0, 1)
            .unwrap_err()
            .to_string();
        assert!(missing_vm.contains("missing in-kernel VM state"));

        let missing_ap = validate_restored_runtime_shape(&saved, true, true, true, 0, 2)
            .unwrap_err()
            .to_string();
        assert!(missing_ap.contains("AP state count mismatch"));

        let missing_vsock = validate_restored_runtime_shape(&saved, true, true, true, 0, 1)
            .unwrap_err()
            .to_string();
        assert!(missing_vsock.contains("missing virtio-vsock state"));

        saved.vsock = Some(Default::default());
        validate_restored_runtime_shape(&saved, true, true, true, 0, 1).unwrap();
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn malformed_runtime_components_are_rejected() {
        let error = decode_snapshot_component::<crate::vcpu_setup::VcpuFullState>(
            Some(&[0xff]),
            "BSP vCPU",
        )
        .err()
        .expect("malformed BSP state must fail")
        .to_string();
        assert!(error.contains("snapshot BSP vCPU state is malformed"));
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn malformed_virtio_state_is_rejected_instead_of_reset() {
        use vmm_devices::virtio::blk_backend::BlkBackend;
        use vmm_devices::virtio::blk_transport::VirtioBlkMmio;
        use vmm_devices::virtio::net_transport::VirtioNetMmio;

        let backing = tempfile::tempfile().expect("create block backing");
        backing.set_len(4096).expect("size block backing");
        let backend = BlkBackend::from_file(backing, false, "restore-state-test")
            .expect("open block backend");
        let mut block = vec![Arc::new(VirtioBlkMmio::new(5, backend))];
        let block_error = restore_virtio_blk_states(&mut block, &[vec![0xff]])
            .unwrap_err()
            .to_string();
        assert!(block_error.contains("virtio-blk state 0 is malformed"));
        assert!(restore_virtio_blk_states(&mut block, &[])
            .unwrap_err()
            .to_string()
            .contains("count mismatch"));

        let mut net = vec![Arc::new(VirtioNetMmio::new(
            6,
            [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        ))];
        let net_error = restore_virtio_net_states(&mut net, &[vec![0xff]])
            .unwrap_err()
            .to_string();
        assert!(net_error.contains("virtio-net state 0 is malformed"));
        assert!(restore_virtio_net_states(&mut net, &[])
            .unwrap_err()
            .to_string()
            .contains("count mismatch"));
    }

    // Mapped restore must reconstruct exactly what the copying loader does,
    // keep the snapshot file untouched, and still reject a corrupted base.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn mapped_snapshot_chain_matches_copy_and_detects_corruption() {
        use std::os::unix::fs::FileExt as _;
        use vmm_memory_backend::dirty::DirtyBitmap;
        let dir = private_runtime_dir().unwrap();
        let pid = std::process::id();
        let base = dir.join(format!("t-map-base-{pid}.snap"));
        let d1 = dir.join(format!("t-map-d1-{pid}.snap"));
        let (base_s, d1_s) = (base.to_str().unwrap(), d1.to_str().unwrap());

        let mib = usize::try_from(crate::config::MIB).expect("MiB fits usize");
        let mem: Vec<u8> = (0..mib).map(|i| (i / 4096) as u8).collect();
        write_snapshot_file(base_s, b"basestate", &mem, false).unwrap();
        let mut m1 = mem.clone();
        m1[4096..8192].fill(0xBB);
        let mut dirty1 = DirtyBitmap::new();
        dirty1.mark(0x1000);
        write_diff_snapshot_file(d1_s, base_s, b"state1", &m1, &dirty1).unwrap();

        let (copied, copied_state, _) = load_snapshot_chain_with(d1_s, RamLoad::Copy).unwrap();
        let (mapped, mapped_state, _) = load_snapshot_chain_with(d1_s, RamLoad::Map).unwrap();
        assert!(mapped.is_file_backed());
        assert_eq!(mapped_state, copied_state);
        // SAFETY: both memories own `mib` bytes for the duration of the test.
        let (a, b) = unsafe {
            (
                std::slice::from_raw_parts(copied.as_ptr(), mib),
                std::slice::from_raw_parts(mapped.as_ptr(), mib),
            )
        };
        assert_eq!(a, b, "mapped chain must match the copied chain");
        assert_eq!(&b[4096..8192], &[0xBB; 4096][..]);

        // Guest writes stay private; the base image on disk is unchanged.
        mapped.write_phys(0, &[0xEE; 16]).unwrap();
        drop(mapped);
        let (again, _, _) = load_snapshot_chain_with(base_s, RamLoad::Map).unwrap();
        // SAFETY: `again` owns `mib` bytes.
        let again = unsafe { std::slice::from_raw_parts(again.as_ptr(), mib) };
        assert_eq!(&again[..16], &mem[..16]);

        // A corrupted copy of the base (new inode, no verification record)
        // must fail its RAM CRC instead of being mapped.
        let bad = dir.join(format!("t-map-bad-{pid}.snap"));
        std::fs::copy(&base, &bad).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&bad).unwrap();
        let len = file.metadata().unwrap().len();
        file.write_all_at(&[0x5A], len - 1).unwrap();
        drop(file);
        let error = match load_snapshot_chain_with(bad.to_str().unwrap(), RamLoad::Map) {
            Ok(_) => panic!("corrupted base must not map"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("memory CRC mismatch"), "{error}");

        for path in [&base, &d1, &bad] {
            let _ = std::fs::remove_file(path);
        }
    }

    // A chain mixing a legacy interleaved diff with page-aligned diffs must
    // resolve every page to its newest version in both load modes, with long
    // runs mapped from the diff file and short ones read.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn mixed_legacy_and_aligned_diff_chain_resolves_newest_pages() {
        use vmm_memory_backend::dirty::DirtyBitmap;
        let dir = private_runtime_dir().unwrap();
        let pid = std::process::id();
        let name = |tag: &str| dir.join(format!("t-mix-{tag}-{pid}.snap"));
        let (base, d1, d2) = (name("base"), name("d1"), name("d2"));
        let s = |p: &std::path::PathBuf| p.to_str().unwrap().to_string();

        let mib = usize::try_from(crate::config::MIB).expect("MiB fits usize");
        let page = DIFF_PAGE_BYTES;
        let mem = vec![0x10u8; mib];
        write_snapshot_file(&s(&base), b"base", &mem, false).unwrap();

        // Legacy diff: pages 1..=3 -> 0x21.
        let mut m1 = mem.clone();
        m1[page..4 * page].fill(0x21);
        let mut dirty1 = DirtyBitmap::new();
        for pfn in 1..=3 {
            dirty1.mark(pfn * page as u64);
        }
        let file = open_snapshot_output(&s(&d1), SnapshotCreateMode::CreateNew).unwrap();
        write_legacy_diff_snapshot_to_file(&file, &s(&base), b"one", &m1, &dirty1).unwrap();
        drop(file);

        // Aligned diff: page 2 (short run, read) and pages 32..64 (long run,
        // mapped) -> 0x32; page 3 keeps the legacy diff's 0x21.
        let mut m2 = m1.clone();
        m2[2 * page..3 * page].fill(0x32);
        m2[32 * page..64 * page].fill(0x32);
        let mut dirty2 = DirtyBitmap::new();
        dirty2.mark(2 * page as u64);
        for pfn in 32..64 {
            dirty2.mark(pfn * page as u64);
        }
        write_diff_snapshot_file(&s(&d2), &s(&d1), b"two", &m2, &dirty2).unwrap();

        for mode in [RamLoad::Copy, RamLoad::Map] {
            let (gm, state, _) = load_snapshot_chain_with(&s(&d2), mode).unwrap();
            assert_eq!(state, b"two");
            // SAFETY: `gm` owns `mib` bytes for the duration of the check.
            let got = unsafe { std::slice::from_raw_parts(gm.as_ptr(), mib) };
            assert!(got == &m2[..], "chain resolved wrong pages");
        }
        for path in [&base, &d1, &d2] {
            let _ = std::fs::remove_file(path);
        }
    }

    // The single-pass diff writer patches the data CRC into the header after
    // the payload. With the writer's verified-RAM mark removed, a load must
    // recompute that CRC from the file and accept it, and must reject the
    // file once one payload byte changes.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn aligned_diff_crc_holds_without_the_writers_verified_mark() {
        use std::os::unix::fs::FileExt;
        use vmm_memory_backend::dirty::DirtyBitmap;

        let dir = private_runtime_dir().unwrap();
        let pid = std::process::id();
        let base = dir.join(format!("t-crc-base-{pid}.snap"));
        let diff = dir.join(format!("t-crc-diff-{pid}.snap"));
        let s = |p: &std::path::PathBuf| p.to_str().unwrap().to_string();
        let unmark = |p: &std::path::PathBuf| {
            let path = std::ffi::CString::new(s(p)).unwrap();
            // SAFETY: NUL-terminated path and name.
            unsafe { libc::removexattr(path.as_ptr(), RAM_VERIFIED_XATTR.as_ptr()) };
            assert_eq!(ram_verified_xattr(p), None);
        };

        let mib = usize::try_from(crate::config::MIB).expect("MiB fits usize");
        let page = DIFF_PAGE_BYTES;
        let mem = vec![0x10u8; mib];
        write_snapshot_file(&s(&base), b"base", &mem, false).unwrap();
        let mut next = mem.clone();
        next[3 * page..4 * page].fill(0x43);
        next[40 * page..72 * page].fill(0x44);
        next[200 * page + 7] = 0x45;
        let mut dirty = DirtyBitmap::new();
        for pfn in [3u64, 200].into_iter().chain(40..72) {
            dirty.mark(pfn * page as u64);
        }
        write_diff_snapshot_file(&s(&diff), &s(&base), b"next", &next, &dirty).unwrap();
        unmark(&base);
        unmark(&diff);

        for mode in [RamLoad::Copy, RamLoad::Map] {
            let (gm, state, _) = load_snapshot_chain_with(&s(&diff), mode).unwrap();
            assert_eq!(state, b"next");
            // SAFETY: `gm` owns `mib` bytes for the duration of the check.
            let got = unsafe { std::slice::from_raw_parts(gm.as_ptr(), mib) };
            assert!(got == &next[..], "diff resolved wrong pages");
        }
        assert!(
            ram_verified_xattr(&diff).is_some(),
            "the load did not verify the diff's data CRC"
        );

        let file = std::fs::OpenOptions::new().write(true).open(&diff).unwrap();
        let last = file.metadata().unwrap().len() - 1;
        file.write_all_at(&[0x99], last).unwrap();
        drop(file);
        unmark(&diff);
        let error = load_snapshot_chain_with(&s(&diff), RamLoad::Copy)
            .err()
            .expect("a changed payload byte must fail the data CRC");
        assert!(
            error.to_string().contains("CRC"),
            "unexpected error: {error}"
        );

        for path in [&base, &diff] {
            let _ = std::fs::remove_file(path);
        }
    }

    // Incremental diff-chain round trip. Boot-gated because it uses the
    // GuestMemory-backed snapshot helpers; runs on Linux+KVM (c8i).
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn incremental_snapshot_chain_reconstructs_memory() {
        use vmm_memory_backend::dirty::DirtyBitmap;
        let dir = private_runtime_dir().unwrap();
        let base = dir.join(format!("t-base-{}.snap", std::process::id()));
        let d1 = dir.join(format!("t-d1-{}.snap", std::process::id()));
        let d2 = dir.join(format!("t-d2-{}.snap", std::process::id()));
        let (base_s, d1_s, d2_s) = (
            base.to_str().unwrap(),
            d1.to_str().unwrap(),
            d2.to_str().unwrap(),
        );

        // Full base: 1 MiB of 0xAA (matches restore validation minimum).
        let mem: Vec<u8> = vec![0xAA; usize::try_from(crate::config::MIB).expect("MiB fits usize")];
        write_snapshot_file(base_s, b"basestate", &mem, false).unwrap();

        // Diff 1 off the base: page 1 -> 0xBB.
        let mut m1 = mem.clone();
        m1[4096..8192].fill(0xBB);
        let mut dirty1 = DirtyBitmap::new();
        dirty1.mark(0x1000);
        write_diff_snapshot_file(d1_s, base_s, b"state1", &m1, &dirty1).unwrap();

        // Diff 2 off diff 1: page 2 -> 0xCC (a two-deep chain).
        let mut m2 = m1.clone();
        m2[8192..12288].fill(0xCC);
        let mut dirty2 = DirtyBitmap::new();
        dirty2.mark(0x2000);
        write_diff_snapshot_file(d2_s, d1_s, b"state2", &m2, &dirty2).unwrap();

        // Restoring the tip (diff 2) must reproduce base+diff1+diff2 byte-for-byte
        // and yield the tip's state blob.
        let (gm, state, version) = load_snapshot_chain(d2_s).unwrap();
        assert_eq!(state, b"state2");
        assert_eq!(version, SNAPSHOT_VERSION);
        let gm_len = usize::try_from(gm.size_bytes).expect("test memory size fits usize");
        // SAFETY: `gm` owns `gm_len` bytes for the duration of this assertion.
        let recon: &[u8] = unsafe { std::slice::from_raw_parts(gm.as_ptr(), gm_len) };
        assert_eq!(&recon[0..4096], &[0xAA; 4096][..], "page 0 from base");
        assert_eq!(&recon[4096..8192], &[0xBB; 4096][..], "page 1 from diff1");
        assert_eq!(&recon[8192..12288], &[0xCC; 4096][..], "page 2 from diff2");

        // Restoring an intermediate checkpoint (diff 1) reproduces only up to it.
        let (gm1, state1, version1) = load_snapshot_chain(d1_s).unwrap();
        assert_eq!(state1, b"state1");
        assert_eq!(version1, SNAPSHOT_VERSION);
        let gm1_len = usize::try_from(gm1.size_bytes).expect("test memory size fits usize");
        // SAFETY: `gm1` owns `gm1_len` bytes for the duration of this assertion.
        let recon1: &[u8] = unsafe { std::slice::from_raw_parts(gm1.as_ptr(), gm1_len) };
        assert_eq!(
            &recon1[8192..12288],
            &[0xAA; 4096][..],
            "diff1 has original page 2"
        );

        for p in [base_s, d1_s, d2_s] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn restore_rejects_snapshot_symlinks_and_trailing_data() {
        use std::io::Write;

        let dir = private_runtime_dir().unwrap();
        let base = unique_runtime_file_path("snapshot-input-test", "snap").unwrap();
        let link = dir.join(format!("snapshot-input-link-{}.snap", std::process::id()));
        let memory = vec![0u8; crate::config::MIB as usize];
        write_snapshot_file(base.to_str().unwrap(), b"state", &memory, false).unwrap();
        std::os::unix::fs::symlink(&base, &link).unwrap();

        let symlink_error = load_snapshot_chain(link.to_str().unwrap())
            .err()
            .expect("snapshot symlink must be rejected");
        assert!(symlink_error.to_string().contains("non-symlink"));

        std::fs::OpenOptions::new()
            .append(true)
            .open(&base)
            .unwrap()
            .write_all(b"trailing")
            .unwrap();
        let trailing_error = load_snapshot_chain(base.to_str().unwrap())
            .err()
            .expect("snapshot trailing data must be rejected");
        assert!(trailing_error.to_string().contains("trailing data"));

        let _ = std::fs::remove_file(link);
        let _ = std::fs::remove_file(base);
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
    #[test]
    fn diff_snapshot_restore_rejects_page_outside_base_memory() {
        use std::io::Write;

        let dir = private_runtime_dir().unwrap();
        let base = dir.join(format!("t-base-oob-{}.snap", std::process::id()));
        let diff = dir.join(format!("t-diff-oob-{}.snap", std::process::id()));
        let (base_s, diff_s) = (base.to_str().unwrap(), diff.to_str().unwrap());

        let mem: Vec<u8> = vec![0xAA; usize::try_from(crate::config::MIB).expect("MiB fits usize")];
        write_snapshot_file(base_s, b"basestate", &mem, false).unwrap();

        let mut file = std::fs::File::create(diff_s).unwrap();
        file.write_all(b"VMSD").unwrap();
        file.write_all(&SNAPSHOT_VERSION.to_le_bytes()).unwrap();
        file.write_all(&(base.file_name().unwrap().to_string_lossy().len() as u32).to_le_bytes())
            .unwrap();
        file.write_all(base.file_name().unwrap().to_string_lossy().as_bytes())
            .unwrap();
        file.write_all(&(b"state".len() as u64).to_le_bytes())
            .unwrap();
        file.write_all(&crc32fast::hash(b"state").to_le_bytes())
            .unwrap();
        file.write_all(b"state").unwrap();
        file.write_all(&1u32.to_le_bytes()).unwrap();
        file.write_all(&(crate::config::MIB + 4096).to_le_bytes())
            .unwrap();
        file.write_all(&4096u32.to_le_bytes()).unwrap();
        file.write_all(&vec![0xDD; 4096]).unwrap();
        drop(file);

        let err = match load_snapshot_chain(diff_s) {
            Ok(_) => panic!("out-of-bounds diff must fail"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("outside base guest memory"));

        let _ = std::fs::remove_file(base_s);
        let _ = std::fs::remove_file(diff_s);
    }
}
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "boot"))]
#[test]
fn vsock_runtime_path_fits_sockaddr_un() {
    use std::os::unix::ffi::OsStrExt;

    let path = unique_runtime_socket_path().unwrap();
    assert!(
        path.as_os_str().as_bytes().len() < 108,
        "{}",
        path.display()
    );
}
