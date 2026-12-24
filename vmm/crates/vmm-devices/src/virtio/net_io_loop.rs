//! virtio-net I/O loop: a thread that owns the tap fd + a shared RX/TX kick EventFd
//! and shuttles packets between the host tap and the virtio queues.
//!
//! Two events drive it (epoll-based):
//!   * tap fd readable → read up to one frame → `inject_rx_packet()`.
//!   * RX/TX kick EventFd readable → TX processing and blocked RX retry.
//!
//! Linux-only. The transport itself is portable for unit-testability, but
//! the actual data plane needs epoll + raw read/write on the tap fd.

#![cfg(target_os = "linux")]

use crate::virtio::net_transport::VirtioNetMmio;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use vmm_sys_util::eventfd::EventFd;

const MAX_FRAME: usize = 1600;

/// How long the paused loop sleeps between checks of the pause flag.
const PAUSE_POLL: std::time::Duration = std::time::Duration::from_micros(100);
const QUIESCE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Handle returned by [`spawn_net_io_loop`]. Dropping it stops the thread.
pub struct NetIoLoop {
    stop: Arc<AtomicBool>,
    pause_req: Arc<AtomicBool>,
    pause_ack: Arc<AtomicBool>,
    /// Set while a worker started held may not touch its queue, disk or
    /// TAP. A live migration's destination holds them until its vCPUs run:
    /// before that the VM may still go back to the source.
    hold: Arc<AtomicBool>,
    wake_evt: EventFd,
    handle: Option<JoinHandle<()>>,
    startup: Option<super::worker_startup::PendingStartup>,
    /// Caller may inspect packet counts via the device after stop.
    pub device: Arc<VirtioNetMmio>,
}

impl NetIoLoop {
    /// Wait for a worker from [`start_net_io_loop`] to report that its
    /// sandbox is installed. Required before the guest runs.
    pub fn wait_ready(&mut self) -> io::Result<()> {
        match self.startup.take() {
            Some(startup) => startup.wait(&mut self.handle),
            None => Ok(()),
        }
    }
}

struct WorkerControl {
    stop: Arc<AtomicBool>,
    pause_req: Arc<AtomicBool>,
    pause_ack: Arc<AtomicBool>,
    hold: Arc<AtomicBool>,
    ready_tx: std::sync::mpsc::SyncSender<io::Result<()>>,
}

impl NetIoLoop {
    /// Let a worker from [`start_net_io_loop_held`] move packets.
    pub fn release_hold(&self) {
        self.hold.store(false, Ordering::SeqCst);
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Unblock a paused or epoll-waiting loop so it observes stop promptly.
        self.pause_req.store(false, Ordering::SeqCst);
        let _ = self.wake_evt.write(1);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

    /// Pause the I/O thread and wait until it acknowledges: after this
    /// returns, the thread has drained pending TX and RX once, then parked
    /// without touching guest memory until [`Self::resume`]. Callers must
    /// pause every vCPU first so the guest cannot publish another descriptor
    /// after this drain.
    pub fn pause(&self) -> io::Result<()> {
        if self.thread_gone() {
            self.fail_if_unexpected_exit();
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "network I/O worker exited before quiescence",
            ));
        }
        self.pause_req.store(true, Ordering::SeqCst);
        self.wake_evt.write(1)?;
        let deadline = std::time::Instant::now() + QUIESCE_TIMEOUT;
        while !self.pause_ack.load(Ordering::SeqCst) {
            if self.thread_gone() {
                self.fail_if_unexpected_exit();
                self.pause_req.store(false, Ordering::SeqCst);
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "network I/O worker exited during quiescence",
                ));
            }
            if std::time::Instant::now() >= deadline {
                self.pause_req.store(false, Ordering::SeqCst);
                self.device
                    .fail_worker("network I/O worker quiescence timed out");
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "network I/O worker quiescence timed out",
                ));
            }
            std::thread::sleep(PAUSE_POLL);
        }
        Ok(())
    }

    /// Release a pause and wait until the worker has left its parked state.
    /// This acknowledgement prevents a rapid resume/pause cycle from
    /// mistaking the previous pause acknowledgement for the new request.
    pub fn resume(&self) -> io::Result<()> {
        if self.thread_gone() {
            self.fail_if_unexpected_exit();
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "network I/O worker exited before resume",
            ));
        }
        self.pause_req.store(false, Ordering::SeqCst);
        self.wake_evt.write(1)?;
        let deadline = std::time::Instant::now() + QUIESCE_TIMEOUT;
        while self.pause_ack.load(Ordering::SeqCst) {
            if self.thread_gone() {
                self.fail_if_unexpected_exit();
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "network I/O worker exited during resume",
                ));
            }
            if std::time::Instant::now() >= deadline {
                self.device
                    .fail_worker("network I/O worker resume acknowledgement timed out");
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "network I/O worker resume acknowledgement timed out",
                ));
            }
            std::thread::sleep(PAUSE_POLL);
        }
        Ok(())
    }

    fn thread_gone(&self) -> bool {
        self.handle.as_ref().is_none_or(|h| h.is_finished())
    }

    fn fail_if_unexpected_exit(&self) {
        if !self.stop.load(Ordering::SeqCst) {
            self.device
                .fail_worker("network I/O worker is not running during quiescence");
        }
    }
}

impl Drop for NetIoLoop {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Spawn the I/O loop. `tap_fd` must be non-blocking and stay open for the
/// lifetime of the returned handle. `tx_kick_fd` is an EventFd registered
/// with KVM for BOTH RX and TX QUEUE_NOTIFY values, so
/// guest kicks land here instead of trapping into the vCPU.
pub fn spawn_net_io_loop(
    device: Arc<VirtioNetMmio>,
    tap_fd: RawFd,
    tx_kick_fd: RawFd,
) -> io::Result<NetIoLoop> {
    let mut worker = start_net_io_loop(device, tap_fd, tx_kick_fd)?;
    worker.wait_ready()?;
    Ok(worker)
}

/// [`spawn_net_io_loop`] without waiting for the worker's startup report;
/// call [`NetIoLoop::wait_ready`] before the guest runs.
pub fn start_net_io_loop(
    device: Arc<VirtioNetMmio>,
    tap_fd: RawFd,
    tx_kick_fd: RawFd,
) -> io::Result<NetIoLoop> {
    start(device, tap_fd, tx_kick_fd, false)
}

/// [`start_net_io_loop`] for a worker that installs its sandbox and reports
/// ready, then neither reads the TAP nor sends queued frames until
/// [`NetIoLoop::release_hold`]: frames waiting in a shared TAP stay there for
/// whichever side ends up running the VM.
pub fn start_net_io_loop_held(
    device: Arc<VirtioNetMmio>,
    tap_fd: RawFd,
    tx_kick_fd: RawFd,
) -> io::Result<NetIoLoop> {
    start(device, tap_fd, tx_kick_fd, true)
}

fn start(
    device: Arc<VirtioNetMmio>,
    tap_fd: RawFd,
    tx_kick_fd: RawFd,
    held: bool,
) -> io::Result<NetIoLoop> {
    let stop = Arc::new(AtomicBool::new(false));
    let hold = Arc::new(AtomicBool::new(held));
    let hold_t = hold.clone();
    let pause_req = Arc::new(AtomicBool::new(false));
    let pause_ack = Arc::new(AtomicBool::new(false));
    let wake_evt = EventFd::new(libc::EFD_NONBLOCK)?;
    let stop_t = stop.clone();
    let pause_req_t = pause_req.clone();
    let pause_ack_t = pause_ack.clone();
    let wake_fd = wake_evt.as_raw_fd();
    let device_t = device.clone();
    let health_device = device.clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);

    let handle = std::thread::Builder::new()
        .name("virtio-net-io".into())
        .spawn(move || {
            let stop_health = Arc::clone(&stop_t);
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run(
                    WorkerControl {
                        stop: stop_t,
                        pause_req: pause_req_t,
                        pause_ack: pause_ack_t,
                        hold: hold_t,
                        ready_tx,
                    },
                    device_t,
                    tap_fd,
                    tx_kick_fd,
                    wake_fd,
                );
            }));
            if !stop_health.load(Ordering::SeqCst) {
                let context = if outcome.is_err() {
                    "network I/O worker panicked"
                } else {
                    "network I/O worker exited unexpectedly"
                };
                health_device.fail_worker(context);
            }
        })?;

    Ok(NetIoLoop {
        stop,
        pause_req,
        pause_ack,
        hold,
        wake_evt,
        handle: Some(handle),
        startup: Some(super::worker_startup::PendingStartup::new(
            ready_rx,
            "network I/O worker",
        )),
        device,
    })
}

fn run(
    control: WorkerControl,
    device: Arc<VirtioNetMmio>,
    tap_fd: RawFd,
    tx_kick_fd: RawFd,
    wake_fd: RawFd,
) {
    let WorkerControl {
        stop,
        pause_req,
        pause_ack,
        hold,
        ready_tx,
    } = control;
    // SAFETY: epoll_create1 has no pointer arguments; flags are a valid libc
    // constant, and errors are handled from the returned fd.
    let ep = match unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) } {
        fd if fd >= 0 => fd,
        _ => {
            let error = io::Error::last_os_error();
            let _ = ready_tx.send(Err(io::Error::new(
                error.kind(),
                format!("create network worker epoll: {error}"),
            )));
            return;
        }
    };

    let add = |fd: RawFd, tag: u64| -> io::Result<()> {
        let mut ev = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: tag,
        };
        // SAFETY: `ev` points to a live epoll_event for the duration of the
        // syscall; invalid fds are reported by epoll_ctl and handled.
        let rc = unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, fd, &mut ev) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    };
    if let Err(e) = add(tap_fd, 1) {
        let _ = ready_tx.send(Err(io::Error::new(
            e.kind(),
            format!("register network tap with epoll: {e}"),
        )));
        // SAFETY: `ep` is the fd returned by epoll_create1 above and is owned
        // by this function on this error path.
        unsafe { libc::close(ep) };
        return;
    }
    if let Err(e) = add(tx_kick_fd, 2) {
        let _ = ready_tx.send(Err(io::Error::new(
            e.kind(),
            format!("register network queue kick with epoll: {e}"),
        )));
        // SAFETY: `ep` is the fd returned by epoll_create1 above and is owned
        // by this function on this error path.
        unsafe { libc::close(ep) };
        return;
    }
    if let Err(e) = add(wake_fd, 3) {
        let _ = ready_tx.send(Err(io::Error::new(
            e.kind(),
            format!("register network worker wake with epoll: {e}"),
        )));
        // SAFETY: `ep` is the fd returned by epoll_create1 above and is owned
        // by this function on this error path.
        unsafe { libc::close(ep) };
        return;
    }

    if let Err(e) = vmm_jailer::seccomp::SeccompProfile::device().install() {
        let _ = ready_tx.send(Err(io::Error::other(format!(
            "install network worker sandbox: {e}"
        ))));
        // SAFETY: `ep` is the fd returned by epoll_create1 above and is owned
        // by this function on this error path.
        unsafe { libc::close(ep) };
        return;
    }
    if ready_tx.send(Ok(())).is_err() {
        // SAFETY: `ep` is owned by this worker and no longer needed when its
        // creator disappeared before accepting startup readiness.
        unsafe { libc::close(ep) };
        return;
    }
    while hold.load(Ordering::SeqCst) && !stop.load(Ordering::SeqCst) {
        std::thread::sleep(PAUSE_POLL);
    }

    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 4];
    // A tap with a virtio-net header delivers header + up to 64 KiB (TSO).
    let mut buf = vec![
        0u8;
        if device.vnet_hdr() {
            super::net_transport::MAX_GSO_FRAME_BYTES
        } else {
            MAX_FRAME
        }
    ];

    // A frame read from the tap that found no guest buffer (copying path).
    let mut pending: Option<usize> = None;
    let mut rx_blocked = false;
    // The TAP was deleted while the VM runs. It never comes back on this fd,
    // so there is nothing to receive from it again.
    let mut tap_gone = false;

    'run: while !stop.load(Ordering::Relaxed) {
        // Pause request: acknowledge and park. While parked this thread
        // performs no guest-memory writes — the live snapshot's final stop
        // relies on that to keep the memory image and device state coherent.
        if pause_req.load(Ordering::SeqCst) {
            // ioeventfd counters are not part of the snapshot. Process TX even
            // if the counter is empty so a published descriptor cannot be
            // restored without the kick that made it visible. Drain TAP RX
            // while the vCPUs are stopped, then park before capture.
            // A frame this drain retains must be retried on the next queue
            // kick exactly as one retained outside a pause.
            if !drain_kick(tx_kick_fd, &device)
                || !tap_gone
                    && !service_rx(ep, tap_fd, &device, &mut buf, &mut pending, &mut rx_blocked)
            {
                break;
            }
            pause_ack.store(true, Ordering::SeqCst);
            while pause_req.load(Ordering::SeqCst) && !stop.load(Ordering::Relaxed) {
                std::thread::sleep(PAUSE_POLL);
            }
            pause_ack.store(false, Ordering::SeqCst);
            continue;
        }

        // 100 ms timeout so we can observe the stop flag promptly.
        // SAFETY: `events` is a valid writable array, and the maxevents value
        // matches its length. Errors are handled from the return value.
        let n = unsafe { libc::epoll_wait(ep, events.as_mut_ptr(), events.len() as i32, 100) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            log::error!("net_io_loop: epoll_wait: {err}");
            break;
        }
        apply_offloads(tap_fd, &device);
        let mut tap_ready = false;
        for ev in &events[..n as usize] {
            match ev.u64 {
                1 if ev.events & libc::EPOLLERR as u32 != 0 && tap_is_gone(tap_fd) => {
                    // epoll reports the error on every call until the fd is
                    // removed. The worker stays for the queues, pause and stop.
                    if let Err(error) = unwatch_tap(ep, tap_fd) {
                        log::error!("net_io_loop: stop watching deleted tap: {error}");
                        break 'run;
                    }
                    log::warn!("net_io_loop: the tap was deleted; the VM has no network");
                    tap_gone = true;
                }
                1 => tap_ready = true,
                2 if !drain_kick(tx_kick_fd, &device) => break 'run,
                3 => drain_wake(wake_fd),
                _ => {}
            }
        }
        // While blocked, retry on every wake-up (a queue kick after the guest
        // posts buffers, or the timeout as a backstop).
        if !tap_gone
            && (tap_ready || rx_blocked)
            && !service_rx(ep, tap_fd, &device, &mut buf, &mut pending, &mut rx_blocked)
        {
            break;
        }
    }

    // SAFETY: `ep` is the epoll fd owned by this function and is no longer used.
    unsafe { libc::close(ep) };
}

/// What [`drain_tap`] left behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rx {
    /// The tap is empty.
    Drained,
    /// The guest has no free receive buffer. Frames stay queued in the tap
    /// (or in `pending`) until it posts one and kicks the queue: dropping
    /// them instead makes TCP stall in retransmits, and with TSO the guest
    /// posts few, large buffers that run out often.
    Blocked,
    Failed,
}

/// [`drain_tap`], then keep the loop's blocked state in step with what it
/// left: while a frame waits for a guest buffer (`rx_blocked`) the tap is not
/// watched and every wake-up retries. Every drain goes through here, so a
/// frame retained while pausing is retried like any other. Returns false when
/// the worker must exit.
fn service_rx(
    ep: RawFd,
    tap_fd: RawFd,
    device: &Arc<VirtioNetMmio>,
    buf: &mut [u8],
    pending: &mut Option<usize>,
    rx_blocked: &mut bool,
) -> bool {
    match drain_tap(tap_fd, device, buf, pending) {
        Rx::Failed => return false,
        Rx::Blocked if !*rx_blocked => {
            if let Err(error) = watch_tap(ep, tap_fd, false) {
                log::error!("net_io_loop: stop watching tap: {error}");
                return false;
            }
            *rx_blocked = true;
        }
        Rx::Drained if *rx_blocked => {
            if let Err(error) = watch_tap(ep, tap_fd, true) {
                log::error!("net_io_loop: watch tap: {error}");
                return false;
            }
            *rx_blocked = false;
        }
        _ => {}
    }
    true
}

/// Move frames from the tap (non-blocking) into the guest's receive queue
/// until the tap is empty or the guest has no free buffer. A frame read by
/// the copying path that found no buffer is kept in `pending` (its length in
/// `buf`) and delivered first next time.
fn drain_tap(
    tap_fd: RawFd,
    device: &Arc<VirtioNetMmio>,
    buf: &mut [u8],
    pending: &mut Option<usize>,
) -> Rx {
    apply_offloads(tap_fd, device);
    // Interrupt the guest once per batch (at most RX_BATCH frames, so a
    // steady stream still interrupts promptly).
    const RX_BATCH: usize = 64;
    let signal = || match device.signal_rx() {
        Ok(()) => true,
        Err(error) => {
            log::error!("net_io_loop: RX interrupt failed: {error}");
            false
        }
    };
    let deliver = |frame: &[u8]| {
        if device.vnet_hdr() {
            device.inject_rx_vnet_frame(frame)
        } else {
            device.inject_rx_packet_quiet(frame)
        }
    };
    let mut unsignalled = 0usize;
    if let Some(len) = *pending {
        match deliver(&buf[..len]) {
            Ok(true) => {
                *pending = None;
                unsignalled += 1;
            }
            Ok(false) => return Rx::Blocked,
            Err(error) => {
                log::error!("net_io_loop: device failed during RX: {error}");
                return Rx::Failed;
            }
        }
    }
    // With a virtio-net header the kernel writes frames straight into the
    // guest's buffers, reading nothing when there is no buffer.
    loop {
        match device.rx_from_vnet_tap(tap_fd, RX_BATCH) {
            Ok(Some((delivered, tap_empty))) => {
                if (delivered > 0 || unsignalled > 0) && !signal() {
                    return Rx::Failed;
                }
                unsignalled = 0;
                if tap_empty {
                    return Rx::Drained;
                }
                if delivered < RX_BATCH {
                    // Out of guest buffers: blocked only if more is waiting.
                    return if tap_readable(tap_fd) {
                        Rx::Blocked
                    } else {
                        Rx::Drained
                    };
                }
            }
            Ok(None) => break,
            Err(error) => {
                log::error!("net_io_loop: device failed during RX: {error}");
                return Rx::Failed;
            }
        }
    }
    let state = loop {
        // SAFETY: `buf` is a valid writable slice for `buf.len()` bytes; invalid
        // or non-ready fds are reported by read and handled below.
        let rc = unsafe { libc::read(tap_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if !matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                log::warn!("net_io_loop: tap read: {err}");
            }
            break Rx::Drained;
        }
        if rc == 0 {
            break Rx::Drained;
        }
        // inject_rx returns false both for missing descriptors and a frame
        // that can never fit the transport limit. Only the former may park
        // RX: otherwise one oversized frame permanently blocks later packets.
        if !device.vnet_hdr()
            && rc as usize
                > super::net_transport::MAX_FRAME_BYTES - super::net_transport::VIRTIO_NET_HDR_LEN
        {
            continue;
        }
        match deliver(&buf[..rc as usize]) {
            Ok(true) => {
                unsignalled += 1;
                if unsignalled == RX_BATCH {
                    unsignalled = 0;
                    if !signal() {
                        return Rx::Failed;
                    }
                }
            }
            Ok(false) => {
                *pending = Some(rc as usize);
                break Rx::Blocked;
            }
            Err(error) => {
                log::error!("net_io_loop: device failed during RX: {error}");
                return Rx::Failed;
            }
        }
    };
    if unsignalled > 0 && !signal() {
        return Rx::Failed;
    }
    state
}

fn tap_readable(tap_fd: RawFd) -> bool {
    let mut fd = libc::pollfd {
        fd: tap_fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `fd` is valid for the call; a zero timeout never blocks.
    unsafe { libc::poll(&mut fd, 1, 0) > 0 && fd.revents & libc::POLLIN != 0 }
}

/// Whether the interface behind the fd was deleted, which is final. An empty
/// read takes no frame; the kernel answers EBADFD once the fd has no tap.
fn tap_is_gone(tap_fd: RawFd) -> bool {
    let mut empty = [0u8; 0];
    // SAFETY: a zero-length read writes nothing.
    let rc = unsafe { libc::read(tap_fd, empty.as_mut_ptr() as *mut libc::c_void, 0) };
    rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EBADFD)
}

/// Remove the tap from epoll. Without this its error is reported even when no
/// events are asked for.
fn unwatch_tap(ep: RawFd, tap_fd: RawFd) -> io::Result<()> {
    // SAFETY: EPOLL_CTL_DEL ignores the event pointer; errors are returned.
    if unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_DEL, tap_fd, std::ptr::null_mut()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Watch the tap for input, or stop while the guest has no free buffer.
fn watch_tap(ep: RawFd, tap_fd: RawFd, watch: bool) -> io::Result<()> {
    let mut ev = libc::epoll_event {
        events: if watch { libc::EPOLLIN as u32 } else { 0 },
        u64: 1,
    };
    // SAFETY: `ev` is valid for the call; `tap_fd` is registered with `ep`.
    if unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_MOD, tap_fd, &mut ev) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Give the tap the offloads the guest negotiated (or none after a reset).
/// Until then the tap sends plain frames, which every guest accepts.
fn apply_offloads(tap_fd: RawFd, device: &Arc<VirtioNetMmio>) {
    let Some(flags) = device.take_offload_request() else {
        return;
    };
    // SAFETY: TUNSETOFFLOAD takes its flags by value and only changes the
    // offloads of the tap behind `tap_fd`; seccomp allows exactly this ioctl.
    let rc = unsafe {
        libc::ioctl(
            tap_fd,
            vmm_jailer::seccomp::TUNSETOFFLOAD as _,
            flags as libc::c_ulong,
        )
    };
    if rc < 0 {
        log::warn!(
            "net_io_loop: TUNSETOFFLOAD {flags:#x}: {}",
            io::Error::last_os_error()
        );
    } else {
        log::debug!("net_io_loop: tap offloads set to {flags:#x}");
    }
}

/// Consume the TX kick EventFd counter and process whatever the guest
/// queued. Multiple notifications collapse into one — that's fine.
fn drain_kick(tx_kick_fd: RawFd, device: &Arc<VirtioNetMmio>) -> bool {
    let mut counter = [0u8; 8];
    // SAFETY: `counter` is a valid writable 8-byte eventfd counter buffer;
    // invalid or empty fds are reported by read and handled below.
    let rc = unsafe {
        libc::read(
            tx_kick_fd,
            counter.as_mut_ptr() as *mut libc::c_void,
            counter.len(),
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if !matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ) {
            log::warn!("net_io_loop: tx_kick read: {err}");
        }
    }
    match device.process_tx_pass() {
        Ok(more) => {
            if more {
                // The pass stopped at its one-ring bound with chains still
                // published, which the guest will not kick for under
                // EVENT_IDX. Re-arm our own kick so TX runs again after
                // the loop has looked at pause, stop and RX.
                let one = 1u64.to_ne_bytes();
                // SAFETY: writes 8 bytes from a valid buffer to an eventfd;
                // failure is reported by the return value.
                let rc = unsafe {
                    libc::write(tx_kick_fd, one.as_ptr() as *const libc::c_void, one.len())
                };
                if rc < 0 {
                    log::warn!(
                        "net_io_loop: re-arming TX kick: {}",
                        io::Error::last_os_error()
                    );
                }
            }
            true
        }
        Err(error) => {
            log::error!("net_io_loop: device failed during TX: {error}");
            false
        }
    }
}

/// Consume the wake EventFd counter. The wake exists only to interrupt
/// `epoll_wait` for pause/stop requests; the payload is meaningless.
fn drain_wake(wake_fd: RawFd) {
    let mut counter = [0u8; 8];
    // SAFETY: `counter` is a valid writable 8-byte eventfd counter buffer;
    // read reports invalid fds via its return value.
    let n = unsafe {
        libc::read(
            wake_fd,
            counter.as_mut_ptr() as *mut libc::c_void,
            counter.len(),
        )
    };
    if n < 0 {
        let err = std::io::Error::last_os_error();
        // EAGAIN just means the counter was already drained (nonblocking fd).
        if err.raw_os_error() != Some(libc::EAGAIN) {
            log::warn!("net io loop: wake eventfd drain failed: {err}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::MmioDevice;
    use crate::virtio::regs::reg;
    use crate::virtio::vqueue::{desc_flags, AvailRing, Descriptor};
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    /// A device with an RX queue of 16 entries and none posted yet, and a
    /// datagram socketpair standing in for its tap.
    fn rx_device(vnet_hdr: bool) -> (Arc<VirtioNetMmio>, Arc<GuestMemoryMmap>, RawFd, RawFd) {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for both descriptors.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        let mem =
            Arc::new(GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 4 * 1024 * 1024)]).unwrap());
        let device = Arc::new(VirtioNetMmio::new(7, [0x02, 0, 0, 0, 0, 1]));
        device.set_guest_memory(mem.clone());
        device.set_tap_fd(fds[1], vnet_hdr);
        let irq = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK).unwrap();
        device.set_irq_evt(irq);
        mem.write_obj(AvailRing { flags: 0, idx: 0 }, GuestAddress(0x20_1000))
            .unwrap();
        for (reg_addr, value) in [
            (reg::QUEUE_SEL, 0),
            (reg::QUEUE_NUM, 16),
            (reg::QUEUE_DESC_LOW, 0x20_0000),
            (reg::QUEUE_DRIVER_LOW, 0x20_1000),
            (reg::QUEUE_DEVICE_LOW, 0x20_2000),
            (reg::QUEUE_READY, 1),
        ] {
            device.mmio_write(reg_addr, value, 4).unwrap();
        }
        (device, mem, fds[1], fds[0])
    }

    /// Post receive buffer `n` (one 4 KiB descriptor) and publish it.
    fn post_rx_buffer(mem: &GuestMemoryMmap, n: u16) {
        mem.write_obj(
            Descriptor {
                addr: 0x30_0000 + n as u64 * 0x1000,
                len: 4096,
                flags: desc_flags::WRITE,
                next: 0,
            },
            GuestAddress(0x20_0000 + n as u64 * 16),
        )
        .unwrap();
        mem.write_obj(n, GuestAddress(0x20_1000 + 4 + n as u64 * 2))
            .unwrap();
        mem.write_obj(
            AvailRing {
                flags: 0,
                idx: n + 1,
            },
            GuestAddress(0x20_1000),
        )
        .unwrap();
    }

    fn queued_bytes(fd: RawFd) -> isize {
        let mut probe = [0u8; 2048];
        // SAFETY: `probe` is writable for its length; MSG_PEEK leaves the
        // datagram queued.
        unsafe {
            libc::recv(
                fd,
                probe.as_mut_ptr() as *mut libc::c_void,
                probe.len(),
                libc::MSG_PEEK,
            )
        }
    }

    #[test]
    fn rx_waits_for_a_guest_buffer_instead_of_dropping() {
        for vnet_hdr in [true, false] {
            let (device, mem, tap, peer) = rx_device(vnet_hdr);
            let mut frame = vec![0u8; if vnet_hdr { 12 } else { 0 }];
            frame.extend_from_slice(&[0x42u8; 300]);
            // SAFETY: `frame` is readable for its length.
            unsafe { libc::write(peer, frame.as_ptr() as *const libc::c_void, frame.len()) };
            let mut buf = vec![0u8; super::super::net_transport::MAX_GSO_FRAME_BYTES];
            let mut pending = None;

            // No buffer: the frame is not lost (still queued, or held).
            assert_eq!(drain_tap(tap, &device, &mut buf, &mut pending), Rx::Blocked);
            if vnet_hdr {
                assert_eq!(queued_bytes(tap), frame.len() as isize, "left in the tap");
            } else {
                assert_eq!(pending, Some(frame.len()), "held for the next buffer");
            }
            assert_eq!(device.rx_packets.load(Ordering::Relaxed), 0);

            // The guest posts a buffer: the same frame is delivered.
            post_rx_buffer(&mem, 0);
            assert_eq!(drain_tap(tap, &device, &mut buf, &mut pending), Rx::Drained);
            assert_eq!(device.rx_packets.load(Ordering::Relaxed), 1);
            assert_eq!(pending, None);
            let used_idx: u16 = mem.read_obj(GuestAddress(0x20_2000 + 2)).unwrap();
            assert_eq!(used_idx, 1);
            let mut landed = [0u8; 300];
            mem.read_slice(&mut landed, GuestAddress(0x30_0000 + 12))
                .unwrap();
            assert!(landed.iter().all(|b| *b == 0x42));
            for fd in [tap, peer] {
                // SAFETY: both descriptors came from socketpair above.
                unsafe { libc::close(fd) };
            }
        }
    }

    #[test]
    fn oversized_plain_frame_does_not_park_or_hide_next_frame() {
        for oversized in [1589, 1600, 2000] {
            let (device, mem, tap, peer) = rx_device(false);
            let send = |frame: &[u8]| {
                // SAFETY: frame is valid for its full length; peer is owned here.
                assert_eq!(
                    unsafe { libc::write(peer, frame.as_ptr().cast(), frame.len()) },
                    frame.len() as isize
                );
            };
            send(&vec![0x33; oversized]);
            send(&vec![0x42; 1588]);
            // Match the actual plain-TAP read buffer, including truncation of
            // datagrams larger than that buffer. No guest buffers yet.
            let mut buf = vec![0; MAX_FRAME];
            let mut pending = None;
            assert_eq!(drain_tap(tap, &device, &mut buf, &mut pending), Rx::Blocked);
            assert_eq!(pending, Some(1588), "only valid frame may be retained");
            post_rx_buffer(&mem, 0);
            assert_eq!(drain_tap(tap, &device, &mut buf, &mut pending), Rx::Drained);
            assert_eq!(pending, None);
            assert_eq!(device.rx_packets.load(Ordering::Relaxed), 1);
            let mut payload = vec![0; 1588];
            mem.read_slice(&mut payload, GuestAddress(0x30_0000 + 12))
                .unwrap();
            assert!(payload.iter().all(|byte| *byte == 0x42));
            for fd in [tap, peer] {
                // SAFETY: both socketpair descriptors are owned by this test.
                unsafe { libc::close(fd) };
            }
        }
    }

    /// A migration destination's worker must leave a frame waiting in the
    /// shared TAP until the VM is known to run there.
    #[test]
    fn a_held_worker_leaves_tap_frames_unread_until_released() {
        let (device, mem, tap, peer) = rx_device(false);
        post_rx_buffer(&mem, 0);
        let frame = [0x5A; 300];
        // SAFETY: frame is valid and peer is owned by this test.
        assert_eq!(
            unsafe { libc::write(peer, frame.as_ptr().cast(), frame.len()) },
            300
        );
        let kick = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let mut worker = start_net_io_loop_held(device.clone(), tap, kick.as_raw_fd()).unwrap();
        worker.wait_ready().unwrap();
        kick.write(1).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert_eq!(device.rx_packets.load(Ordering::Relaxed), 0);
        let mut peek = [0u8; 400];
        // SAFETY: peek is a valid buffer; MSG_PEEK leaves the frame queued.
        let queued = unsafe {
            libc::recv(
                tap,
                peek.as_mut_ptr().cast(),
                peek.len(),
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        assert_eq!(queued, 300, "a held worker must not take the frame");

        worker.release_hold();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while device.rx_packets.load(Ordering::Relaxed) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "released worker never delivered"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        worker.stop();
        for fd in [tap, peer] {
            // SAFETY: both descriptors are owned by this test.
            unsafe { libc::close(fd) };
        }
    }

    /// A tap that was deleted reports an error on every epoll call. The worker
    /// must not loop on it, and must still serve the queues, pause and stop.
    #[test]
    fn a_deleted_tap_does_not_spin_the_worker_or_stop_it() {
        use std::os::unix::fs::OpenOptionsExt;
        // A tun fd without an interface is in the state a deleted tap leaves.
        let tun = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun");
        let tun = match tun {
            Ok(tun) => tun,
            Err(error) => {
                eprintln!("skipped: /dev/net/tun: {error}");
                return;
            }
        };
        assert!(tap_is_gone(tun.as_raw_fd()));
        for vnet_hdr in [true, false] {
            let (device, mem, tap, peer) = rx_device(vnet_hdr);
            assert!(!tap_is_gone(tap));
            post_rx_buffer(&mem, 0);
            device.set_tap_fd(tun.as_raw_fd(), vnet_hdr);
            let kick = EventFd::new(libc::EFD_NONBLOCK).unwrap();
            let mut worker =
                spawn_net_io_loop(device.clone(), tun.as_raw_fd(), kick.as_raw_fd()).unwrap();
            let pthread =
                std::os::unix::thread::JoinHandleExt::as_pthread_t(worker.handle.as_ref().unwrap());
            let cpu_time = || {
                let mut clock = 0;
                let mut time = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                };
                // SAFETY: the worker is joined only by `stop` below, and both
                // out-pointers are valid.
                unsafe {
                    assert_eq!(libc::pthread_getcpuclockid(pthread, &mut clock), 0);
                    assert_eq!(libc::clock_gettime(clock, &mut time), 0);
                }
                std::time::Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
            };
            let before = cpu_time();
            std::thread::sleep(std::time::Duration::from_millis(500));
            let used = cpu_time() - before;
            assert!(
                used < std::time::Duration::from_millis(100),
                "the worker used {used:?} of 500 ms"
            );
            for _ in 0..2 {
                worker.pause().unwrap();
                worker.resume().unwrap();
            }
            kick.write(1).unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while tap_readable(kick.as_raw_fd()) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the queue kick was not served"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(!device.is_failed());
            worker.stop();
            assert!(!device.is_failed());
            for fd in [tap, peer] {
                // SAFETY: both descriptors are owned by this test.
                unsafe { libc::close(fd) };
            }
        }
    }

    /// A held worker still stops.
    #[test]
    fn a_held_worker_stops_without_being_released() {
        let (device, _mem, tap, peer) = rx_device(false);
        let kick = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let mut worker = start_net_io_loop_held(device, tap, kick.as_raw_fd()).unwrap();
        worker.wait_ready().unwrap();
        let started = std::time::Instant::now();
        worker.stop();
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        for fd in [tap, peer] {
            // SAFETY: both descriptors are owned by this test.
            unsafe { libc::close(fd) };
        }
    }

    #[test]
    fn every_drain_tracks_whether_a_frame_waits_for_a_guest_buffer() {
        let (device, mem, tap, peer) = rx_device(false);
        // SAFETY: epoll_create1 takes no pointers; the result is checked.
        let ep = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(ep >= 0);
        let mut ev = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: 1,
        };
        // SAFETY: `ev` is live for the call and both descriptors are open.
        assert_eq!(
            unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, tap, &mut ev) },
            0
        );
        let send = |byte: u8| {
            let frame = [byte; 300];
            // SAFETY: frame is valid and peer is owned by this test.
            assert_eq!(
                unsafe { libc::write(peer, frame.as_ptr().cast(), frame.len()) },
                300
            );
        };
        let tap_watched = || {
            let mut events = [libc::epoll_event { events: 0, u64: 0 }; 1];
            // SAFETY: `events` is a valid writable array of length 1.
            unsafe { libc::epoll_wait(ep, events.as_mut_ptr(), 1, 0) == 1 }
        };
        let mut buf = vec![0; MAX_FRAME];
        let mut pending = None;
        let mut rx_blocked = false;

        // No guest buffer: the frame is retained and the tap is no longer
        // watched, whichever branch of the loop performed the drain.
        send(0x41);
        assert!(service_rx(
            ep,
            tap,
            &device,
            &mut buf,
            &mut pending,
            &mut rx_blocked
        ));
        assert!(rx_blocked);
        assert_eq!(pending, Some(300));
        send(0x42);
        assert!(!tap_watched(), "a blocked worker must not spin on the tap");

        // Buffers posted: the retry delivers both frames and watches again.
        post_rx_buffer(&mem, 0);
        post_rx_buffer(&mem, 1);
        assert!(service_rx(
            ep,
            tap,
            &device,
            &mut buf,
            &mut pending,
            &mut rx_blocked
        ));
        assert!(!rx_blocked);
        assert_eq!(pending, None);
        assert_eq!(device.rx_packets.load(Ordering::Relaxed), 2);
        send(0x43);
        assert!(tap_watched(), "a drained worker must watch the tap again");
        for fd in [ep, tap, peer] {
            // SAFETY: all three descriptors are owned by this test.
            unsafe { libc::close(fd) };
        }
    }

    #[test]
    fn rx_queue_kick_wakes_blocked_worker_without_tx_traffic() {
        let (device, mem, tap, peer) = rx_device(false);
        let kick = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let mut worker = spawn_net_io_loop(device.clone(), tap, kick.as_raw_fd()).unwrap();
        let frame = [0x42u8; 300];
        // SAFETY: frame is valid and peer is owned by this test.
        assert_eq!(
            unsafe { libc::write(peer, frame.as_ptr().cast(), frame.len()) },
            300
        );
        // Quiescence synchronizes with the worker: it has read and retained
        // the frame without a descriptor. This avoids a timing-only test.
        worker.pause().unwrap();
        assert_eq!(device.rx_packets.load(Ordering::Relaxed), 0);
        post_rx_buffer(&mem, 0);
        worker.resume().unwrap();
        // Both queue notifications use this exact shared eventfd in KVM.
        // No TX descriptor is ever published by this test.
        kick.write(1).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(80);
        while device.rx_packets.load(Ordering::Relaxed) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "RX waited for timeout instead of kick"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        worker.stop();
        for fd in [tap, peer] {
            // SAFETY: worker has stopped before its borrowed descriptors close.
            unsafe { libc::close(fd) };
        }
    }

    #[test]
    fn startup_rejects_an_invalid_tap_before_returning_success() {
        let device = Arc::new(VirtioNetMmio::new(7, [0x02, 0, 0, 0, 0, 1]));
        let tx_kick = EventFd::new(libc::EFD_NONBLOCK).expect("tx kick");
        let error = match spawn_net_io_loop(device, -1, tx_kick.as_raw_fd()) {
            Ok(mut worker) => {
                worker.stop();
                panic!("invalid tap unexpectedly started a network worker")
            }
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("network tap"),
            "unexpected startup error: {error}"
        );
    }

    /// Stand up an io_loop with a Unix socketpair impersonating a tap, an
    /// EventFd for TX kicks, and a real virtio-net transport. Verify:
    ///   1. TX path: guest queues a frame, we kick, the loop drains and
    ///      writes to the "tap" fd; we read it back on the peer side.
    ///   2. RX path: we write a frame to the peer side; the loop reads it
    ///      and injects into the guest RX queue.
    #[test]
    fn tx_and_rx_through_socketpair() {
        // socketpair as a tap stand-in.
        let mut fds = [0i32; 2];
        // SAFETY: `fds` points to two valid i32 slots for socketpair to fill;
        // arguments are valid AF_UNIX datagram socket constants.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0, "socketpair failed");
        let host_fd = fds[0];
        let dev_fd = fds[1];

        // Device + memory.
        let mem =
            Arc::new(GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 4 * 1024 * 1024)]).unwrap());
        let device = Arc::new(VirtioNetMmio::new(7, [0x02, 0, 0, 0, 0, 1]));
        device.set_guest_memory(mem.clone());
        device.set_tap_fd(dev_fd, false);

        let irq_evt = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK).expect("irq evt");
        device.set_irq_evt(irq_evt.try_clone().unwrap());

        let tx_kick = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK).expect("tx kick");
        let tx_kick_fd = tx_kick.as_raw_fd();

        // --- Set up TX queue (idx 1) ---
        const TX_DESC: u64 = 0x10_0000;
        const TX_AVAIL: u64 = 0x10_1000;
        const TX_USED: u64 = 0x10_2000;
        const TX_BUF: u64 = 0x10_3000;
        // virtio_net_hdr (10 bytes zero) + payload "HELLO".
        let payload = b"HELLO";
        let mut packet = vec![0u8; super::super::net_transport::VIRTIO_NET_HDR_LEN];
        packet.extend_from_slice(payload);
        mem.write_slice(&packet, GuestAddress(TX_BUF)).unwrap();
        mem.write_obj(
            Descriptor {
                addr: TX_BUF,
                len: packet.len() as u32,
                flags: 0,
                next: 0,
            },
            GuestAddress(TX_DESC),
        )
        .unwrap();
        mem.write_obj(AvailRing { flags: 0, idx: 1 }, GuestAddress(TX_AVAIL))
            .unwrap();
        mem.write_obj(0u16, GuestAddress(TX_AVAIL + 4)).unwrap();

        device.mmio_write(reg::QUEUE_SEL, 1, 4).unwrap();
        device.mmio_write(reg::QUEUE_NUM, 16, 4).unwrap();
        device
            .mmio_write(reg::QUEUE_DESC_LOW, TX_DESC as u32 as u64, 4)
            .unwrap();
        device
            .mmio_write(reg::QUEUE_DESC_HIGH, TX_DESC >> 32, 4)
            .unwrap();
        device
            .mmio_write(reg::QUEUE_DRIVER_LOW, TX_AVAIL as u32 as u64, 4)
            .unwrap();
        device
            .mmio_write(reg::QUEUE_DRIVER_HIGH, TX_AVAIL >> 32, 4)
            .unwrap();
        device
            .mmio_write(reg::QUEUE_DEVICE_LOW, TX_USED as u32 as u64, 4)
            .unwrap();
        device
            .mmio_write(reg::QUEUE_DEVICE_HIGH, TX_USED >> 32, 4)
            .unwrap();
        device.mmio_write(reg::QUEUE_READY, 1, 4).unwrap();

        // --- Set up RX queue (idx 0) ---
        const RX_DESC: u64 = 0x20_0000;
        const RX_AVAIL: u64 = 0x20_1000;
        const RX_USED: u64 = 0x20_2000;
        const RX_BUF: u64 = 0x20_3000;
        mem.write_obj(
            Descriptor {
                addr: RX_BUF,
                len: 2048,
                flags: desc_flags::WRITE,
                next: 0,
            },
            GuestAddress(RX_DESC),
        )
        .unwrap();
        mem.write_obj(AvailRing { flags: 0, idx: 1 }, GuestAddress(RX_AVAIL))
            .unwrap();
        mem.write_obj(0u16, GuestAddress(RX_AVAIL + 4)).unwrap();

        device.mmio_write(reg::QUEUE_SEL, 0, 4).unwrap();
        device.mmio_write(reg::QUEUE_NUM, 16, 4).unwrap();
        device
            .mmio_write(reg::QUEUE_DESC_LOW, RX_DESC as u32 as u64, 4)
            .unwrap();
        device
            .mmio_write(reg::QUEUE_DESC_HIGH, RX_DESC >> 32, 4)
            .unwrap();
        device
            .mmio_write(reg::QUEUE_DRIVER_LOW, RX_AVAIL as u32 as u64, 4)
            .unwrap();
        device
            .mmio_write(reg::QUEUE_DRIVER_HIGH, RX_AVAIL >> 32, 4)
            .unwrap();
        device
            .mmio_write(reg::QUEUE_DEVICE_LOW, RX_USED as u32 as u64, 4)
            .unwrap();
        device
            .mmio_write(reg::QUEUE_DEVICE_HIGH, RX_USED >> 32, 4)
            .unwrap();
        device.mmio_write(reg::QUEUE_READY, 1, 4).unwrap();

        // Start the loop.
        let mut io_loop = spawn_net_io_loop(device.clone(), dev_fd, tx_kick_fd).unwrap();

        // --- TX: kick the TX queue. ---
        tx_kick.write(1).expect("write kick");
        // Read from the host side of the socketpair — the loop should have
        // written the payload (without the net_hdr).
        let mut recv = [0u8; 256];
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let n = loop {
            let recv_ptr = recv.as_mut_ptr() as *mut libc::c_void;
            let recv_len = recv.len();
            // SAFETY: `recv` is a valid writable slice for `recv.len()` bytes;
            // socket readiness/errors are reflected in the return value.
            let rc = unsafe { libc::read(host_fd, recv_ptr, recv_len) };
            if rc > 0 {
                break rc as usize;
            }
            if std::time::Instant::now() > deadline {
                panic!("timed out waiting for TX frame");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert_eq!(&recv[..n], payload);
        assert_eq!(device.tx_packets.load(Ordering::Relaxed), 1);

        // Publish a second descriptor without writing the kick eventfd. A
        // snapshot pause must still drain it: the eventfd counter is host-only
        // state and a restored transport cannot recover a lost notification.
        const TX_BUF_2: u64 = TX_BUF + 0x100;
        let pause_payload = b"PAUSE-DRAIN";
        let mut pause_packet = vec![0u8; super::super::net_transport::VIRTIO_NET_HDR_LEN];
        pause_packet.extend_from_slice(pause_payload);
        mem.write_slice(&pause_packet, GuestAddress(TX_BUF_2))
            .unwrap();
        mem.write_obj(
            Descriptor {
                addr: TX_BUF_2,
                len: pause_packet.len() as u32,
                flags: 0,
                next: 0,
            },
            GuestAddress(TX_DESC + std::mem::size_of::<Descriptor>() as u64),
        )
        .unwrap();
        mem.write_obj(1u16, GuestAddress(TX_AVAIL + 6)).unwrap();
        mem.write_obj(2u16, GuestAddress(TX_AVAIL + 2)).unwrap();
        io_loop.pause().expect("pause network worker");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let n = loop {
            // SAFETY: `recv` remains a valid writable buffer and `host_fd` is
            // the live socketpair endpoint owned by this test.
            let rc =
                unsafe { libc::read(host_fd, recv.as_mut_ptr() as *mut libc::c_void, recv.len()) };
            if rc > 0 {
                break rc as usize;
            }
            if std::time::Instant::now() > deadline {
                panic!("snapshot pause did not drain un-kicked TX descriptor");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert_eq!(&recv[..n], pause_payload);
        assert_eq!(device.tx_packets.load(Ordering::Relaxed), 2);
        io_loop.resume().expect("resume network worker");
        assert!(!io_loop.pause_ack.load(Ordering::SeqCst));
        io_loop.pause().expect("pause network worker again");
        assert!(io_loop.pause_ack.load(Ordering::SeqCst));
        io_loop.resume().expect("resume network worker again");
        assert!(!io_loop.pause_ack.load(Ordering::SeqCst));

        // --- RX: write a frame on the host side; the loop should inject. ---
        let inbound = b"INBOUND-FRAME";
        // SAFETY: `inbound` is a valid readable slice for `inbound.len()` bytes;
        // socket write errors are reflected in the return value.
        let rc = unsafe {
            libc::write(
                host_fd,
                inbound.as_ptr() as *const libc::c_void,
                inbound.len(),
            )
        };
        assert!(rc > 0);

        // Wait for the rx packet to be injected.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while device.rx_packets.load(Ordering::Relaxed) == 0 {
            if std::time::Instant::now() > deadline {
                panic!("timed out waiting for RX inject");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        // Verify the frame landed in the guest RX buffer.
        let mut got = vec![0u8; super::super::net_transport::VIRTIO_NET_HDR_LEN + inbound.len()];
        mem.read_slice(&mut got, GuestAddress(RX_BUF)).unwrap();
        assert_eq!(
            &got[super::super::net_transport::VIRTIO_NET_HDR_LEN..],
            inbound
        );

        // Stop and clean up.
        io_loop.stop();
        // SAFETY: these fds were returned by socketpair in this test and are no
        // longer used after the loop has stopped.
        unsafe {
            libc::close(host_fd);
            libc::close(dev_fd);
        }
    }
}
