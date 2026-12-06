//! Live migration: move a running VM to another VMM process while it runs.
//!
//! The source runs the live snapshot's pre-copy loop with pages going to a
//! socket instead of a file, then hands the VM over at the final stop instead
//! of resuming it. See `docs/LIVE_MIGRATION.md` for the protocol and for why
//! the VM never runs in two places.
//!
//! Downtime is the guest's blackout: from the source pausing its vCPUs to the
//! destination releasing its own. Both are `CLOCK_MONOTONIC` instants, so on
//! one host the source computes it from the destination's answer.
//!
//! Page addresses on the wire are offsets into the packed RAM backing, the
//! same space the dirty log and snapshot files use, on both sides.

#![cfg(all(feature = "kvm", target_arch = "x86_64", target_os = "linux"))]

use crate::error::{Result, VmmError};
use crate::kvm::KvmVm;
use crate::live_snapshot::{
    bandwidth_sample, dirty_rate_sample, finish_final_stop, DirtyReplayGuard, IoQuiesceGuard,
    LiveSnapshotConfig, LiveSnapshotTermination, VcpuPauseGuard, DEFAULT_COPY_BANDWIDTH_BPS,
    PAGE_SIZE, ROUND_IDLE_SLEEP,
};
use crate::snapshot_memory::{read_snapshot_bytes, LazySnapshotReader};
use crate::vcpu_thread::VcpuThread;
use std::io::{BufReader, BufWriter, Read};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};
use vmm_memory_backend::dirty::DirtyBitmap;
use vmm_memory_backend::GuestMemory;
use vmm_migration::negotiation::NegotiationRequest;
use vmm_migration::wire::{CaptureTimes, FrameReader, FrameWriter, Inbound, Outcome, WireError};
use vmm_snapshot::live::{decide, PrecopyParams, RoundDecision};

/// Socket buffers for the page stream, each way.
const STREAM_BUFFER: usize = 4 << 20;
/// Largest run read out of guest memory at once.
const RUN_CHUNK: usize = 2 << 20;

/// How the source runs a migration.
#[derive(Debug, Clone)]
pub struct MigrateOutOptions {
    pub precopy: LiveSnapshotConfig,
    /// How long to wait for the destination to listen.
    pub connect_timeout: Duration,
    /// How long to wait for the destination's answer once the VM state is
    /// sent. Past it the outcome is unknown and the VM stays paused here.
    pub outcome_timeout: Duration,
    /// Refuse to stop the guest when pre-copy ends without converging and
    /// the blackout would last longer than this: the VM keeps running here
    /// and the migration fails. [`DEFAULT_MAX_DOWNTIME`] unless set; `None`
    /// always completes the move.
    pub max_downtime: Option<Duration>,
}

/// The longest blackout a migration accepts unless the caller says otherwise.
pub const DEFAULT_MAX_DOWNTIME: Duration = Duration::from_millis(50);

/// What the blackout costs besides sending the residual pages: capturing the
/// state, and the destination attaching devices, applying the state and
/// starting its vCPUs. An allowance, since the source cannot measure the
/// destination's part before it happens. That part takes a few milliseconds
/// on an idle host and well over ten on one whose CPUs are busy with other
/// work, where its threads wait to be scheduled.
const FINAL_STOP_ALLOWANCE: Duration = Duration::from_millis(20);

/// The blackout a final stop would cause, if it is over `limit` and pre-copy
/// did not converge. A converged pre-copy always proceeds: its residual fits
/// the target by definition.
fn blackout_over_limit(
    termination: LiveSnapshotTermination,
    residual_bytes: u64,
    bandwidth_bps: u64,
    limit: Option<Duration>,
) -> Option<Duration> {
    let limit = limit?;
    if termination == LiveSnapshotTermination::Converged {
        return None;
    }
    let projected = Duration::from_secs_f64(residual_bytes as f64 / bandwidth_bps.max(1) as f64)
        .saturating_add(FINAL_STOP_ALLOWANCE);
    (projected > limit).then_some(projected)
}

/// Residual a migration's pre-copy aims for, as time to send it. Looser than a
/// live snapshot's: the final stop already costs a few milliseconds to capture
/// state and build the destination, and chasing a smaller residual only
/// throttles guests that barely write.
pub const DEFAULT_MIGRATION_RESIDUAL_US: u64 = 2_000;

impl Default for MigrateOutOptions {
    fn default() -> Self {
        Self {
            precopy: LiveSnapshotConfig {
                target_downtime_us: DEFAULT_MIGRATION_RESIDUAL_US,
                ..LiveSnapshotConfig::default()
            },
            connect_timeout: Duration::from_secs(10),
            outcome_timeout: Duration::from_secs(10),
            max_downtime: Some(DEFAULT_MAX_DOWNTIME),
        }
    }
}

/// Auto-converge: a guest that dirties memory faster than it can be sent
/// never converges, so the source slows it down. A thread pauses every vCPU
/// for a share of each period, raised each round pre-copy does not converge.
/// The guest keeps running, slower, until the rest fits the target.
struct Throttle {
    percent: std::sync::atomic::AtomicU32,
    stop: std::sync::atomic::AtomicBool,
    failed: std::sync::Mutex<Option<VmmError>>,
}

/// One throttle period. Short, so even at the maximum share the guest sees
/// stalls of a few milliseconds rather than long ones.
const THROTTLE_PERIOD: Duration = Duration::from_millis(5);
/// The first round that may throttle: the bulk round and one dirty round are
/// not evidence the guest cannot be caught up with.
const THROTTLE_FROM_ROUND: u32 = 3;
const THROTTLE_FIRST_PERCENT: u32 = 30;
const THROTTLE_STEP_PERCENT: u32 = 20;
const THROTTLE_MAX_PERCENT: u32 = 95;

impl Throttle {
    fn new() -> Self {
        Self {
            percent: std::sync::atomic::AtomicU32::new(0),
            stop: std::sync::atomic::AtomicBool::new(false),
            failed: std::sync::Mutex::new(None),
        }
    }

    fn run(&self, vcpu_threads: &[&VcpuThread]) {
        use std::sync::atomic::Ordering;
        while !self.stop.load(Ordering::Acquire) {
            let percent = self
                .percent
                .load(Ordering::Acquire)
                .min(THROTTLE_MAX_PERCENT);
            let paused = THROTTLE_PERIOD * percent / 100;
            if !paused.is_zero() {
                let outcome = VcpuPauseGuard::pause_all(vcpu_threads).and_then(|guard| {
                    std::thread::sleep(paused);
                    guard.resume()
                });
                if let Err(error) = outcome {
                    *self.failed.lock().unwrap_or_else(|e| e.into_inner()) = Some(error);
                    return;
                }
            }
            std::thread::sleep(THROTTLE_PERIOD - paused);
        }
    }

    /// Raise the throttle one step. Returns the new share, or `None` at the
    /// maximum.
    fn raise(&self) -> Option<u32> {
        use std::sync::atomic::Ordering;
        let current = self.percent.load(Ordering::Acquire);
        if current >= THROTTLE_MAX_PERCENT {
            return None;
        }
        let next = if current == 0 {
            THROTTLE_FIRST_PERCENT
        } else {
            (current + THROTTLE_STEP_PERCENT).min(THROTTLE_MAX_PERCENT)
        };
        self.percent.store(next, Ordering::Release);
        Some(next)
    }

    fn take_failure(&self) -> Option<VmmError> {
        self.failed.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// `CLOCK_MONOTONIC` in nanoseconds: the clock both VMMs on a host share.
pub fn monotonic_ns() -> u64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid out-pointer for the duration of the call.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    (now.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(now.tv_nsec as u64)
}

/// `CLOCK_REALTIME` in nanoseconds since the epoch.
pub fn realtime_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// How a source migration ended without handing the VM over.
#[derive(Debug)]
pub enum MigrateOutError {
    /// Nothing was handed over: the VM is the source's, running as before
    /// unless its pause could not be undone (the controller records which).
    Recovered(VmmError),
    /// The VM state was sent and no answer came: the destination may or may
    /// not run the VM. The source stays paused, devices parked. The caller
    /// must ask the destination before resuming or discarding it.
    Unknown(VmmError),
}

impl std::fmt::Display for MigrateOutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Recovered(error) => write!(f, "migration failed; the VM stayed here: {error}"),
            Self::Unknown(error) => write!(
                f,
                "migration outcome unknown; the VM is paused here: {error}"
            ),
        }
    }
}

/// What a completed migration measured.
#[derive(Debug, Clone)]
pub struct MigrationReport {
    /// Pre-copy rounds; round 1 is the bulk copy.
    pub rounds: u32,
    pub termination: LiveSnapshotTermination,
    /// Bytes of guest pages sent across every round, the residual included.
    pub bytes_sent: u64,
    /// Pages sent while the guest was paused.
    pub residual_pages: u64,
    pub state_bytes: u64,
    /// Source pause to destination resume, on the shared monotonic clock.
    pub downtime: Duration,
    /// Source pause to the destination's answer arriving here.
    pub handover: Duration,
    pub elapsed: Duration,
    /// The largest share of time the guest's vCPUs were held to let
    /// pre-copy catch up; 0 when it was never slowed.
    pub throttle_percent: u32,
}

fn wire(error: WireError) -> VmmError {
    VmmError::Snapshot(format!("migration: {error}"))
}

fn is_zero(bytes: &[u8]) -> bool {
    // SAFETY: reinterpreting initialised bytes as u64 words is sound;
    // align_to returns only the correctly aligned middle part.
    let (head, words, tail) = unsafe { bytes.align_to::<u64>() };
    head.iter().all(|b| *b == 0) && words.iter().all(|w| *w == 0) && tail.iter().all(|b| *b == 0)
}

type Sink<'a> = FrameWriter<BufWriter<&'a UnixStream>>;

/// The source's page stream. Dropping it discards whatever is still buffered
/// and shuts the socket's write side: once the source stops sending, no byte
/// may reach the destination later, above all not the rest of a VM state
/// whose send failed. A plain `BufWriter` would retry its buffer on drop,
/// after the source had resumed the VM, and a destination that was only slow
/// could then complete the state and start a second copy.
///
/// A failed send therefore leaves an incomplete frame: the write that failed
/// accepted none of its bytes, and the rest are dropped here. The destination
/// cannot start the VM from it.
struct Outbound<'a> {
    writer: Option<Sink<'a>>,
    stream: &'a UnixStream,
}

impl<'a> Outbound<'a> {
    fn new(stream: &'a UnixStream) -> Self {
        Self {
            writer: Some(FrameWriter::new(BufWriter::with_capacity(
                STREAM_BUFFER,
                stream,
            ))),
            stream,
        }
    }
}

impl<'a> std::ops::Deref for Outbound<'a> {
    type Target = Sink<'a>;
    fn deref(&self) -> &Self::Target {
        self.writer.as_ref().expect("open until dropped")
    }
}

impl std::ops::DerefMut for Outbound<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.writer.as_mut().expect("open until dropped")
    }
}

impl Drop for Outbound<'_> {
    fn drop(&mut self) {
        if let Some(writer) = self.writer.take() {
            // into_parts hands back the buffer without writing it.
            let (_stream, _unsent) = writer.into_inner().into_parts();
        }
        let _ = self.stream.shutdown(std::net::Shutdown::Write);
    }
}

#[cfg(feature = "test-failpoints")]
pub(crate) fn inject_failure(phase: &str) -> bool {
    std::env::var_os("TARIT_TEST_MIGRATION_FAIL").as_deref() == Some(std::ffi::OsStr::new(phase))
}

#[cfg(not(feature = "test-failpoints"))]
pub(crate) fn inject_failure(_phase: &str) -> bool {
    false
}

/// Send `[start, end)` of guest RAM. With `skip_zero`, all-zero pages are
/// left out: the destination's memory starts zeroed, and a page written
/// later is in the dirty log. Returns the bytes sent.
fn send_range(
    sink: &mut Sink<'_>,
    memory: &[u8],
    reader: Option<&LazySnapshotReader>,
    start: usize,
    end: usize,
    skip_zero: bool,
) -> Result<u64> {
    let page = PAGE_SIZE as usize;
    let mut sent = 0u64;
    let mut at = start;
    while at < end {
        let chunk_end = (at + RUN_CHUNK).min(end);
        let bytes = read_snapshot_bytes(memory, reader, at, chunk_end)?;
        if !skip_zero {
            sink.pages(at as u64, &bytes).map_err(wire)?;
            sent += bytes.len() as u64;
        } else {
            let pages = bytes.len() / page;
            let mut run: Option<usize> = None;
            for index in 0..=pages {
                let nonzero = index < pages && !is_zero(&bytes[index * page..(index + 1) * page]);
                match (nonzero, run) {
                    (true, None) => run = Some(index),
                    (false, Some(first)) => {
                        let run_bytes = &bytes[first * page..index * page];
                        sink.pages((at + first * page) as u64, run_bytes)
                            .map_err(wire)?;
                        sent += run_bytes.len() as u64;
                        run = None;
                    }
                    _ => {}
                }
            }
        }
        at = chunk_end;
    }
    Ok(sent)
}

/// Send every page in `dirty`, zero pages included: a page that became zero
/// must overwrite what the destination holds. Past `deadline` it stops and
/// returns the pages it did not send. The caller holds the lazy restore fence.
fn send_dirty(
    sink: &mut Sink<'_>,
    mem: &GuestMemory,
    memory: &[u8],
    dirty: &DirtyBitmap,
    deadline: Option<Instant>,
) -> Result<(u64, DirtyBitmap)> {
    let reader = LazySnapshotReader::new(mem);
    let max_pfn = mem.size_bytes / PAGE_SIZE;
    let mut pfns = dirty
        .dirty_pfns()
        .iter()
        .copied()
        .filter(|pfn| *pfn < max_pfn)
        .collect::<Vec<_>>();
    pfns.sort_unstable();
    // Contiguous runs of at most one chunk, so a deadline is checked often.
    let max_run = (RUN_CHUNK as u64 / PAGE_SIZE).max(1);
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for pfn in pfns {
        match runs.last_mut() {
            Some((first, end)) if pfn == *end && *end - *first < max_run => *end += 1,
            _ => runs.push((pfn, pfn + 1)),
        }
    }
    let mut sent = 0;
    let mut unsent = DirtyBitmap::new();
    for (index, &(first, end)) in runs.iter().enumerate() {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            for &(first, end) in &runs[index..] {
                unsent.mark_range(first * PAGE_SIZE, (end - first) * PAGE_SIZE);
            }
            break;
        }
        sent += send_range(
            sink,
            memory,
            reader.as_ref(),
            (first * PAGE_SIZE) as usize,
            (end * PAGE_SIZE) as usize,
            false,
        )?;
    }
    Ok((sent, unsent))
}

fn with_lazy_fence<T>(mem: &GuestMemory, work: impl FnOnce() -> Result<T>) -> Result<T> {
    let fence = mem.lazy_snapshot_fence();
    let _held = fence.as_ref().map(|fence| {
        fence
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    });
    work()
}

fn give_back<I, V>(error: VmmError, io: I, vcpus: V) -> MigrateOutError
where
    I: crate::live_snapshot::FinalIoRelease,
    V: crate::live_snapshot::FinalVcpuRelease,
{
    match finish_final_stop::<(), _, _>(Err(error), io, vcpus) {
        Err(error) => MigrateOutError::Recovered(error),
        Ok(()) => unreachable!("a failed capture stays failed"),
    }
}

/// Migrate the running VM over `stream`, whose handoff is already sent.
///
/// On success the VM runs on the destination, and every vCPU and device
/// worker here stays parked for good: the caller stops this instance. On
/// [`MigrateOutError::Recovered`] the VM is this side's as before; on
/// [`MigrateOutError::Unknown`] it is paused here with its devices parked.
///
/// `quiesce_io` and `capture_state` are the live snapshot's.
#[allow(clippy::too_many_arguments)]
pub fn migrate_out<F>(
    kvm_vm: &KvmVm,
    mem: &GuestMemory,
    vcpu_threads: &[&VcpuThread],
    options: &MigrateOutOptions,
    stream: &UnixStream,
    hello: &NegotiationRequest,
    quiesce_io: &dyn Fn(bool) -> Result<()>,
    capture_state: F,
) -> std::result::Result<MigrationReport, MigrateOutError>
where
    F: FnOnce() -> Result<Vec<u8>>,
{
    use MigrateOutError::Recovered;
    let start = Instant::now();
    let config = &options.precopy;
    let timeout = Duration::from_secs(config.timeout_secs);
    let mem_len = usize::try_from(mem.size_bytes)
        .map_err(|_| Recovered(VmmError::Memory("guest memory too large".into())))?;
    // SAFETY: GuestMemory keeps the mapping for `size_bytes` while `mem`
    // lives; every read below copies out of it at once.
    let memory = unsafe { std::slice::from_raw_parts(mem.as_ptr(), mem_len) };
    tune_socket(stream);
    // A destination that stops reading must not hold the guest forever: a
    // write stuck past the budget fails, and before the state is sent that
    // gives the VM back.
    let _ = stream.set_write_timeout(Some(timeout.max(Duration::from_secs(1))));
    let _ = stream.set_read_timeout(Some(options.outcome_timeout));
    let mut sink = Outbound::new(stream);
    let mut source = FrameReader::new(BufReader::new(stream));

    sink.hello(hello).map_err(|e| Recovered(wire(e)))?;
    if let Err(reason) = source.answer().map_err(|e| Recovered(wire(e)))? {
        return Err(Recovered(VmmError::Snapshot(format!(
            "the destination refused the migration: {reason}"
        ))));
    }

    // Dirty logging on, with the vCPUs paused for the switch.
    let mut consumed = DirtyReplayGuard::new(mem);
    {
        let pause = VcpuPauseGuard::pause_all(vcpu_threads).map_err(Recovered)?;
        match kvm_vm
            .enable_dirty_logging()
            .and_then(|()| kvm_vm.read_dirty())
        {
            Ok(baseline) => consumed.merge(&baseline),
            Err(error) => {
                pause.resume().map_err(Recovered)?;
                return Err(Recovered(error));
            }
        }
        consumed.merge(&mem.drain_host_dirty());
        pause.resume().map_err(Recovered)?;
    }
    let mut last_read = Instant::now();

    // Round 1: all of RAM, zero pages left out, while the guest runs.
    let bulk_start = Instant::now();
    let mut bytes_sent = with_lazy_fence(mem, || {
        let lazy = LazySnapshotReader::new(mem);
        send_range(&mut sink, memory, lazy.as_ref(), 0, mem_len, true)
    })
    .map_err(Recovered)?;
    sink.round_end(1).map_err(|e| Recovered(wire(e)))?;
    let mut bandwidth =
        bandwidth_sample(bytes_sent, bulk_start.elapsed()).unwrap_or(DEFAULT_COPY_BANDWIDTH_BPS);
    log::info!(
        "migrate: bulk round sent {bytes_sent} of {} bytes in {:?}",
        mem.size_bytes,
        bulk_start.elapsed()
    );

    // Pre-copy rounds until the remainder fits the downtime target, slowing
    // a guest that dirties memory faster than it can be sent.
    let mut rounds = 1u32;
    let mut termination = LiveSnapshotTermination::MaxRounds;
    let mut carried = DirtyBitmap::new();
    let mut last_dirty_bytes = 0u64;
    let throttle = Throttle::new();
    let mut throttle_percent = 0u32;
    let precopy = std::thread::scope(|scope| -> Result<()> {
        let mut throttler: Option<std::thread::ScopedJoinHandle<'_, ()>> = None;
        let result = (|| -> Result<()> {
            for round in 2..=config.max_rounds.max(2) {
                rounds = round;
                if let Some(error) = throttle.take_failure() {
                    return Err(error);
                }
                if start.elapsed() > timeout {
                    termination = LiveSnapshotTermination::Timeout;
                    return Ok(());
                }
                std::thread::sleep(ROUND_IDLE_SLEEP);
                let mut dirty = kvm_vm.read_dirty()?;
                dirty.merge(&mem.drain_host_dirty());
                let since = last_read.elapsed();
                last_read = Instant::now();
                consumed.merge(&dirty);
                let dirty_bytes = dirty.len() as u64 * PAGE_SIZE;
                last_dirty_bytes = dirty_bytes;
                // Send until the budget runs out; what is left is consumed,
                // and the final stop sends it.
                let copy_start = Instant::now();
                let (sent, unsent) = with_lazy_fence(mem, || {
                    send_dirty(&mut sink, mem, memory, &dirty, Some(start + timeout))
                })?;
                sink.round_end(round).map_err(wire)?;
                bytes_sent += sent;
                if let Some(sample) = bandwidth_sample(sent, copy_start.elapsed()) {
                    bandwidth = sample;
                }
                if !unsent.is_empty() {
                    carried.merge(&unsent);
                    termination = LiveSnapshotTermination::Timeout;
                    return Ok(());
                }
                let params = PrecopyParams {
                    mem_bytes: mem.size_bytes,
                    dirty_rate_bps: dirty_rate_sample(dirty_bytes, since),
                    copy_bandwidth_bps: bandwidth.max(1),
                    target_downtime_us: config.target_downtime_us,
                    max_rounds: config.max_rounds,
                };
                let decision = decide(&params, round, dirty_bytes);
                // `decide` also stops at the round limit; only a residual
                // that fits the target is convergence.
                let fits = (dirty_bytes as u128).saturating_mul(1_000_000)
                    / u128::from(params.copy_bandwidth_bps)
                    <= u128::from(config.target_downtime_us);
                log::info!(
                    "migrate: round {round} sent {sent} bytes for {} dirty pages, \
                     throttle {throttle_percent}%: {decision:?}",
                    dirty.len()
                );
                if fits && matches!(decision, RoundDecision::FinalStop { .. }) {
                    termination = LiveSnapshotTermination::Converged;
                    return Ok(());
                }
                if round >= config.max_rounds.max(2) {
                    termination = LiveSnapshotTermination::MaxRounds;
                    return Ok(());
                }
                let behind = matches!(decision, RoundDecision::Diverging { .. });
                if behind || round >= THROTTLE_FROM_ROUND {
                    match throttle.raise() {
                        Some(percent) => {
                            throttle_percent = percent;
                            if throttler.is_none() {
                                let throttle = &throttle;
                                throttler = Some(scope.spawn(move || throttle.run(vcpu_threads)));
                            }
                        }
                        // Held as far as it goes and still behind.
                        None if behind => {
                            termination = LiveSnapshotTermination::Diverging;
                            return Ok(());
                        }
                        None => {}
                    }
                }
            }
            Ok(())
        })();
        throttle
            .stop
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(throttler) = throttler {
            let _ = throttler.join();
        }
        // A throttle pause that could not be undone fails the move.
        match (result, throttle.take_failure()) {
            (Err(error), _) | (Ok(()), Some(error)) => Err(error),
            (Ok(()), None) => Ok(()),
        }
    });
    precopy.map_err(Recovered)?;

    // Do not stop a guest for longer than the caller allows: give up while
    // it still runs here. The last round's dirty set stands for what the
    // guest writes before the stop.
    if let Some(projected) = blackout_over_limit(
        termination,
        last_dirty_bytes + carried.len() as u64 * PAGE_SIZE,
        bandwidth,
        options.max_downtime,
    ) {
        return Err(Recovered(VmmError::Snapshot(format!(
            "pre-copy did not converge ({termination:?}, throttle {throttle_percent}%): \
             the guest would stop for about {projected:?}, over the {:?} limit; \
             the VM keeps running here",
            options.max_downtime.unwrap_or_default()
        ))));
    }

    // Final stop: vCPUs, then device workers. Everything from here to the
    // destination's first vCPU is downtime.
    let paused_at_ns = monotonic_ns();
    let paused_at = Instant::now();
    let vcpus = VcpuPauseGuard::pause_all(vcpu_threads).map_err(Recovered)?;
    // Each vCPU read its registers and TSC as it paused.
    let vcpus_paused_realtime_ns = realtime_ns();
    let times = |vm_ns| CaptureTimes {
        vcpus_ns: vcpus_paused_realtime_ns,
        vm_ns,
    };
    let io = match IoQuiesceGuard::engage(quiesce_io) {
        Ok(io) => io,
        Err(error) if error.vcpus_may_resume_after_io_error() => {
            return Err(match vcpus.resume() {
                Ok(()) => Recovered(error),
                Err(resume) => Recovered(VmmError::Snapshot(format!(
                    "{error}; failed to resume vCPUs: {resume}"
                ))),
            });
        }
        Err(error) => {
            vcpus.keep_paused();
            return Err(Recovered(error));
        }
    };
    let sent_final = (|| -> Result<(u64, u64, u64)> {
        let mut residual = kvm_vm.read_dirty()?;
        residual.merge(&mem.drain_host_dirty());
        residual.merge(&carried);
        consumed.merge(&residual);
        // The residual is known exactly now, and none of it has been sent.
        // Releasing the throttle let the guest write at full speed until
        // this pause, which the estimate above cannot see.
        let residual_bytes = residual.len() as u64 * PAGE_SIZE;
        if let Some(projected) =
            blackout_over_limit(termination, residual_bytes, bandwidth, options.max_downtime)
        {
            return Err(VmmError::Snapshot(format!(
                "pre-copy did not converge ({termination:?}, throttle {throttle_percent}%): \
                 {residual_bytes} bytes left at the final stop would stop the guest for about \
                 {projected:?}, over the {:?} limit; the VM keeps running here",
                options.max_downtime.unwrap_or_default()
            )));
        }
        log::info!(
            "migrate: final stop sends {residual_bytes} bytes at {bandwidth} bytes/s \
             ({termination:?})"
        );
        let (sent, _) =
            with_lazy_fence(mem, || send_dirty(&mut sink, mem, memory, &residual, None))?;
        let state = capture_state()?;
        if inject_failure("final_send_buffered") {
            sink.state_unflushed(times(realtime_ns()), &state)
                .map_err(wire)?;
            return Err(VmmError::Snapshot(
                "injected failure with the state still buffered".into(),
            ));
        }
        sink.state(times(realtime_ns()), &state).map_err(wire)?;
        Ok((residual.len() as u64, sent, state.len() as u64))
    })();
    let (residual_pages, residual_bytes, state_bytes) = match sent_final {
        Ok(sent) => sent,
        // The state never left in full, and dropping the stream makes sure
        // the rest never does: the destination cannot start the VM.
        Err(error) => {
            drop(sink);
            return Err(give_back(error, io, vcpus));
        }
    };
    bytes_sent += residual_bytes;
    let state_sent = paused_at.elapsed();

    // The destination owns the VM once it starts it.
    match source.outcome() {
        Ok(Outcome::Running { resumed_at_ns }) => {
            let handover = paused_at.elapsed();
            // The VM runs there: nothing here may run or write again.
            io.keep_engaged();
            vcpus.keep_paused();
            drop(consumed.disarm());
            let report = MigrationReport {
                rounds,
                termination,
                bytes_sent,
                residual_pages,
                state_bytes,
                downtime: Duration::from_nanos(resumed_at_ns.saturating_sub(paused_at_ns)),
                handover,
                elapsed: start.elapsed(),
                throttle_percent,
            };
            log::info!(
                "migrate: handed over after {rounds} rounds, {residual_pages} residual pages, \
                 state sent {state_sent:?} after the pause, downtime {:?}",
                report.downtime
            );
            Ok(report)
        }
        Ok(Outcome::Failed(reason)) => Err(give_back(
            VmmError::Snapshot(format!("the destination did not start the VM: {reason}")),
            io,
            vcpus,
        )),
        Err(error) => {
            io.keep_engaged();
            vcpus.keep_paused();
            Err(MigrateOutError::Unknown(VmmError::Snapshot(format!(
                "no answer from the destination after the VM state: {error}"
            ))))
        }
    }
}

/// What a destination measured.
#[derive(Debug, Clone)]
pub struct MigrateInReport {
    pub rounds: u32,
    pub bytes_received: u64,
    /// `CLOCK_MONOTONIC` instant the vCPUs were released here.
    pub resumed_at_ns: u64,
    /// From the source connecting to the VM state arriving.
    pub receive: Duration,
    /// From the VM state arriving to the vCPUs running.
    pub build: Duration,
}

/// What a destination received: the VM state, after every page.
pub struct Received {
    pub state: Vec<u8>,
    /// When the source read the guest's clocks.
    pub times: CaptureTimes,
    pub rounds: u32,
    pub bytes: u64,
}

/// Read pages into `mem` until the VM state arrives. Every frame is checked
/// against the memory size before its bytes are read.
pub fn receive_into<R: Read>(reader: &mut FrameReader<R>, mem: &GuestMemory) -> Result<Received> {
    let mut bytes = 0u64;
    let mut rounds = 0u32;
    loop {
        match reader.next(mem.size_bytes).map_err(wire)? {
            Inbound::Pages { gpa, len } => {
                // SAFETY: `next` checked gpa..gpa+len lies inside guest
                // memory, whose mapping is writable for its whole size. No
                // vCPU runs on it yet: the VM is built after the state.
                let dest = unsafe {
                    std::slice::from_raw_parts_mut(
                        mem.as_ptr().cast_mut().add(gpa as usize),
                        len as usize,
                    )
                };
                reader.read_pages_into(dest).map_err(wire)?;
                bytes += len;
            }
            Inbound::RoundEnd(round) => rounds = round,
            Inbound::State { blob, times } => {
                return Ok(Received {
                    state: blob,
                    times,
                    rounds,
                    bytes,
                })
            }
        }
    }
}

/// The destination's side up to the VM state: the handoff, the hello, guest
/// memory from `alloc` (whose error is sent back as the refusal), and every
/// page. The returned writer answers the source once the VM is built.
pub struct Incoming<'a> {
    pub hello: NegotiationRequest,
    pub devices: vmm_migration::handoff::Received,
    pub mem: GuestMemory,
    pub received: Received,
    pub answer: FrameWriter<&'a UnixStream>,
}

pub fn receive<'a>(
    stream: &'a UnixStream,
    idle_timeout: Duration,
    alloc: impl FnOnce(&NegotiationRequest) -> Result<GuestMemory>,
) -> Result<Incoming<'a>> {
    tune_socket(stream);
    let _ = stream.set_read_timeout(Some(idle_timeout));
    let _ = stream.set_write_timeout(Some(idle_timeout));
    // The handoff comes first, read exactly, before any buffered reader.
    let (layout, devices) = vmm_migration::handoff::recv(stream)
        .map_err(|error| VmmError::Snapshot(format!("migration {error}")))?;
    let mut reader = FrameReader::new(BufReader::with_capacity(STREAM_BUFFER, stream));
    let mut answer = FrameWriter::new(stream);
    let hello = reader.hello().map_err(wire)?;
    let refuse = |answer: &mut FrameWriter<&UnixStream>, reason: String| {
        let _ = answer.reject(&reason);
        VmmError::Snapshot(format!("refused a migration: {reason}"))
    };
    if layout.volumes.len() != hello.volume_ids.len() {
        return Err(refuse(
            &mut answer,
            format!(
                "{} disks handed over for {} announced",
                layout.volumes.len(),
                hello.volume_ids.len()
            ),
        ));
    }
    let mem = match alloc(&hello) {
        Ok(mem) => mem,
        Err(error) => return Err(refuse(&mut answer, error.to_string())),
    };
    answer.accept().map_err(wire)?;
    let received = match receive_into(&mut reader, &mem) {
        Ok(received) => received,
        Err(error) => {
            // The source may already wait for the answer: tell it, so it
            // takes the VM back instead of reporting an unknown outcome.
            let _ = answer.outcome(&Outcome::Failed(error.to_string()));
            return Err(error);
        }
    };
    Ok(Incoming {
        hello,
        devices,
        mem,
        received,
        answer,
    })
}

/// Larger socket buffers: fewer wake-ups per round. Best effort.
pub fn tune_socket(stream: &UnixStream) {
    let size = STREAM_BUFFER as libc::c_int;
    for option in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
        // SAFETY: a valid socket and an int option value of the right size.
        unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&size as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

/// The peer must be this user or root: the VM's disks and network go to it.
pub fn authorize_peer(stream: &UnixStream) -> Result<()> {
    // SAFETY: ucred is plain data, filled by getsockopt before it is read.
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: a valid socket and out-pointers sized for SO_PEERCRED.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(VmmError::Snapshot(format!(
            "migration peer credentials: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if credentials.uid != euid && credentials.uid != 0 {
        return Err(VmmError::Snapshot(format!(
            "migration peer uid {} is neither this user ({euid}) nor root",
            credentials.uid
        )));
    }
    Ok(())
}

/// Connect to a destination that may not be listening yet.
pub fn connect(path: &str, timeout: Duration) -> Result<UnixStream> {
    let deadline = Instant::now() + timeout;
    loop {
        match UnixStream::connect(path) {
            Ok(stream) => {
                authorize_peer(&stream)?;
                return Ok(stream);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(error) => {
                return Err(VmmError::Snapshot(format!(
                    "connect to the migration destination at {path}: {error}"
                )))
            }
        }
    }
}

/// A destination's listening socket, removed when dropped.
pub struct Listener {
    listener: UnixListener,
    path: std::path::PathBuf,
}

impl Listener {
    /// Listen at `path`, which must not exist: a path someone else made is
    /// never taken over.
    pub fn bind(path: &str) -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        let listener = UnixListener::bind(path).map_err(|error| {
            VmmError::Snapshot(format!("listen for a migration at {path}: {error}"))
        })?;
        let listener = Self {
            listener,
            path: path.into(),
        };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
            |error| VmmError::Snapshot(format!("restrict migration socket {path}: {error}")),
        )?;
        Ok(listener)
    }

    /// Accept one authorized source before `timeout`. The socket is removed
    /// once a source is accepted, so no second one can connect.
    pub fn accept(self, timeout: Duration) -> Result<UnixStream> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(VmmError::Snapshot(format!(
                    "no migration source connected within {timeout:?}"
                )));
            }
            let mut poll = libc::pollfd {
                fd: self.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
            // SAFETY: one valid pollfd for the duration of the call.
            let ready = unsafe { libc::poll(&mut poll, 1, millis) };
            if ready < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(VmmError::Snapshot(format!(
                    "wait for a migration source: {error}"
                )));
            }
            if ready == 0 {
                continue;
            }
            let (stream, _) = self.listener.accept().map_err(|error| {
                VmmError::Snapshot(format!("accept a migration source: {error}"))
            })?;
            match authorize_peer(&stream) {
                Ok(()) => return Ok(stream),
                Err(error) => log::warn!("migration: refusing a source: {error}"),
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB_PER_SEC: u64 = 1 << 30;

    #[test]
    fn a_move_is_limited_by_default() {
        assert_eq!(
            MigrateOutOptions::default().max_downtime,
            Some(DEFAULT_MAX_DOWNTIME)
        );
    }

    #[test]
    fn a_residual_too_large_for_the_limit_refuses_the_stop() {
        // 64 MiB at 1 GiB/s is 62.5 ms, plus the allowance.
        let projected = blackout_over_limit(
            LiveSnapshotTermination::MaxRounds,
            64 << 20,
            GIB_PER_SEC,
            Some(DEFAULT_MAX_DOWNTIME),
        )
        .expect("over the limit");
        assert!(projected >= Duration::from_millis(82), "{projected:?}");
        for termination in [
            LiveSnapshotTermination::Timeout,
            LiveSnapshotTermination::Diverging,
        ] {
            assert!(blackout_over_limit(
                termination,
                64 << 20,
                GIB_PER_SEC,
                Some(DEFAULT_MAX_DOWNTIME)
            )
            .is_some());
        }
    }

    #[test]
    fn the_allowance_counts_against_the_limit() {
        // 25 ms of pages alone fits 40 ms, but not with the rest of the stop.
        let bytes = GIB_PER_SEC / 40;
        let limit = Some(Duration::from_millis(40));
        assert!(
            blackout_over_limit(LiveSnapshotTermination::Timeout, bytes, GIB_PER_SEC, limit)
                .is_some()
        );
        assert!(blackout_over_limit(
            LiveSnapshotTermination::Timeout,
            bytes,
            GIB_PER_SEC,
            Some(Duration::from_millis(50))
        )
        .is_none());
    }

    #[test]
    fn a_converged_or_unlimited_move_always_proceeds() {
        assert!(blackout_over_limit(
            LiveSnapshotTermination::Converged,
            1 << 30,
            GIB_PER_SEC,
            Some(Duration::from_micros(1))
        )
        .is_none());
        assert!(
            blackout_over_limit(LiveSnapshotTermination::MaxRounds, 1 << 30, 1, None).is_none()
        );
    }

    #[test]
    fn no_measured_bandwidth_counts_as_a_long_stop() {
        assert!(blackout_over_limit(
            LiveSnapshotTermination::Timeout,
            1 << 20,
            0,
            Some(DEFAULT_MAX_DOWNTIME)
        )
        .is_some());
    }
}
