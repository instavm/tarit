use crate::config::{Config, WarmClass};
use crate::disk::{
    ArtifactReferences, DiskPressure, DiskPressureSnapshot, DiskReservation, GcReport, PathGrowth,
};
use crate::handover::Handover;
use crate::image::FileIdentity;
use crate::net::{NetAlloc, NetProvisioner};
use crate::scheduler::{ReservationError, ResourceShape, Scheduler};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Condvar, Mutex, RwLock, RwLockReadGuard, Weak,
};
use std::time::{Duration, Instant};
use tarit_types::{OrchError, VmRecord, VmRuntimeLayout, VmStatus};
use tarit_vmm_client::{
    KernelConfig, MemoryConfig, NetConfig, RestoreMemoryPolicy, ScratchIdentity, VcpuConfig,
    VmConfig, VmmClient, VolumeConfig,
};
use tarit_volume::{AccessMode, PreparedBlockAttachment};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

/// Guest kernel command line for VMs created without one. `quiet loglevel=4`
/// keeps errors (and the early console for panics) but not the routine boot
/// log: every console byte is a VM exit, and logging the full boot more than
/// doubled time to first command (about 250 ms vs 107 ms). Devices are
/// described by ACPI, so no `virtio_mmio.device=` entries (an extra one makes
/// the guest probe the same device twice and log -EBUSY).
pub const DEFAULT_CMDLINE: &str = "earlycon=uart8250,io,0x3f8,115200n8 console=ttyS0 quiet loglevel=4 reboot=k panic=1 pci=off i8042.noaux random.trust_cpu=on nowatchdog nokaslr root=/dev/vda rw";
const GUEST_READY_TIMEOUT: Duration = Duration::from_secs(20);
const RESUME_READY_TIMEOUT: Duration = Duration::from_secs(5);
const GUEST_READY_EXEC_TIMEOUT: Duration = Duration::from_secs(1);
const GUEST_READY_POLL_INTERVAL: Duration = Duration::from_millis(20);
const SOCKET_WAIT_INITIAL: Duration = Duration::from_millis(1);
const SOCKET_WAIT_MAX: Duration = Duration::from_millis(4);
const TEARDOWN_STOP_TIMEOUT: Duration = Duration::from_secs(2);
/// Backoff between cleanup retries of a retiring warm VM whose teardown
/// failed: doubles from the initial delay up to the cap.
const WARM_CLEANUP_RETRY_INITIAL: Duration = Duration::from_secs(1);
const WARM_CLEANUP_RETRY_MAX: Duration = Duration::from_secs(300);
/// VMs torn down at a time when taritd stops.
const SHUTDOWN_TEARDOWNS: usize = 16;
/// How long creates stop cloning a golden on demand after a clone failed to
/// restore. Longer than the refill's longest wait between two attempts plus the
/// time a guest gets for its repair, so creates leave the retry to the refill.
const RESTORE_FAILURE_PAUSE: Duration = Duration::from_secs(120);
/// Upper bound for VMM ops that copy guest RAM (suspend, snapshot) or fault it
/// back in (a suspend right after resume). These are silent on the socket for
/// the whole copy, so they get a generous request deadline instead of the
/// 5-second per-read stream timeout of a plain client, which a multi-GiB
/// guest cannot meet.
const LIFECYCLE_OP_TIMEOUT: Duration = Duration::from_secs(600);
/// Upper bound for a warm class's golden prewarm command.
const GOLDEN_PREWARM_TIMEOUT_MS: u64 = 120_000;
/// Margin on top of the guest-side exec timeout for VMM scheduling and
/// response marshalling. The plain client's 5s per-read socket timeout is
/// shorter than most exec budgets, so exec must use a deadline client sized
/// to the command's own timeout.
const EXEC_OP_MARGIN: Duration = Duration::from_secs(10);
/// Status is a fast RPC, but under host CPU contention the VMM can hold the
/// response past the plain client's 5s per-read timeout. Give it a modest
/// real deadline instead of surfacing EAGAIN as a 500.
pub(crate) const STATUS_OP_TIMEOUT: Duration = Duration::from_secs(30);
const RESTORE_NETWORK_EXEC_TIMEOUT: Duration = Duration::from_secs(5);
const NORMAL_CGROUP_CPU_WEIGHT: u64 = 100;
#[cfg(target_os = "linux")]
const TUNSETIFF: libc::c_ulong = 0x400454ca;
#[cfg(target_os = "linux")]
const IFF_TAP: u16 = 0x0002;
#[cfg(target_os = "linux")]
const IFF_NO_PI: u16 = 0x1000;
/// Frames carry a virtio-net header, so the VMM can offer the guest
/// checksum and segmentation offloads (it checks for this flag).
#[cfg(target_os = "linux")]
const IFF_VNET_HDR: u16 = 0x4000;

#[cfg(target_os = "linux")]
#[repr(C)]
struct TapIfreq {
    name: [u8; 16],
    flags: u16,
    _pad: [u8; 22],
}

#[cfg(target_os = "linux")]
fn open_inherited_tap(tap_name: &str) -> Result<OwnedFd, OrchError> {
    if tap_name.is_empty() || tap_name.len() > 15 || tap_name.as_bytes().contains(&0) {
        return Err(OrchError::Internal(format!(
            "invalid TAP name for inherited descriptor: {tap_name:?}"
        )));
    }
    let path = std::ffi::CString::new("/dev/net/tun").expect("static TUN path");
    // SAFETY: `path` is a valid NUL-terminated string and `open` does not
    // retain the pointer after returning.
    let raw_fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if raw_fd < 0 {
        return Err(OrchError::Internal(format!(
            "open /dev/net/tun for {tap_name}: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: ownership of the successfully opened descriptor is transferred
    // exactly once to OwnedFd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut ifreq = TapIfreq {
        name: [0; 16],
        flags: IFF_TAP | IFF_NO_PI | IFF_VNET_HDR,
        _pad: [0; 22],
    };
    ifreq.name[..tap_name.len()].copy_from_slice(tap_name.as_bytes());
    // SAFETY: `fd` is an open TUN descriptor and `ifreq` is a valid writable
    // TUNSETIFF request that remains alive for the duration of the ioctl.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, &mut ifreq) } < 0 {
        return Err(OrchError::Internal(format!(
            "attach inherited TAP queue for {tap_name}: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(fd)
}

#[cfg(target_os = "linux")]
fn open_inherited_kvm() -> Result<File, OrchError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open("/dev/kvm")
        .map_err(|error| OrchError::Internal(format!("open inherited KVM device: {error}")))?;
    if !file
        .metadata()
        .map_err(|error| OrchError::Internal(format!("inspect inherited KVM device: {error}")))?
        .file_type()
        .is_char_device()
    {
        return Err(OrchError::Internal(
            "inherited KVM path is not a character device".into(),
        ));
    }
    Ok(file)
}

fn vmm_command(program: &Path, jailed: bool, outlives_taritd: bool) -> Command {
    let mut command = Command::new(program);
    // When VMs outlive taritd (TARIT_REAP_ON_SHUTDOWN=false), each VMM leads
    // its own process group, so a signal sent to taritd's group (Ctrl-C in a
    // terminal, or a script or supervisor that signals the group) cannot stop
    // VMs taritd means to leave running. When taritd reaps its VMs, they stay
    // in its group: a group kill after taritd itself is stuck or gone still
    // stops them, as test harnesses and terminals expect. Either way taritd
    // stops a VMM directly, by pidfd or PID.
    if outlives_taritd {
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
    }
    command.env_clear();
    // serve uses env_logger and supports these two device/boot tuning switches.
    for name in [
        "RUST_LOG",
        "VMM_VSOCK_EXEC",
        "VMM_KERNEL_HUGEPAGES",
        #[cfg(feature = "test-failpoints")]
        "TARIT_TEST_UFFD_HANDLER_FAILURE",
        #[cfg(feature = "test-failpoints")]
        "TARIT_TEST_UFFD_MAPPING_EVENT",
        #[cfg(feature = "test-failpoints")]
        "TARIT_TEST_LIVE_SNAPSHOT_FAIL_PHASE",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    if jailed {
        command.env("TMPDIR", "/tmp");
    } else if let Some(tmp) = std::env::var_os("TMPDIR") {
        command.env("TMPDIR", tmp);
    }
    command
}

#[cfg(target_os = "linux")]
fn inherit_vmm_fds(command: &mut Command, keep: Vec<libc::c_int>) {
    // SAFETY: only syscalls in the forked child. CLOEXEC also preserves Rust's
    // spawn-error pipe until exec, including when an allowlisted fd is invalid.
    unsafe {
        command.pre_exec(move || {
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            for &fd in &keep {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

/// The pre-exec sweep needs `close_range(CLOSE_RANGE_CLOEXEC)` (Linux 5.11).
/// Probe once in taritd so an older or filtered host gets this message rather
/// than a bare errno from the child.
#[cfg(target_os = "linux")]
fn close_range_cloexec_supported() -> Result<(), OrchError> {
    static PROBE: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    PROBE
        .get_or_init(|| {
            // A range above every possible descriptor: checks the flag, changes nothing.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_close_range,
                    u32::MAX,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error().to_string())
            }
        })
        .clone()
        .map_err(|error| {
            OrchError::Internal(format!(
                "VMM launch requires close_range(CLOSE_RANGE_CLOEXEC), Linux 5.11 or newer, permitted by any syscall filter on taritd: {error}"
            ))
        })
}

/// Best-effort Stop before teardown kills the VMM. Bounded by
/// `TEARDOWN_STOP_TIMEOUT` so a hung VMM (stopped, wedged) cannot hold a
/// delete, an idle-warm reclaim or a shutdown sweep for the client's default
/// request budget per VM.
fn graceful_stop_vmm(socket_path: &Path) {
    if socket_path.as_os_str().is_empty() || !socket_path.exists() {
        return;
    }

    let _ = VmmClient::new(socket_path)
        .of_started_vmm()
        .with_request_timeout(TEARDOWN_STOP_TIMEOUT)
        .stop();
}

fn is_process_gone(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENOENT) | Some(libc::ESRCH) | Some(libc::ENOTDIR)
    ) || error.kind() == std::io::ErrorKind::NotFound
}

#[cfg(any(target_os = "linux", test))]
#[cfg(test)]
fn tolerate_process_disappearance<T>(result: std::io::Result<T>) -> std::io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if is_process_gone(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

fn valid_process_id(pid: u32) -> bool {
    pid != 0 && pid <= libc::pid_t::MAX as u32
}

#[cfg(any(target_os = "linux", test))]
fn parse_process_id(raw: &str) -> Option<u32> {
    if raw.is_empty() || !raw.as_bytes().iter().all(u8::is_ascii_digit) {
        return None;
    }
    raw.parse::<u32>().ok().filter(|pid| valid_process_id(*pid))
}

#[cfg(any(target_os = "linux", test))]
fn proc_pid_entries(proc_root: &Path) -> std::io::Result<Vec<(u32, PathBuf)>> {
    let mut processes = Vec::new();
    for entry in std::fs::read_dir(proc_root)? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                tracing::debug!(%error, "skip unreadable proc directory entry");
                continue;
            }
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(pid) = parse_process_id(name) else {
            continue;
        };
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(error) => {
                tracing::debug!(pid, %error, "skip vanished or unreadable proc process entry");
                continue;
            }
        };
        if file_type.is_dir() {
            processes.push((pid, entry.path()));
        }
    }
    Ok(processes)
}

#[cfg(any(target_os = "linux", test))]
fn parse_cgroup_processes(contents: &str, source: &Path) -> std::io::Result<HashSet<u32>> {
    contents
        .lines()
        .map(|raw| {
            let value = raw.trim();
            parse_process_id(value).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "invalid positive process ID {raw:?} in {}",
                        source.display()
                    ),
                )
            })
        })
        .collect()
}

#[cfg(any(target_os = "linux", test))]
fn parse_process_parent(contents: &str, source: &Path) -> std::io::Result<u32> {
    let raw = contents
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .map(str::trim)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("missing PPid in {}", source.display()),
            )
        })?;
    raw.parse::<u32>().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid PPid {raw:?} in {}", source.display()),
        )
    })
}

#[cfg(target_os = "linux")]
fn process_parent_pid(pid: u32) -> std::io::Result<u32> {
    let path = PathBuf::from(format!("/proc/{pid}/status"));
    let contents = std::fs::read_to_string(&path)?;
    parse_process_parent(&contents, &path)
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug)]
struct ExpectedExecutable {
    staged: bool,
    path: PathBuf,
    device: u64,
    inode: u64,
}

fn configured_vmm_path(configured: &Path) -> std::io::Result<PathBuf> {
    if configured.as_os_str().as_bytes().contains(&b'/') {
        Ok(configured.to_path_buf())
    } else {
        std::env::var_os("PATH")
            .into_iter()
            .flat_map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
            .map(|directory| directory.join(configured))
            .find(|candidate| {
                std::fs::metadata(candidate)
                    .is_ok_and(|metadata| metadata.is_file() && metadata.mode() & 0o111 != 0)
            })
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "configured VMM executable {} was not found in PATH",
                        configured.display()
                    ),
                )
            })
    }
}

#[cfg(any(target_os = "linux", test))]
impl ExpectedExecutable {
    fn for_runtime(configured: &Path, jail: Option<&Path>) -> std::io::Result<Self> {
        if let Some(root) = jail {
            let path = root.join(JAIL_VMM_BINARY);
            match std::fs::symlink_metadata(&path) {
                Ok(meta)
                    if meta.is_file()
                        && meta.uid() == unsafe { libc::geteuid() }
                        && meta.mode() & 0o022 == 0
                        && meta.nlink() == 1 =>
                {
                    return Ok(Self {
                        path,
                        device: meta.dev(),
                        inode: meta.ino(),
                        staged: true,
                    });
                }
                Ok(_) => return Err(std::io::Error::other("invalid staged VMM executable")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {} // Pre-copy jail layout.
                Err(e) => return Err(e),
            }
        }
        Self::resolve(configured)
    }

    fn resolve(configured: &Path) -> std::io::Result<Self> {
        let resolved = configured_vmm_path(configured)?;
        let metadata = std::fs::metadata(&resolved)?;
        if !metadata.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "configured VMM executable {} is not a regular file",
                    resolved.display()
                ),
            ));
        }
        Ok(Self {
            staged: false,
            path: std::fs::canonicalize(&resolved).unwrap_or(resolved),
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug)]
enum ProcessVerificationError {
    Gone {
        action: String,
        error: std::io::Error,
    },
    Rejected(String),
    Inspect {
        action: String,
        error: std::io::Error,
    },
}

#[cfg(any(target_os = "linux", test))]
impl ProcessVerificationError {
    fn from_io(action: impl Into<String>, error: std::io::Error) -> Self {
        let action = action.into();
        if is_process_gone(&error) {
            Self::Gone { action, error }
        } else {
            Self::Inspect { action, error }
        }
    }

    fn is_gone(&self) -> bool {
        matches!(self, Self::Gone { .. })
    }

    #[cfg(test)]
    fn is_permission_denied(&self) -> bool {
        matches!(
            self,
            Self::Inspect { error, .. }
                if error.kind() == std::io::ErrorKind::PermissionDenied
        )
    }
}

#[cfg(any(target_os = "linux", test))]
impl std::fmt::Display for ProcessVerificationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gone { action, error } | Self::Inspect { action, error } => {
                write!(formatter, "{action}: {error}")
            }
            Self::Rejected(reason) => formatter.write_str(reason),
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn verified_process_cmdline(
    pid: u32,
    proc_dir: &Path,
    executable: &ExpectedExecutable,
    allowed_uids: &HashSet<u32>,
) -> Result<Vec<u8>, ProcessVerificationError> {
    if !valid_process_id(pid) {
        return Err(ProcessVerificationError::Rejected(format!(
            "invalid VMM PID {pid}"
        )));
    }
    let process_metadata = std::fs::metadata(proc_dir).map_err(|error| {
        ProcessVerificationError::from_io(format!("inspect VMM PID {pid}"), error)
    })?;
    let process_uid = process_metadata.uid();
    if !allowed_uids.contains(&process_uid) {
        return Err(ProcessVerificationError::Rejected(format!(
            "VMM PID {pid} is owned by unexpected uid {process_uid}"
        )));
    }
    let executable_path = proc_dir.join("exe");
    let process_executable = std::fs::metadata(&executable_path).map_err(|error| {
        ProcessVerificationError::from_io(format!("inspect executable for VMM PID {pid}"), error)
    })?;
    let same_file = process_executable.dev() == executable.device
        && process_executable.ino() == executable.inode;
    let same_path = if same_file || executable.staged {
        same_file
    } else {
        let link = std::fs::read_link(&executable_path).map_err(|error| {
            ProcessVerificationError::from_io(
                format!("read executable link for VMM PID {pid}"),
                error,
            )
        })?;
        let raw = link.as_os_str().as_bytes();
        let raw = raw.strip_suffix(b" (deleted)").unwrap_or(raw);
        Path::new(std::ffi::OsStr::from_bytes(raw)) == executable.path
    };
    if !same_path {
        return Err(ProcessVerificationError::Rejected(format!(
            "VMM PID {pid} is not running configured executable {}",
            executable.path.display()
        )));
    }
    std::fs::read(proc_dir.join("cmdline")).map_err(|error| {
        ProcessVerificationError::from_io(format!("read /proc/{pid}/cmdline"), error)
    })
}

/// Confirm that `pid` is a live VMM process that owns `socket_path`, guarding
/// re-adoption against PID reuse. taritd launches every VMM with
/// `serve --socket <socket_path>`, so the socket path must appear verbatim in
/// the process command line; a recycled PID running something else will not
/// match and is refused rather than adopted.
#[cfg(any(target_os = "linux", test))]
fn verify_live_vmm(
    pid: u32,
    socket_path: &Path,
    jail_root: Option<&Path>,
    vmm_bin: &Path,
    allowed_uids: &HashSet<u32>,
) -> Result<(), ProcessVerificationError> {
    let executable = ExpectedExecutable::for_runtime(vmm_bin, jail_root).map_err(|error| {
        ProcessVerificationError::from_io(
            format!("resolve configured VMM executable {}", vmm_bin.display()),
            error,
        )
    })?;
    let cmdline = verified_process_cmdline(
        pid,
        Path::new(&format!("/proc/{pid}")),
        &executable,
        allowed_uids,
    )?;
    let args = cmdline.split(|byte| *byte == 0).collect::<Vec<_>>();
    let owns_socket = args
        .iter()
        .any(|arg| *arg == socket_path.as_os_str().as_bytes())
        || jail_root.is_some_and(|root| {
            args.iter().any(|arg| *arg == JAIL_SOCKET_PATH.as_bytes())
                && args.iter().any(|arg| *arg == root.as_os_str().as_bytes())
        });
    if !owns_socket {
        return Err(ProcessVerificationError::Rejected(format!(
            "PID {pid} does not own control socket {}; refusing to adopt a reused PID",
            socket_path.display()
        )));
    }
    Ok(())
}

#[cfg(all(not(target_os = "linux"), not(test)))]
fn verify_live_vmm(
    _pid: u32,
    _socket_path: &Path,
    _jail_root: Option<&Path>,
    _vmm_bin: &Path,
    _allowed_uids: &HashSet<u32>,
) -> Result<(), String> {
    Err("live VMM verification requires Linux pidfds and /proc".into())
}

#[cfg(any(target_os = "linux", test))]
fn verify_legacy_nonjailed_vmm(
    pid: u32,
    socket_path: &Path,
    vmm_bin: &Path,
) -> Result<(), ProcessVerificationError> {
    let allowed_uids = HashSet::from([unsafe { libc::geteuid() }]);
    verify_live_vmm(pid, socket_path, None, vmm_bin, &allowed_uids)?;
    let executable = ExpectedExecutable::resolve(vmm_bin).map_err(|error| {
        ProcessVerificationError::from_io(
            format!("resolve configured VMM executable {}", vmm_bin.display()),
            error,
        )
    })?;
    let cmdline = verified_process_cmdline(
        pid,
        Path::new(&format!("/proc/{pid}")),
        &executable,
        &allowed_uids,
    )?;
    let args = cmdline.split(|byte| *byte == 0).collect::<Vec<_>>();
    if args
        .iter()
        .any(|arg| *arg == b"--jail" || *arg == b"--jail-root")
    {
        return Err(ProcessVerificationError::Rejected(format!(
            "VMM PID {pid} has jail arguments and is not a legacy non-jailed runtime"
        )));
    }
    if !args.iter().any(|arg| *arg == b"serve") {
        return Err(ProcessVerificationError::Rejected(format!(
            "VMM PID {pid} is missing the serve subcommand"
        )));
    }
    let socket_args = args
        .windows(2)
        .filter_map(|pair| (pair[0] == b"--socket").then_some(pair[1]))
        .collect::<Vec<_>>();
    if socket_args.len() != 1 || socket_args[0] != socket_path.as_os_str().as_bytes() {
        return Err(ProcessVerificationError::Rejected(format!(
            "VMM PID {pid} does not have one exact --socket {} argument",
            socket_path.display()
        )));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn verify_owned_vmm(
    pid: u32,
    socket_path: &Path,
    jail_root: Option<&Path>,
    vmm_bin: &Path,
    jail_uid: Option<u32>,
) -> Result<(), ProcessVerificationError> {
    let Some(jail_root) = jail_root else {
        return verify_legacy_nonjailed_vmm(pid, socket_path, vmm_bin);
    };

    let mut allowed_uids = HashSet::from([unsafe { libc::geteuid() }]);
    allowed_uids.extend(jail_uid);
    let executable =
        ExpectedExecutable::for_runtime(vmm_bin, Some(jail_root)).map_err(|error| {
            ProcessVerificationError::from_io(
                format!("resolve configured VMM executable {}", vmm_bin.display()),
                error,
            )
        })?;
    let cmdline = verified_process_cmdline(
        pid,
        Path::new(&format!("/proc/{pid}")),
        &executable,
        &allowed_uids,
    )?;
    let args = cmdline.split(|byte| *byte == 0).collect::<Vec<_>>();
    if !args.iter().any(|arg| *arg == b"serve") {
        return Err(ProcessVerificationError::Rejected(format!(
            "VMM PID {pid} is missing the serve subcommand"
        )));
    }
    let socket_args = args
        .windows(2)
        .filter_map(|pair| (pair[0] == b"--socket").then_some(pair[1]))
        .collect::<Vec<_>>();
    if socket_args.len() != 1 || socket_args[0] != JAIL_SOCKET_PATH.as_bytes() {
        return Err(ProcessVerificationError::Rejected(format!(
            "VMM PID {pid} does not have one exact --socket {JAIL_SOCKET_PATH} argument"
        )));
    }
    let jail_args = args
        .windows(2)
        .filter_map(|pair| (pair[0] == b"--jail" || pair[0] == b"--jail-root").then_some(pair[1]))
        .collect::<Vec<_>>();
    if jail_args.len() != 1 || jail_args[0] != jail_root.as_os_str().as_bytes() {
        return Err(ProcessVerificationError::Rejected(format!(
            "VMM PID {pid} does not have one exact jail argument for {}",
            jail_root.display()
        )));
    }
    Ok(())
}

#[cfg(all(not(target_os = "linux"), not(test)))]
fn verify_owned_vmm(
    pid: u32,
    socket_path: &Path,
    jail_root: Option<&Path>,
    vmm_bin: &Path,
    _jail_uid: Option<u32>,
) -> Result<(), String> {
    verify_live_vmm(pid, socket_path, jail_root, vmm_bin, &HashSet::new())
}

fn legacy_layout_drain_required(record: &VmRecord, reason: impl std::fmt::Display) -> OrchError {
    OrchError::Internal(format!(
        "legacy active VM {} has no runtime layout and cannot be inferred unambiguously ({reason}); drain required before upgrade",
        record.id
    ))
}

pub(crate) fn infer_legacy_nonjailed_runtime_layout(
    config: &Config,
    record: &VmRecord,
) -> Result<Option<VmRuntimeLayout>, OrchError> {
    if record.runtime_layout.is_some()
        || record.host_id != config.host_id
        || !matches!(
            record.status,
            VmStatus::Creating | VmStatus::Running | VmStatus::Paused | VmStatus::Suspended
        )
    {
        return Ok(None);
    }
    if config.vm_jail.is_some() {
        return Err(legacy_layout_drain_required(
            record,
            "the current host enables VM jails, but legacy rows only describe the pre-jail layout",
        ));
    }

    let socket_path = record
        .socket_path
        .as_deref()
        .map(PathBuf::from)
        .ok_or_else(|| {
            legacy_layout_drain_required(record, "the persisted control socket is missing")
        })?;
    let legacy_socket_name = format!("{}.sock", record.id);
    if socket_path.file_name().and_then(|name| name.to_str()) != Some(&legacy_socket_name) {
        return Err(legacy_layout_drain_required(
            record,
            format!(
                "persisted control socket {} is not the legacy UUID-scoped socket",
                socket_path.display()
            ),
        ));
    }
    let runtime_root = socket_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            legacy_layout_drain_required(record, "the persisted control socket has no runtime root")
        })?;
    let socket_metadata = std::fs::symlink_metadata(&socket_path).map_err(|error| {
        legacy_layout_drain_required(
            record,
            format!(
                "inspect persisted control socket {}: {error}",
                socket_path.display()
            ),
        )
    })?;
    if !socket_metadata.file_type().is_socket() {
        return Err(legacy_layout_drain_required(
            record,
            format!(
                "persisted control socket {} is not a Unix socket",
                socket_path.display()
            ),
        ));
    }
    infer_legacy_nonjailed_runtime_layout_platform(
        record,
        socket_path,
        runtime_root,
        socket_metadata,
        &config.vmm_bin,
    )
    .map(Some)
}

#[cfg(not(target_os = "linux"))]
fn infer_legacy_nonjailed_runtime_layout_platform(
    record: &VmRecord,
    _socket_path: PathBuf,
    _runtime_root: PathBuf,
    _socket_metadata: std::fs::Metadata,
    _vmm_bin: &Path,
) -> Result<VmRuntimeLayout, OrchError> {
    Err(legacy_layout_drain_required(
        record,
        "live process ownership verification requires Linux pidfds and /proc",
    ))
}

#[cfg(target_os = "linux")]
fn infer_legacy_nonjailed_runtime_layout_platform(
    record: &VmRecord,
    socket_path: PathBuf,
    runtime_root: PathBuf,
    socket_metadata: std::fs::Metadata,
    vmm_bin: &Path,
) -> Result<VmRuntimeLayout, OrchError> {
    let pid = record
        .pid
        .ok_or_else(|| legacy_layout_drain_required(record, "the persisted VMM PID is missing"))?;
    let _pidfd = pidfd_open(pid).map_err(|error| {
        legacy_layout_drain_required(record, format!("pin persisted VMM PID {pid}: {error}"))
    })?;
    let service_uid = unsafe { libc::geteuid() };
    let process_uid = std::fs::metadata(format!("/proc/{pid}"))
        .map_err(|error| {
            legacy_layout_drain_required(
                record,
                format!("inspect persisted VMM PID {pid}: {error}"),
            )
        })?
        .uid();
    if process_uid != service_uid || socket_metadata.uid() != service_uid {
        return Err(legacy_layout_drain_required(
            record,
            format!(
                "VMM PID {pid} and control socket {} are not owned by taritd uid {service_uid}",
                socket_path.display()
            ),
        ));
    }
    verify_legacy_nonjailed_vmm(pid, &socket_path, vmm_bin)
        .map_err(|reason| legacy_layout_drain_required(record, reason))?;

    if record.rootfs_path.as_deref().is_some_and(str::is_empty) {
        return Err(legacy_layout_drain_required(
            record,
            "the persisted rootfs path is empty",
        ));
    }
    let legacy_overlay = runtime_root
        .join("overlays")
        .join(format!("{}.cow", record.id));
    let overlay_path = if record.rootfs_path.is_some() {
        let metadata = std::fs::symlink_metadata(&legacy_overlay).map_err(|error| {
            legacy_layout_drain_required(
                record,
                format!(
                    "inspect legacy overlay {} derived from the persisted socket and rootfs: {error}",
                    legacy_overlay.display()
                ),
            )
        })?;
        if !metadata.file_type().is_file() {
            return Err(legacy_layout_drain_required(
                record,
                format!(
                    "legacy overlay {} is not a regular file",
                    legacy_overlay.display()
                ),
            ));
        }
        if metadata.uid() != unsafe { libc::geteuid() } {
            return Err(legacy_layout_drain_required(
                record,
                format!(
                    "legacy overlay {} is not owned by taritd",
                    legacy_overlay.display()
                ),
            ));
        }
        Some(legacy_overlay.display().to_string())
    } else {
        match std::fs::symlink_metadata(&legacy_overlay) {
            Ok(_) => {
                return Err(legacy_layout_drain_required(
                    record,
                    format!(
                        "legacy overlay {} exists although the persisted VM has no rootfs",
                        legacy_overlay.display()
                    ),
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(legacy_layout_drain_required(
                    record,
                    format!(
                        "inspect unexpected legacy overlay {}: {error}",
                        legacy_overlay.display()
                    ),
                ))
            }
        }
    };
    let mut artifact_paths = vec![socket_path.display().to_string()];
    if let Some(path) = &overlay_path {
        artifact_paths.push(path.clone());
    }
    Ok(VmRuntimeLayout {
        overlay_path,
        jail_path: None,
        artifact_paths,
    })
}

/// Pin the exact process instance behind `pid` with a pidfd. Once taritd holds
/// this descriptor the kernel keeps the PID from being recycled, so a later
/// SIGKILL through the pidfd can never land on an unrelated process that reused
/// the number. Re-adoption runs only on Linux hosts; the non-Linux stub exists
/// so the crate still builds on developer machines.
#[cfg(target_os = "linux")]
pub(crate) fn pidfd_open(pid: u32) -> std::io::Result<OwnedFd> {
    use std::os::fd::FromRawFd;
    if !valid_process_id(pid) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid positive process ID {pid}"),
        ));
    }
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as std::os::fd::RawFd) })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn pidfd_open(_pid: u32) -> std::io::Result<OwnedFd> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "pidfd requires Linux",
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadinessCheck {
    Boot,
    Resume,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VmDataVolumeConfig {
    pub id: Uuid,
    pub provider: String,
    pub size_bytes: u64,
    pub read_only: bool,
    pub generation: u64,
    /// The attached incarnation's key, from the row that attached it.
    pub backing_key: Option<Uuid>,
}

impl VmDataVolumeConfig {
    fn backing_name(&self) -> tarit_volume::BackingName {
        tarit_volume::BackingName {
            id: self.id,
            key: self.backing_key,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VmSpawnConfig {
    pub boot_memory_mib: Option<u64>,
    pub target_memory_mib: Option<u64>,
    pub memory_mib: u64,
    pub vcpus: u8,
    pub kernel_path: PathBuf,
    pub rootfs_path: Option<PathBuf>,
    pub cmdline: String,
    /// Mount the rootfs read-only (shared immutable base). Set from
    /// `Config::rootfs_read_only` so warm VMs and requests agree.
    pub read_only: bool,
    /// Desired host-enforced egress policy, installed before a cold boot
    /// starts and, for a restore, only after identity repair succeeds.
    /// The stored egress policy, which may name hosts, and the addresses it
    /// stands for.
    pub egress_declared: Vec<String>,
    pub egress_allowlist: Vec<String>,
    pub egress_allow_existing: bool,
    pub data_volumes: Vec<VmDataVolumeConfig>,
}

impl VmSpawnConfig {
    /// Rewrite asset paths without changing the requested VM resource shape.
    fn with_jail_paths(&self, rootfs_path: Option<PathBuf>) -> Self {
        Self {
            kernel_path: PathBuf::from(JAIL_KERNEL_PATH),
            rootfs_path,
            ..self.clone()
        }
    }

    pub(crate) fn resource_shape(&self) -> ResourceShape {
        ResourceShape::new(self.vcpus, self.memory_mib)
    }

    pub fn from_defaults(config: &Config, req: &tarit_types::CreateVmRequest) -> Self {
        let boot_volume = crate::volume_mounts::has_root(&req.volumes);
        let rootfs_path = match &req.rootfs_path {
            _ if boot_volume => None,
            Some(s) if s.is_empty() => None,
            Some(s) => Some(PathBuf::from(s)),
            None => Some(config.rootfs.clone()),
        };
        let cmdline = req.cmdline.clone().unwrap_or_else(|| {
            if rootfs_path.is_some() || boot_volume {
                DEFAULT_CMDLINE.to_string()
            } else {
                "console=ttyS0 panic=1".to_string()
            }
        });
        Self {
            boot_memory_mib: req.boot_memory_mib,
            target_memory_mib: None,
            memory_mib: req.memory_mib,
            vcpus: req.vcpus,
            kernel_path: req
                .kernel_path
                .as_ref()
                .map(PathBuf::from)
                .unwrap_or_else(|| config.kernel.clone()),
            rootfs_path,
            cmdline,
            read_only: config.rootfs_read_only,
            egress_declared: Vec::new(),
            egress_allowlist: Vec::new(),
            egress_allow_existing: false,
            data_volumes: Vec::new(),
        }
    }

    /// Build the spawn config for a warm-pool class (rootfs falls back to the
    /// host default). Must resolve to the same fields `from_defaults` would for
    /// an equivalent request, so a warm VM can be matched to a create request.
    pub fn from_warm_class(config: &Config, class: &WarmClass) -> Self {
        let rootfs_path = Some(
            class
                .rootfs
                .clone()
                .unwrap_or_else(|| config.rootfs.clone()),
        );
        Self {
            boot_memory_mib: None,
            target_memory_mib: None,
            memory_mib: class.memory_mib,
            vcpus: class.vcpus,
            kernel_path: config.kernel.clone(),
            rootfs_path,
            cmdline: DEFAULT_CMDLINE.to_string(),
            read_only: config.rootfs_read_only,
            egress_declared: Vec::new(),
            egress_allowlist: Vec::new(),
            egress_allow_existing: false,
            data_volumes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct RunningVm {
    pid: u32,
    socket_path: PathBuf,
    process: ManagedProcess,
    net: Option<NetAlloc>,
    /// Serializes operations whose VMM side effect and control-plane status
    /// must be observed as one transition. The gate is owned by the runtime
    /// entry, so deleting a VM also removes the only registry reference.
    operation_gate: Arc<AsyncMutex<()>>,
    execution: Arc<Mutex<ExecutionControl>>,
    /// VMM-visible path of the full snapshot this runtime last wrote or was
    /// restored from. Passed as the next snapshot's base so the VMM pauses
    /// only for pages changed since; the VMM verifies it is exactly that
    /// snapshot and otherwise takes an ordinary full snapshot.
    checkpoint_base: Arc<std::sync::Mutex<Option<String>>>,
}

impl RunningVm {
    fn new(pid: u32, socket_path: PathBuf, process: ManagedProcess, net: Option<NetAlloc>) -> Self {
        Self {
            pid,
            socket_path,
            process,
            net,
            operation_gate: Arc::new(AsyncMutex::new(())),
            execution: Arc::new(Mutex::new(ExecutionControl::default())),
            checkpoint_base: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    fn execution_cancelled_for_delete(&self) -> bool {
        self.execution
            .lock()
            .map(|execution| execution.deleting)
            .unwrap_or(false)
    }

    fn set_checkpoint_base(&self, path: Option<String>) {
        if let Ok(mut base) = self.checkpoint_base.lock() {
            *base = path;
        }
    }
}

#[derive(Debug, Default)]
struct ExecutionControl {
    deleting: bool,
    active: Option<Arc<tarit_vmm_client::RequestCancellation>>,
}

pub(crate) struct ExecutionGuard {
    // Drop clears the active registration before fields release this gate,
    // including when the blocking worker unwinds.
    _operation: tokio::sync::OwnedMutexGuard<()>,
    control: Arc<Mutex<ExecutionControl>>,
    cancellation: Arc<tarit_vmm_client::RequestCancellation>,
}

impl Drop for ExecutionGuard {
    fn drop(&mut self) {
        if let Ok(mut control) = self.control.lock() {
            control.active = None;
        }
    }
}

#[derive(Default)]
struct NetworkLeaseState {
    active: usize,
    pending_teardown: Option<NetAlloc>,
    teardown_in_progress: bool,
}

impl NetworkLeaseState {
    fn acquire(&mut self) {
        self.active += 1;
    }

    fn defer_teardown(&mut self, allocation: NetAlloc) -> Option<NetAlloc> {
        if self.active == 0 {
            Some(allocation)
        } else {
            self.pending_teardown = Some(allocation);
            None
        }
    }

    fn release(&mut self) -> Option<NetAlloc> {
        self.active = self.active.saturating_sub(1);
        if self.active != 0 {
            return None;
        }
        let teardown = self.pending_teardown.take();
        self.teardown_in_progress = teardown.is_some();
        teardown
    }

    fn teardown_in_progress(&self) -> bool {
        self.teardown_in_progress
    }

    fn complete_teardown(&mut self) {
        self.teardown_in_progress = false;
    }
}

pub(crate) struct NetworkLease {
    supervisor: Arc<VmmSupervisor>,
    id: Uuid,
    allocation: NetAlloc,
}

impl NetworkLease {
    pub(crate) fn allocation(&self) -> &NetAlloc {
        &self.allocation
    }
}

impl Drop for NetworkLease {
    fn drop(&mut self) {
        self.supervisor.release_network_lease(self.id);
    }
}

type RuntimeDeathObservation = (tarit_types::Timestamp, Instant);

#[derive(Debug, Clone)]
struct ManagedProcess {
    pid: u32,
    handle: ProcessHandle,
    stopped_at: Arc<Mutex<Option<RuntimeDeathObservation>>>,
}

/// How the supervisor can terminate a VMM. A freshly spawned VMM is a child of
/// this process and is reaped through its `Child` handle. A VMM re-adopted after
/// a taritd restart was reparented to init, so taritd can only signal it by PID.
#[derive(Debug, Clone)]
enum ProcessHandle {
    Owned(Arc<Mutex<Child>>),
    Adopted(Arc<OwnedFd>),
}

#[derive(Debug)]
enum ReadoptFailure {
    Unadoptable(String),
    Fatal(String),
}

#[derive(Debug, Clone)]
pub(crate) struct ReadoptWarning {
    pub(crate) id: Uuid,
    pub(crate) reason: String,
}

impl std::fmt::Display for ReadoptFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unadoptable(reason) | Self::Fatal(reason) => formatter.write_str(reason),
        }
    }
}

/// A golden artifact claimed by the supervisor after the builder VMM releases
/// its exact scratch token. The open descriptor protects it from VMM GC while
/// it remains reusable.
#[derive(Debug)]
struct OwnedArtifact {
    path: PathBuf,
    identity: ScratchIdentity,
    _file: File,
}

const JAIL_MARKER_VERSION: u32 = 1;
const JAIL_BASE_MARKER_VERSION: u32 = 1;
const JAIL_VMM_BINARY: &str = "vmm";
const JAIL_SOCKET_PATH: &str = "/run/vmm.sock";
const JAIL_KERNEL_PATH: &str = "/assets/kernel";
const JAIL_ROOTFS_PATH: &str = "/assets/rootfs";
const JAIL_RESTORE_PATH: &str = "/assets/restore.ram";
const JAIL_RESTORE_INTEGRITY_PATH: &str = "/assets/restore.integrity";

fn jail_restore_overlay_path(id: Uuid) -> String {
    format!("/assets/restored-rootfs-{id}.cow")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JailMarker {
    version: u32,
    vm_id: Uuid,
    uid: u32,
    gid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JailBaseMarker {
    version: u32,
    uid: u32,
}

#[derive(Debug, Clone)]
struct JailLease {
    root: PathBuf,
    uid: u32,
    gid: u32,
}

#[derive(Default)]
struct JailLeaseState {
    by_vm: HashMap<Uuid, JailLease>,
    by_slot: HashMap<u32, Uuid>,
}

struct JailManager {
    config: crate::config::VmJailConfig,
    assets: crate::jail_assets::JailAssets,
    state: Mutex<JailLeaseState>,
}

impl JailManager {
    fn new(config: crate::config::VmJailConfig) -> Result<Self, OrchError> {
        ensure_private_jail_base(&config.base_dir)?;
        #[cfg(target_os = "linux")]
        ensure_exec_capable_jail_base(&config.base_dir)?;
        let mut state = JailLeaseState::default();
        for entry in std::fs::read_dir(&config.base_dir).map_err(|error| {
            OrchError::Internal(format!(
                "scan VM jail base {}: {error}",
                config.base_dir.display()
            ))
        })? {
            let entry = entry.map_err(|error| {
                OrchError::Internal(format!(
                    "scan VM jail base {}: {error}",
                    config.base_dir.display()
                ))
            })?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let file_type = entry.file_type().map_err(|error| {
                OrchError::Internal(format!(
                    "inspect VM jail entry {}: {error}",
                    entry.path().display()
                ))
            })?;
            if name
                .strip_prefix(".tarit-stage-")
                .and_then(|id| Uuid::parse_str(id).ok())
                .is_some()
            {
                if !file_type.is_dir() || file_type.is_symlink() {
                    return Err(OrchError::Internal(format!(
                        "VM jail staging entry {} must be a real directory, not a symlink",
                        entry.path().display()
                    )));
                }
                std::fs::remove_dir_all(entry.path()).map_err(|error| {
                    OrchError::Internal(format!(
                        "remove interrupted VM jail staging entry {}: {error}",
                        entry.path().display()
                    ))
                })?;
                continue;
            }
            let Some(vm_id) = name
                .strip_prefix("tarit-")
                .and_then(|id| Uuid::parse_str(id).ok())
            else {
                continue;
            };
            if !file_type.is_dir() || file_type.is_symlink() {
                return Err(OrchError::Internal(format!(
                    "VM jail entry {} must be a real directory, not a symlink",
                    entry.path().display()
                )));
            }
            let root = entry.path();
            let marker = read_jail_marker(&root)?;
            if marker.version != JAIL_MARKER_VERSION || marker.vm_id != vm_id {
                return Err(OrchError::Internal(format!(
                    "invalid VM jail marker in {}",
                    root.display()
                )));
            }
            let uid_slot = marker.uid.checked_sub(config.uid_base);
            let gid_slot = marker.gid.checked_sub(config.gid_base);
            let Some(slot) = uid_slot.filter(|slot| Some(*slot) == gid_slot) else {
                return Err(OrchError::Internal(format!(
                    "VM jail {} has an identity outside the configured paired UID/GID range",
                    root.display()
                )));
            };
            if slot >= config.id_count || state.by_slot.insert(slot, vm_id).is_some() {
                return Err(OrchError::Internal(format!(
                    "VM jail {} has a duplicate or out-of-range identity lease",
                    root.display()
                )));
            }
            state.by_vm.insert(
                vm_id,
                JailLease {
                    root,
                    uid: marker.uid,
                    gid: marker.gid,
                },
            );
        }
        let assets = crate::jail_assets::JailAssets::open(&config.base_dir).map_err(|error| {
            OrchError::Internal(format!(
                "prepare shared files in VM jail base {}: {error}",
                config.base_dir.display()
            ))
        })?;
        Ok(Self {
            config,
            assets,
            state: Mutex::new(state),
        })
    }

    fn root_for(&self, id: Uuid) -> PathBuf {
        self.config.base_dir.join(format!("tarit-{id}"))
    }

    fn lease(&self, id: Uuid) -> Result<JailLease, OrchError> {
        let poisoned = |_| OrchError::Internal("VM jail lease lock poisoned".into());
        let mut state = self.state.lock().map_err(poisoned)?;
        if let Some(lease) = state.by_vm.get(&id) {
            return Ok(lease.clone());
        }
        if state.by_slot.values().any(|owner| *owner == id) {
            return Err(OrchError::Conflict(format!(
                "VM jail of {id} is already being created"
            )));
        }
        let slot = (0..self.config.id_count)
            .find(|slot| !state.by_slot.contains_key(slot))
            .ok_or_else(|| OrchError::Overloaded {
                message: "VM jail UID/GID lease range exhausted".into(),
                retry_after_secs: 1,
            })?;
        let uid = self
            .config
            .uid_base
            .checked_add(slot)
            .ok_or_else(|| OrchError::Internal("VM jail UID lease overflow".into()))?;
        let gid = self
            .config
            .gid_base
            .checked_add(slot)
            .ok_or_else(|| OrchError::Internal("VM jail GID lease overflow".into()))?;
        // The slot is taken from here on. Publishing the jail waits for the
        // disk, which other launches need not do.
        state.by_slot.insert(slot, id);
        drop(state);
        let published = self.publish_root(id, uid, gid);
        let mut state = self.state.lock().map_err(poisoned)?;
        match published {
            Ok(root) => {
                let lease = JailLease { root, uid, gid };
                state.by_vm.insert(id, lease.clone());
                Ok(lease)
            }
            Err(error) => {
                state.by_slot.remove(&slot);
                Err(error)
            }
        }
    }

    /// Create the directory of a new jail with its marker, durably: a restart
    /// after a crash of the host reads the markers of all jails it finds.
    fn publish_root(&self, id: Uuid, uid: u32, gid: u32) -> Result<PathBuf, OrchError> {
        let root = self.root_for(id);
        if root.exists() {
            return Err(OrchError::Internal(format!(
                "VM jail {} already exists without an active lease",
                root.display()
            )));
        }
        let staging = self
            .config
            .base_dir
            .join(format!(".tarit-stage-{}", Uuid::new_v4()));
        std::fs::create_dir(&staging).map_err(|error| {
            OrchError::Internal(format!(
                "create VM jail staging directory {}: {error}",
                staging.display()
            ))
        })?;
        if let Err(error) =
            std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755))
        {
            let _ = std::fs::remove_dir(&staging);
            return Err(OrchError::Internal(format!(
                "protect VM jail staging directory {}: {error}",
                staging.display()
            )));
        }
        let marker = JailMarker {
            version: JAIL_MARKER_VERSION,
            vm_id: id,
            uid,
            gid,
        };
        if let Err(error) = write_jail_marker(&staging, &marker) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(error);
        }
        if let Err(error) = std::fs::rename(&staging, &root) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(OrchError::Internal(format!(
                "publish VM jail {}: {error}",
                root.display()
            )));
        }
        if let Err(error) =
            File::open(&self.config.base_dir).and_then(|directory| directory.sync_all())
        {
            let _ = std::fs::remove_dir_all(&root);
            return Err(OrchError::Internal(format!(
                "sync VM jail base {} after publishing {}: {error}",
                self.config.base_dir.display(),
                root.display()
            )));
        }
        Ok(root)
    }

    fn identity(&self, id: Uuid) -> Result<Option<(u32, u32)>, OrchError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| OrchError::Internal("VM jail lease lock poisoned".into()))?
            .by_vm
            .get(&id)
            .map(|lease| (lease.uid, lease.gid)))
    }

    fn ids(&self) -> Result<Vec<Uuid>, OrchError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| OrchError::Internal("VM jail lease lock poisoned".into()))?
            .by_vm
            .keys()
            .copied()
            .collect())
    }

    #[cfg(target_os = "linux")]
    fn uids(&self) -> Result<HashSet<u32>, OrchError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| OrchError::Internal("VM jail lease lock poisoned".into()))?
            .by_vm
            .values()
            .map(|lease| lease.uid)
            .collect())
    }

    fn release(&self, id: Uuid) -> Result<(), OrchError> {
        let lease = self
            .state
            .lock()
            .map_err(|_| OrchError::Internal("VM jail lease lock poisoned".into()))?
            .by_vm
            .get(&id)
            .cloned();
        let Some(lease) = lease else {
            return Ok(());
        };
        let marker = read_jail_marker(&lease.root)?;
        if marker.vm_id != id || marker.uid != lease.uid || marker.gid != lease.gid {
            return Err(OrchError::Internal(format!(
                "refuse to remove VM jail {} after marker identity changed",
                lease.root.display()
            )));
        }
        match std::fs::remove_dir_all(&lease.root) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(OrchError::Internal(format!(
                    "remove VM jail {}: {error}",
                    lease.root.display()
                )))
            }
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| OrchError::Internal("VM jail lease lock poisoned".into()))?;
        state.by_vm.remove(&id);
        state.by_slot.retain(|_, owner| *owner != id);
        Ok(())
    }

    fn reconcile_present(&self) -> Result<(), OrchError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| OrchError::Internal("VM jail lease lock poisoned".into()))?;
        let removed = state
            .by_vm
            .iter()
            .filter_map(|(id, lease)| (!lease.root.exists()).then_some(*id))
            .collect::<Vec<_>>();
        for id in removed {
            state.by_vm.remove(&id);
            state.by_slot.retain(|_, owner| *owner != id);
        }
        Ok(())
    }
}

fn ensure_private_jail_base(path: &Path) -> Result<(), OrchError> {
    validate_jail_base_path(path)?;
    let mut directory = File::open("/").map_err(|error| {
        OrchError::Internal(format!("open filesystem root for jail base: {error}"))
    })?;
    let mut shown = PathBuf::from("/");
    ensure_trusted_jail_ancestor(&directory, &shown)?;
    let components = path
        .components()
        .filter_map(|component| match component {
            Component::RootDir => None,
            Component::Normal(name) => Some(name.to_owned()),
            _ => unreachable!("validated jail path contains only root and normal components"),
        })
        .collect::<Vec<_>>();
    for component in &components {
        let name = std::ffi::CString::new(component.as_bytes()).map_err(|_| {
            OrchError::Internal(format!("VM jail base contains NUL: {}", path.display()))
        })?;
        let mut fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(OrchError::Internal(format!(
                    "open VM jail base component {} without following symlinks: {error}",
                    component.to_string_lossy()
                )));
            }
            if unsafe { libc::mkdirat(directory.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                return Err(OrchError::Internal(format!(
                    "create private VM jail base component {}: {}",
                    component.to_string_lossy(),
                    std::io::Error::last_os_error()
                )));
            }
            fd = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(OrchError::Internal(format!(
                    "open newly created VM jail base component {}: {}",
                    component.to_string_lossy(),
                    std::io::Error::last_os_error()
                )));
            }
        }
        // SAFETY: fd is a unique successful openat result and ownership moves
        // into File immediately.
        directory = unsafe { File::from_raw_fd(fd) };
        shown.push(component);
        if shown != path {
            ensure_trusted_jail_ancestor(&directory, &shown)?;
        }
    }

    let metadata = directory.metadata().map_err(|error| {
        OrchError::Internal(format!("inspect VM jail base {}: {error}", path.display()))
    })?;
    let expected_uid = unsafe { libc::geteuid() };
    if !metadata.is_dir() || metadata.uid() != expected_uid || metadata.mode() & 0o077 != 0 {
        return Err(OrchError::Internal(format!(
            "VM jail base {} must be a private directory owned by uid {expected_uid}; existing host paths are never chmodded or claimed",
            path.display()
        )));
    }
    if is_mount_root(path, &metadata)? {
        return Err(OrchError::Internal(format!(
            "VM jail base {} must not be a filesystem mount root",
            path.display()
        )));
    }
    claim_or_validate_jail_base(path, expected_uid)
}

/// Each jailed VMM runs a private copy staged in its jail, so the jail base
/// must not be on a `noexec` mount. Refuse at startup instead of failing
/// every create and wake.
#[cfg(target_os = "linux")]
fn ensure_exec_capable_jail_base(path: &Path) -> Result<(), OrchError> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        OrchError::Internal(format!("VM jail base contains NUL: {}", path.display()))
    })?;
    // SAFETY: statvfs writes only into the zeroed struct passed to it.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return Err(OrchError::Internal(format!(
            "inspect VM jail base filesystem {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    if stat.f_flag & libc::ST_NOEXEC != 0 {
        return Err(OrchError::Internal(format!(
            "VM jail base {} is on a noexec mount; jailed VMMs execute a verified copy staged in their jail, so choose a base on a filesystem that permits execution",
            path.display()
        )));
    }
    Ok(())
}

/// Every directory above the jail base must be owned by root or taritd's user
/// and not writable by other users, so no other account can rename the path
/// that taritd stages into. A sticky directory such as /tmp is accepted: other
/// users cannot rename entries in it that they do not own.
fn ensure_trusted_jail_ancestor(directory: &File, shown: &Path) -> Result<(), OrchError> {
    let metadata = directory.metadata().map_err(|error| {
        OrchError::Internal(format!(
            "inspect VM jail base ancestor {}: {error}",
            shown.display()
        ))
    })?;
    let euid = unsafe { libc::geteuid() };
    let owned = metadata.uid() == 0 || metadata.uid() == euid;
    let others_can_rename = metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0;
    if !owned || others_can_rename {
        return Err(OrchError::Internal(format!(
            "VM jail base ancestor {} must be owned by root or uid {euid} and not writable by other users",
            shown.display()
        )));
    }
    Ok(())
}

fn validate_jail_base_path(path: &Path) -> Result<(), OrchError> {
    if !path.is_absolute() {
        return Err(OrchError::Internal(
            "VM jail base must be an absolute dedicated directory".into(),
        ));
    }
    if path
        .components()
        .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
    {
        return Err(OrchError::Internal(format!(
            "VM jail base {} contains a non-normal path component",
            path.display()
        )));
    }
    const PROTECTED_ROOTS: &[&str] = &[
        "/",
        "/Applications",
        "/boot",
        "/dev",
        "/etc",
        "/home",
        "/Library",
        "/media",
        "/mnt",
        "/opt",
        "/private",
        "/proc",
        "/root",
        "/run",
        "/srv",
        "/sys",
        "/System",
        "/tmp",
        "/Users",
        "/usr",
        "/var",
        "/Volumes",
    ];
    if PROTECTED_ROOTS
        .iter()
        .any(|protected| path == Path::new(protected))
    {
        return Err(OrchError::Internal(format!(
            "VM jail base {} is a protected broad host path; configure a dedicated child directory",
            path.display()
        )));
    }
    Ok(())
}

fn claim_or_validate_jail_base(path: &Path, expected_uid: u32) -> Result<(), OrchError> {
    use std::io::{Read as _, Write as _};

    let marker_path = path.join(".tarit-jail-base.json");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    match options.open(&marker_path) {
        Ok(mut marker_file) => {
            let metadata = marker_file.metadata().map_err(|error| {
                OrchError::Internal(format!(
                    "inspect VM jail base marker {}: {error}",
                    marker_path.display()
                ))
            })?;
            if !metadata.is_file()
                || metadata.uid() != expected_uid
                || metadata.nlink() != 1
                || metadata.mode() & 0o077 != 0
            {
                return Err(OrchError::Internal(format!(
                    "unsafe VM jail base marker {}",
                    marker_path.display()
                )));
            }
            let mut body = Vec::new();
            marker_file.read_to_end(&mut body).map_err(|error| {
                OrchError::Internal(format!(
                    "read VM jail base marker {}: {error}",
                    marker_path.display()
                ))
            })?;
            let marker: JailBaseMarker = serde_json::from_slice(&body).map_err(|error| {
                OrchError::Internal(format!(
                    "parse VM jail base marker {}: {error}",
                    marker_path.display()
                ))
            })?;
            if marker.version != JAIL_BASE_MARKER_VERSION || marker.uid != expected_uid {
                return Err(OrchError::Internal(format!(
                    "VM jail base marker {} does not match this Tarit identity",
                    marker_path.display()
                )));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut entries = std::fs::read_dir(path).map_err(|error| {
                OrchError::Internal(format!(
                    "scan unclaimed VM jail base {}: {error}",
                    path.display()
                ))
            })?;
            if entries
                .next()
                .transpose()
                .map_err(|error| {
                    OrchError::Internal(format!(
                        "scan unclaimed VM jail base {}: {error}",
                        path.display()
                    ))
                })?
                .is_some()
            {
                return Err(OrchError::Internal(format!(
                    "refuse to claim non-empty existing VM jail base {} without a Tarit ownership marker",
                    path.display()
                )));
            }
            let marker = JailBaseMarker {
                version: JAIL_BASE_MARKER_VERSION,
                uid: expected_uid,
            };
            let mut marker_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&marker_path)
                .map_err(|error| {
                    OrchError::Internal(format!("claim VM jail base {}: {error}", path.display()))
                })?;
            marker_file
                .write_all(&serde_json::to_vec(&marker).map_err(|error| {
                    OrchError::Internal(format!("encode VM jail base marker: {error}"))
                })?)
                .and_then(|_| marker_file.sync_all())
                .map_err(|error| {
                    OrchError::Internal(format!(
                        "persist VM jail base marker {}: {error}",
                        marker_path.display()
                    ))
                })?;
            File::open(path)
                .and_then(|directory| directory.sync_all())
                .map_err(|error| {
                    OrchError::Internal(format!("sync VM jail base {}: {error}", path.display()))
                })
        }
        Err(error) => Err(OrchError::Internal(format!(
            "open VM jail base marker {}: {error}",
            marker_path.display()
        ))),
    }
}

// Off Linux the mount-table scan is compiled out, which leaves an `if` that
// clippy (1.100+) reads as a needless bool; the Linux shape is intentional.
#[cfg_attr(not(target_os = "linux"), allow(clippy::needless_bool))]
fn is_mount_root(path: &Path, metadata: &std::fs::Metadata) -> Result<bool, OrchError> {
    let parent = path.parent().ok_or_else(|| {
        OrchError::Internal(format!("VM jail base {} has no parent", path.display()))
    })?;
    let parent_metadata = std::fs::metadata(parent).map_err(|error| {
        OrchError::Internal(format!(
            "inspect VM jail base parent {}: {error}",
            parent.display()
        ))
    })?;
    if metadata.dev() != parent_metadata.dev() {
        return Ok(true);
    }
    #[cfg(target_os = "linux")]
    {
        let target = path.as_os_str().as_bytes();
        let mountinfo = std::fs::read("/proc/self/mountinfo").map_err(|error| {
            OrchError::Internal(format!(
                "read mount table for VM jail base validation: {error}"
            ))
        })?;
        for line in mountinfo.split(|byte| *byte == b'\n') {
            let mut fields = line.split(|byte| *byte == b' ');
            let mount_point = fields.nth(4).unwrap_or_default();
            if decode_mountinfo_field(mount_point) == target {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(any(target_os = "linux", test))]
fn decode_mountinfo_field(field: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(field.len());
    let mut index = 0;
    while index < field.len() {
        if field[index] == b'\\' && index + 3 < field.len() {
            let digits = &field[index + 1..index + 4];
            if digits.iter().all(|digit| matches!(digit, b'0'..=b'7')) {
                decoded.push((digits[0] - b'0') * 64 + (digits[1] - b'0') * 8 + (digits[2] - b'0'));
                index += 4;
                continue;
            }
        }
        decoded.push(field[index]);
        index += 1;
    }
    decoded
}

fn write_jail_marker(root: &Path, marker: &JailMarker) -> Result<(), OrchError> {
    use std::io::Write as _;

    let path = root.join(".tarit-jail.json");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|error| {
            OrchError::Internal(format!("create VM jail marker {}: {error}", path.display()))
        })?;
    let body = serde_json::to_vec(marker)
        .map_err(|error| OrchError::Internal(format!("encode VM jail marker: {error}")))?;
    file.write_all(&body)
        .and_then(|_| file.sync_all())
        .map_err(|error| {
            OrchError::Internal(format!(
                "persist VM jail marker {}: {error}",
                path.display()
            ))
        })?;
    File::open(root)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| {
            OrchError::Internal(format!(
                "sync VM jail directory {}: {error}",
                root.display()
            ))
        })
}

fn read_jail_marker(root: &Path) -> Result<JailMarker, OrchError> {
    use std::io::Read as _;

    let path = root.join(".tarit-jail.json");
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|error| {
            OrchError::Internal(format!("read VM jail marker {}: {error}", path.display()))
        })?;
    let metadata = file.metadata().map_err(|error| {
        OrchError::Internal(format!(
            "inspect VM jail marker {}: {error}",
            path.display()
        ))
    })?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
    {
        return Err(OrchError::Internal(format!(
            "unsafe VM jail marker {}",
            path.display()
        )));
    }
    let mut body = Vec::new();
    file.read_to_end(&mut body).map_err(|error| {
        OrchError::Internal(format!("read VM jail marker {}: {error}", path.display()))
    })?;
    serde_json::from_slice(&body).map_err(|error| {
        OrchError::Internal(format!("parse VM jail marker {}: {error}", path.display()))
    })
}

#[derive(Debug)]
struct PreparedRuntime {
    host_socket: PathBuf,
    socket_argument: PathBuf,
    vm_config: VmSpawnConfig,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    host_rootfs: Option<PathBuf>,
    host_overlay: Option<PathBuf>,
    guest_overlay: Option<String>,
    guest_snapshot: Option<String>,
    data_volumes: Vec<PreparedBlockAttachment>,
    jail: Option<JailLease>,
    /// Verified jail directory through which the staged VMM is executed.
    vmm_directory: Option<File>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CgroupLimitPlan {
    cpu_max: Option<String>,
    cpu_weight: Option<u64>,
    memory_max: Option<u64>,
    pids_max: Option<u64>,
    io_weight: Option<u64>,
    io_max: Option<String>,
    cpuset_cpus: Option<String>,
    cpuset_mems: Option<String>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl CgroupLimitPlan {
    fn entries(&self) -> Vec<(&'static str, String)> {
        [
            self.cpuset_mems
                .as_ref()
                .map(|value| ("cpuset.mems", value.clone())),
            self.cpuset_cpus
                .as_ref()
                .map(|value| ("cpuset.cpus", value.clone())),
            self.cpu_max
                .as_ref()
                .map(|value| ("cpu.max", value.clone())),
            self.cpu_weight
                .map(|value| ("cpu.weight", value.to_string())),
            self.memory_max
                .map(|value| ("memory.max", value.to_string())),
            self.pids_max.map(|value| ("pids.max", value.to_string())),
            self.io_weight.map(|value| ("io.weight", value.to_string())),
            self.io_max.as_ref().map(|value| ("io.max", value.clone())),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

impl OwnedArtifact {
    fn capture(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        let mut options = OpenOptions::new();
        options.read(true).custom_flags(libc::O_NOFOLLOW);
        let file = options.open(&path)?;
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            ));
        }
        Ok(Self {
            identity: scratch_identity_from_metadata(&metadata),
            path,
            _file: file,
        })
    }

    fn create_private(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let file = options.open(&path)?;
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            ));
        }
        Ok(Self {
            identity: scratch_identity_from_metadata(&metadata),
            path,
            _file: file,
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn identity(&self) -> ScratchIdentity {
        self.identity.clone()
    }

    fn matches(&self, path: &Path, identity: &ScratchIdentity) -> bool {
        self.path == path && &self.identity == identity
    }

    fn remove(&self) -> std::io::Result<bool> {
        let metadata = match std::fs::symlink_metadata(&self.path) {
            Ok(metadata) if metadata.file_type().is_file() => metadata,
            Ok(_) => return Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        if scratch_identity_from_metadata(&metadata) != self.identity {
            return Ok(false);
        }
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn publish(&mut self, destination: &Path) -> std::io::Result<()> {
        std::fs::rename(&self.path, destination)?;
        self.path = destination.to_path_buf();
        let parent = destination.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} has no parent directory", destination.display()),
            )
        })?;
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        options.open(parent)?.sync_all()
    }
}

/// A RAM snapshot and its snapshot-owned disk upper. Open descriptors pin the
/// exact files until the ownership row is durable; dropping an uncommitted
/// bundle removes only those exact inodes.
pub(crate) struct SnapshotBundle {
    snapshot_path: String,
    overlay_path: Option<String>,
    live_stats: Option<tarit_proto::LiveSnapshotStats>,
    artifacts: Vec<OwnedArtifact>,
    /// VMM-generated hashes for the exact live RAM artifact. This temporary
    /// sidecar is consumed when the durable manifest is created and never
    /// becomes a public artifact itself.
    precomputed_integrity: Option<OwnedArtifact>,
    in_progress_artifacts: Arc<Mutex<HashSet<PathBuf>>>,
    registered_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SnapshotIntegrity {
    pub(crate) content_digest: String,
    pub(crate) size_bytes: u64,
    /// Space the files counted in `size_bytes` take on disk, if known.
    pub(crate) allocated_bytes: Option<u64>,
    pub(crate) chunk_size_bytes: u64,
    pub(crate) chunk_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedSnapshotIntegrity {
    pub(crate) manifest_path: String,
    pub(crate) manifest_sha256: String,
    overlay: Option<tarit_proto::ArtifactIntegrity>,
    chunk_size: u64,
    /// The disk file whose bytes were found to match `overlay`, as it was then.
    /// `None` when it was too new, or changed, for that to be told later.
    verified_disk: Option<FileIdentity>,
}

/// An operator golden: the only VM state taritd hands to more than one tenant.
///
/// The type itself is the marker. Its fields are private to this module and
/// the only constructor is [`VmmSupervisor::create_golden`], which cold-boots
/// a warm class from an operator-provided rootfs and runs the operator's
/// prewarm command before any tenant can reach the VM. A tenant snapshot
/// (`SnapshotRecord`) can never become one, so customer-derived RAM or disk
/// only restores into its own tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OperatorGolden {
    snapshot_path: String,
    overlay_path: Option<String>,
}

impl OperatorGolden {
    pub(crate) fn snapshot_path(&self) -> &str {
        &self.snapshot_path
    }

    pub(crate) fn overlay_path(&self) -> Option<&str> {
        self.overlay_path.as_deref()
    }

    fn into_restore_parts(self) -> (String, RestoreOverlay) {
        let overlay = self
            .overlay_path
            .map(PathBuf::from)
            .map(RestoreOverlay::Seeded)
            .unwrap_or(RestoreOverlay::None);
        (self.snapshot_path, overlay)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RestoreOverlay {
    None,
    Seeded(PathBuf),
}

/// A private file of a restore, its disk upper or its jail's copy of the
/// memory image, being copied from the snapshot on a thread of its own.
/// Dropping it unfinished requests cancellation, joins the writer, and removes
/// its output before runtime/jail cleanup proceeds.
struct FileSeeding {
    destination: PathBuf,
    thread: Option<std::thread::JoinHandle<Result<(), OrchError>>>,
    spawn_error: Option<OrchError>,
    keep: bool,
    cancellation: Arc<SeedCancellation>,
}

struct SeedCancellation {
    requested: AtomicBool,
    boot: Option<Arc<BootControl>>,
}

impl SeedCancellation {
    fn check(&self) -> std::io::Result<()> {
        if self.requested.load(Ordering::Acquire)
            || self.boot.as_ref().is_some_and(|boot| boot.is_cancelled())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "copying a restore file was cancelled",
            ));
        }
        Ok(())
    }
}

impl FileSeeding {
    fn start(
        source: PathBuf,
        destination: PathBuf,
        jail_owner: Option<(u32, u32)>,
        integrity: Option<tarit_proto::ArtifactIntegrity>,
        chunk_size: u64,
        verified_source: Option<FileIdentity>,
        boot: Option<Arc<BootControl>>,
    ) -> Self {
        let target = destination.clone();
        Self::spawn(destination, boot, move |cancellation| {
            seed_restore_overlay(
                &source,
                &target,
                jail_owner,
                integrity.as_ref(),
                chunk_size,
                verified_source,
                cancellation,
            )
        })
    }

    /// Run `write`, which creates `destination`.
    fn spawn(
        destination: PathBuf,
        boot: Option<Arc<BootControl>>,
        write: impl FnOnce(&SeedCancellation) -> Result<(), OrchError> + Send + 'static,
    ) -> Self {
        let cancellation = Arc::new(SeedCancellation {
            requested: AtomicBool::new(false),
            boot,
        });
        let worker_cancellation = Arc::clone(&cancellation);
        let spawned = std::thread::Builder::new()
            .name("seed-restore".into())
            .spawn(move || write(&worker_cancellation));
        let (thread, spawn_error) = match spawned {
            Ok(thread) => {
                #[cfg(test)]
                note_overlay_writer(1);
                (Some(thread), None)
            }
            Err(error) => (
                None,
                Some(OrchError::Internal(format!(
                    "start copying a restore file: {error}"
                ))),
            ),
        };
        Self {
            destination,
            thread,
            spawn_error,
            keep: false,
            cancellation,
        }
    }

    /// Wait for the copy and return how it went; a complete one is kept.
    fn finish(mut self) -> Result<(), OrchError> {
        if let Some(error) = self.spawn_error.take() {
            return Err(error);
        }
        let joined = self.thread.take().map(std::thread::JoinHandle::join);
        #[cfg(test)]
        if joined.is_some() {
            note_overlay_writer(-1);
        }
        let result = match joined {
            Some(Ok(result)) => result,
            Some(Err(_)) => Err(OrchError::Internal(
                "copying a restore file panicked".into(),
            )),
            None => Err(OrchError::Internal("a restore file was not copied".into())),
        };
        self.keep = result.is_ok();
        result
    }
}

impl Drop for FileSeeding {
    fn drop(&mut self) {
        self.cancellation.requested.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
            #[cfg(test)]
            note_overlay_writer(-1);
        }
        if !self.keep {
            if let Err(error) = remove_file_if_present(&self.destination) {
                tracing::warn!(
                    path = %self.destination.display(),
                    %error,
                    "remove unused restore file"
                );
            }
        }
    }
}

fn seed_restore_overlay(
    source: &Path,
    destination: &Path,
    jail_owner: Option<(u32, u32)>,
    integrity: Option<&tarit_proto::ArtifactIntegrity>,
    chunk_size: u64,
    verified_source: Option<FileIdentity>,
    cancellation: &SeedCancellation,
) -> Result<(), OrchError> {
    // This upper is deleted with its VMM and never outlives a host crash;
    // hibernate and snapshot copy it to synced files of their own. The source
    // was synced when its snapshot was published.
    let (_, cloned_from) = copy_private_artifact_owned_checked(
        source,
        destination,
        unsafe { libc::geteuid() }, // SAFETY: takes no arguments and cannot fail.
        ArtifactDurability::Ephemeral,
        &|| cancellation.check(),
    )
    .map_err(|error| OrchError::Internal(format!("seed private restore disk upper: {error}")))?;
    cancellation
        .check()
        .map_err(|error| OrchError::Internal(error.to_string()))?;
    if let Some((uid, gid)) = jail_owner {
        set_jail_owner_mode(destination, uid, gid, 0o600)?;
    }
    // A reflink shares the blocks of the file it was made of. When that is the
    // file this restore verified, unchanged since, reading them again proves
    // nothing new and takes as long as the disk is large. Any other copy is
    // hashed.
    let known_good = cloned_from.is_some() && cloned_from == verified_source;
    if let Some(integrity) = integrity.filter(|_| !known_good) {
        let artifact = OwnedArtifact::capture(destination).map_err(|error| {
            OrchError::Internal(format!("capture seeded restore disk upper: {error}"))
        })?;
        verify_file_artifact_integrity_checked(
            &artifact._file,
            integrity,
            chunk_size,
            "seeded restore disk",
            &|| {
                cancellation
                    .check()
                    .map_err(|error| OrchError::Internal(error.to_string()))
            },
        )?;
    }
    cancellation
        .check()
        .map_err(|error| OrchError::Internal(error.to_string()))
}

impl SnapshotBundle {
    pub(crate) fn snapshot_path(&self) -> &str {
        &self.snapshot_path
    }

    pub(crate) fn overlay_path(&self) -> Option<&str> {
        self.overlay_path.as_deref()
    }

    pub(crate) fn live_stats(&self) -> Option<&tarit_proto::LiveSnapshotStats> {
        self.live_stats.as_ref()
    }

    /// Hash the exact open inodes owned by this bundle. Path replacement cannot
    /// substitute bytes between capture and manifest creation.
    pub(crate) fn integrity(&mut self) -> Result<SnapshotIntegrity, OrchError> {
        let manifest =
            snapshot_integrity_manifest(&self.artifacts, self.precomputed_integrity.as_ref())?;
        let chunk_count = manifest
            .artifacts
            .iter()
            .try_fold(0u64, |total, artifact| {
                total
                    .checked_add(artifact.chunk_hashes.len() as u64)
                    .ok_or_else(|| OrchError::Internal("snapshot chunk count overflow".into()))
            })?;
        let chunk_size_bytes = u64::from(manifest.chunk_size);
        let encoded = manifest.encode().map_err(|error| {
            OrchError::Internal(format!("encode snapshot integrity manifest: {error}"))
        })?;
        let manifest_path = snapshot_manifest_path(&self.snapshot_path);
        {
            let mut registered = self
                .in_progress_artifacts
                .lock()
                .map_err(|_| OrchError::Internal("artifact ownership registry poisoned".into()))?;
            if !registered.insert(manifest_path.clone()) {
                return Err(OrchError::Internal(format!(
                    "snapshot manifest path is already registered: {}",
                    manifest_path.display()
                )));
            }
        }
        self.registered_paths.push(manifest_path.clone());
        let artifact = OwnedArtifact::create_private(&manifest_path).map_err(|error| {
            OrchError::Internal(format!("create snapshot integrity manifest: {error}"))
        })?;
        self.artifacts.push(artifact);
        use std::io::Write as _;
        let manifest_artifact = self
            .artifacts
            .last_mut()
            .expect("manifest artifact was just appended");
        manifest_artifact
            ._file
            .write_all(&encoded)
            .and_then(|_| manifest_artifact._file.sync_all())
            .map_err(|error| {
                OrchError::Internal(format!("persist snapshot integrity manifest: {error}"))
            })?;
        let size_bytes = self.artifacts[..self.artifacts.len() - 1].iter().try_fold(
            0u64,
            |total, artifact| {
                artifact
                    ._file
                    .metadata()
                    .map_err(|error| {
                        OrchError::Internal(format!("stat snapshot artifact: {error}"))
                    })?
                    .len()
                    .checked_add(total)
                    .ok_or_else(|| OrchError::Internal("snapshot bundle size overflow".into()))
            },
        )?;
        let allocated_bytes = allocated_bytes(
            self.artifacts[..self.artifacts.len() - 1]
                .iter()
                .map(|artifact| artifact._file.metadata()),
        );
        if let Some(precomputed) = self.precomputed_integrity.take() {
            let removed = precomputed.remove().map_err(|error| {
                OrchError::Internal(format!(
                    "remove consumed live integrity sidecar {}: {error}",
                    precomputed.path().display()
                ))
            })?;
            if !removed {
                return Err(OrchError::BadRequest(
                    "live integrity sidecar path changed before cleanup".into(),
                ));
            }
        }
        Ok(SnapshotIntegrity {
            content_digest: format!("sha256:{:x}", Sha256::digest(&encoded)),
            size_bytes,
            allocated_bytes,
            chunk_size_bytes,
            chunk_count,
        })
    }

    pub(crate) fn persist(mut self) {
        // Keep successfully published paths in the process registry. A GC pass
        // may have loaded durable snapshot rows just before this transaction
        // committed; retaining the publication fence prevents that stale pass
        // from deleting files now referenced by durable metadata. Restart
        // rebuilds the fence from the snapshot table.
        self.registered_paths.clear();
        self.artifacts.clear();
        if let Some(precomputed) = self.precomputed_integrity.take() {
            if let Err(error) = precomputed.remove() {
                tracing::warn!(
                    path = %precomputed.path().display(),
                    "remove unused live integrity sidecar failed: {error}"
                );
            }
        }
    }

    fn cleanup(&mut self) {
        if let Some(precomputed) = self.precomputed_integrity.take() {
            if let Err(error) = precomputed.remove() {
                tracing::warn!(
                    path = %precomputed.path().display(),
                    "remove uncommitted live integrity sidecar failed: {error}"
                );
            }
        }
        for artifact in self.artifacts.drain(..) {
            if let Err(error) = artifact.remove() {
                tracing::warn!(
                    path = %artifact.path().display(),
                    "remove uncommitted snapshot artifact failed: {error}"
                );
            }
        }
        self.unregister();
    }

    fn unregister(&mut self) {
        if let Ok(mut registered) = self.in_progress_artifacts.lock() {
            for path in self.registered_paths.drain(..) {
                registered.remove(&path);
            }
        }
    }
}

fn snapshot_manifest_path(snapshot_path: &str) -> PathBuf {
    PathBuf::from(format!("{snapshot_path}.integrity"))
}

/// Space that `files` take on disk. A sparse file takes less than its length.
/// Blocks a file shares with another one (reflink) count for each of them.
/// `None` when that is not known: it never fails a snapshot, and no blocks at
/// all means that the file system does not say.
pub(crate) fn allocated_bytes(
    files: impl IntoIterator<Item = std::io::Result<std::fs::Metadata>>,
) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;
    // `st_blocks` counts units of 512 bytes, whatever the block size is.
    let allocated = files.into_iter().try_fold(0u64, |total, metadata| {
        metadata.ok()?.blocks().checked_mul(512)?.checked_add(total)
    })?;
    (allocated > 0).then_some(allocated)
}

fn snapshot_integrity_manifest(
    artifacts: &[OwnedArtifact],
    precomputed: Option<&OwnedArtifact>,
) -> Result<tarit_proto::IntegrityManifest, OrchError> {
    if artifacts.is_empty() || artifacts.len() > 2 {
        return Err(OrchError::Internal(
            "invalid snapshot artifact bundle".into(),
        ));
    }
    let ram_len = artifacts[0]
        ._file
        .metadata()
        .map_err(|error| OrchError::Internal(format!("stat RAM snapshot: {error}")))?
        .len();
    let mut header = [0u8; 32];
    read_exact_at(&artifacts[0]._file, &mut header, 0, "snapshot header")?;
    if &header[..4] != b"VMSN" {
        return Err(OrchError::BadRequest(
            "authenticated lazy restore requires a full VMSN snapshot".into(),
        ));
    }
    let flags = u16::from_le_bytes(header[6..8].try_into().expect("VMSN flags"));
    if flags != 0 {
        return Err(OrchError::BadRequest(
            "authenticated lazy restore does not support diff snapshots".into(),
        ));
    }
    let state_len = u64::from_le_bytes(header[8..16].try_into().expect("VMSN state length"));
    let memory_len = u64::from_le_bytes(header[20..28].try_into().expect("VMSN memory length"));
    let memory_offset = 32u64
        .checked_add(state_len)
        .ok_or_else(|| OrchError::Internal("snapshot memory offset overflow".into()))?;
    if memory_offset.checked_add(memory_len) != Some(ram_len) {
        return Err(OrchError::BadRequest(
            "snapshot layout does not match its file length".into(),
        ));
    }
    let chunk_size = u64::from(tarit_proto::INTEGRITY_CHUNK_SIZE);
    let mut working_set = Vec::new();
    let mut manifest_artifacts = if let Some(precomputed) = precomputed {
        let metadata_chunks = memory_offset.div_ceil(chunk_size);
        let memory_chunks = memory_len.div_ceil(chunk_size);
        let expected_len = 12u64
            .checked_add(2 * 24)
            .and_then(|base| {
                metadata_chunks
                    .checked_add(memory_chunks)
                    .and_then(|chunks| chunks.checked_mul(32))
                    .and_then(|hashes| base.checked_add(hashes))
            })
            .ok_or_else(|| OrchError::Internal("live integrity size overflow".into()))?;
        let actual_len = precomputed
            ._file
            .metadata()
            .map_err(|error| OrchError::Internal(format!("stat live integrity sidecar: {error}")))?
            .len();
        // A sidecar with a working set appends its chunk count and bitmap.
        let with_working_set = memory_chunks
            .div_ceil(8)
            .checked_add(8)
            .and_then(|extra| expected_len.checked_add(extra))
            .ok_or_else(|| OrchError::Internal("live integrity size overflow".into()))?;
        if actual_len != expected_len && actual_len != with_working_set {
            return Err(OrchError::BadRequest(format!(
                "live integrity sidecar length mismatch: got {actual_len}, expected {expected_len} or {with_working_set}"
            )));
        }
        let mut encoded = vec![
            0u8;
            usize::try_from(actual_len).map_err(|_| {
                OrchError::Internal("live integrity sidecar is too large".into())
            })?
        ];
        read_exact_at(
            &precomputed._file,
            &mut encoded,
            0,
            "live integrity sidecar",
        )?;
        let manifest = tarit_proto::IntegrityManifest::decode(&encoded).map_err(|error| {
            OrchError::BadRequest(format!("invalid live integrity sidecar: {error}"))
        })?;
        if manifest.chunk_size != tarit_proto::INTEGRITY_CHUNK_SIZE
            || manifest.artifacts.len() != 2
            || manifest
                .artifact(tarit_proto::ArtifactKind::Overlay)
                .is_some()
        {
            return Err(OrchError::BadRequest(
                "live integrity sidecar has an invalid artifact set".into(),
            ));
        }
        let metadata = manifest
            .artifact(tarit_proto::ArtifactKind::SnapshotMetadata)
            .ok_or_else(|| OrchError::BadRequest("live integrity metadata is missing".into()))?;
        let memory = manifest
            .artifact(tarit_proto::ArtifactKind::Ram)
            .ok_or_else(|| OrchError::BadRequest("live integrity RAM is missing".into()))?;
        if metadata.len != memory_offset || memory.len != memory_len {
            return Err(OrchError::BadRequest(
                "live integrity sidecar does not match the snapshot layout".into(),
            ));
        }
        let actual_metadata = hash_artifact_range(
            &artifacts[0]._file,
            tarit_proto::ArtifactKind::SnapshotMetadata,
            0,
            memory_offset,
            chunk_size,
        )?;
        if actual_metadata.chunk_hashes != metadata.chunk_hashes {
            return Err(OrchError::BadRequest(
                "live integrity sidecar does not match snapshot metadata".into(),
            ));
        }
        tracing::info!(
            ram_bytes = memory_len,
            ram_chunks = memory.chunk_hashes.len(),
            "adopted VMM live integrity sidecar without rereading RAM"
        );
        working_set = manifest.working_set;
        manifest.artifacts
    } else {
        vec![
            hash_artifact_range(
                &artifacts[0]._file,
                tarit_proto::ArtifactKind::SnapshotMetadata,
                0,
                memory_offset,
                chunk_size,
            )?,
            hash_artifact_range(
                &artifacts[0]._file,
                tarit_proto::ArtifactKind::Ram,
                memory_offset,
                memory_len,
                chunk_size,
            )?,
        ]
    };
    if let Some(overlay) = artifacts.get(1) {
        let len = overlay
            ._file
            .metadata()
            .map_err(|error| OrchError::Internal(format!("stat snapshot overlay: {error}")))?
            .len();
        manifest_artifacts.push(hash_artifact_range(
            &overlay._file,
            tarit_proto::ArtifactKind::Overlay,
            0,
            len,
            chunk_size,
        )?);
    }
    Ok(tarit_proto::IntegrityManifest {
        chunk_size: tarit_proto::INTEGRITY_CHUNK_SIZE,
        artifacts: manifest_artifacts,
        working_set,
    })
}

fn read_exact_at(
    file: &File,
    mut output: &mut [u8],
    mut offset: u64,
    what: &str,
) -> Result<(), OrchError> {
    while !output.is_empty() {
        let read = file
            .read_at(output, offset)
            .map_err(|error| OrchError::Internal(format!("read {what} for integrity: {error}")))?;
        if read == 0 {
            return Err(OrchError::BadRequest(format!("truncated {what}")));
        }
        offset = offset
            .checked_add(read as u64)
            .ok_or_else(|| OrchError::Internal("integrity read offset overflow".into()))?;
        output = &mut output[read..];
    }
    Ok(())
}

/// The first offset at or after `offset` that holds data, or `None` when only
/// a hole remains. Filesystems without SEEK_DATA report everything as data.
fn next_data_offset(file: &File, offset: u64) -> Option<u64> {
    use std::os::fd::AsRawFd;
    let offset = i64::try_from(offset).ok()?;
    // SAFETY: lseek on an owned, open descriptor; it only moves its offset.
    let data = unsafe { libc::lseek(file.as_raw_fd(), offset, libc::SEEK_DATA) };
    if data >= 0 {
        return u64::try_from(data).ok();
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::ENXIO) => None,
        _ => u64::try_from(offset).ok(),
    }
}

fn hash_artifact_range(
    file: &File,
    kind: tarit_proto::ArtifactKind,
    start: u64,
    len: u64,
    chunk_size: u64,
) -> Result<tarit_proto::ArtifactIntegrity, OrchError> {
    hash_artifact_range_checked(file, kind, start, len, chunk_size, &|| Ok(()))
}

fn hash_artifact_range_checked(
    file: &File,
    kind: tarit_proto::ArtifactKind,
    start: u64,
    len: u64,
    chunk_size: u64,
    check: &dyn Fn() -> Result<(), OrchError>,
) -> Result<tarit_proto::ArtifactIntegrity, OrchError> {
    check()?;
    #[cfg(test)]
    if kind == tarit_proto::ArtifactKind::Ram {
        TEST_RAM_INTEGRITY_HASH_PASSES.with(|passes| passes.set(passes.get() + 1));
    }
    #[cfg(test)]
    if kind == tarit_proto::ArtifactKind::Overlay {
        TEST_DISK_INTEGRITY_HASH_PASSES.with(|passes| passes.set(passes.get() + 1));
    }
    let mut chunk_hashes = Vec::new();
    let mut offset = 0u64;
    // Read in large sequential windows while retaining small verification
    // chunks. This keeps snapshot publication throughput close to the old
    // whole-file hash (one pread per MiB, not one syscall per 64 KiB chunk).
    let read_window = chunk_size.max(1024 * 1024);
    let mut buffer = vec![0u8; read_window as usize];
    // Snapshot RAM files are sparse. A hole reads as zeros, so every whole
    // chunk inside one has the same digest; skip reading those. The manifest
    // is byte-for-byte what reading every chunk would produce.
    let zero_chunk: [u8; 32] = Sha256::digest(vec![0u8; chunk_size as usize]).into();
    while offset < len {
        check()?;
        let hole_chunks = match next_data_offset(file, start + offset) {
            Some(data) => data.saturating_sub(start + offset) / chunk_size,
            // No data after this offset: the rest of the range is a hole.
            None => (len - offset) / chunk_size,
        }
        .min((len - offset) / chunk_size);
        if hole_chunks > 0 {
            chunk_hashes.extend(std::iter::repeat_n(zero_chunk, hole_chunks as usize));
            offset += hole_chunks * chunk_size;
            continue;
        }
        let wanted = usize::try_from((len - offset).min(read_window))
            .map_err(|_| OrchError::Internal("integrity read length overflow".into()))?;
        read_exact_at(
            file,
            &mut buffer[..wanted],
            start
                .checked_add(offset)
                .ok_or_else(|| OrchError::Internal("integrity range overflow".into()))?,
            "snapshot artifact",
        )?;
        chunk_hashes.extend(
            buffer[..wanted]
                .chunks(chunk_size as usize)
                .map(|chunk| -> [u8; 32] { Sha256::digest(chunk).into() }),
        );
        offset = offset
            .checked_add(wanted as u64)
            .ok_or_else(|| OrchError::Internal("integrity offset overflow".into()))?;
    }
    Ok(tarit_proto::ArtifactIntegrity {
        kind,
        len,
        chunk_hashes,
    })
}

#[cfg(test)]
thread_local! {
    static TEST_RAM_INTEGRITY_HASH_PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static TEST_DISK_INTEGRITY_HASH_PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// A reflink made on this thread reports success after this many bytes.
    static TEST_REFLINK_ENDS_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    /// How many unexpected VMM exits were queued when this thread last ran
    /// a retiring warm cleanup.
    static TEST_WARM_CLEANUP_SAW_UNEXPECTED_EXITS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    /// Restore disk writers started on this thread and not yet joined.
    static TEST_UNJOINED_OVERLAY_WRITERS: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
    /// Set when boot failure cleanup ran on this thread while one of its
    /// restore disk writers was still running.
    static TEST_CLEANUP_RACED_OVERLAY_WRITER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn note_overlay_writer(delta: isize) {
    TEST_UNJOINED_OVERLAY_WRITERS.with(|writers| writers.set(writers.get() + delta));
}

#[cfg(test)]
fn note_boot_failure_cleanup() {
    if TEST_UNJOINED_OVERLAY_WRITERS.with(|writers| writers.get() > 0) {
        TEST_CLEANUP_RACED_OVERLAY_WRITER.with(|raced| raced.set(true));
    }
}

/// How often each disk was read by `verify_snapshot_disk`, by device and inode.
#[cfg(test)]
fn test_disk_reads() -> &'static Mutex<HashMap<(u64, u64), usize>> {
    static READS: std::sync::OnceLock<Mutex<HashMap<(u64, u64), usize>>> =
        std::sync::OnceLock::new();
    READS.get_or_init(Default::default)
}

/// Snapshot disks whose bytes matched their manifest, by device and inode: the
/// file as it was then, and the digest of that manifest.
type VerifiedDisks = Mutex<HashMap<(u64, u64), (FileIdentity, String)>>;
const VERIFIED_DISK_ENTRIES: usize = 1024;

fn verified_disks() -> &'static VerifiedDisks {
    static DISKS: std::sync::OnceLock<VerifiedDisks> = std::sync::OnceLock::new();
    DISKS.get_or_init(Default::default)
}

/// Verify a snapshot's disk against its authenticated manifest, once for as
/// long as the file stays as it is.
///
/// Reading a disk of several gigabytes on every restore made each of them take
/// as long as the first. This is the rule of `image::sha256_regular_file`: a
/// result is reused only while the open file keeps the exact identity (device,
/// inode, size, mtime, ctime) it had before and after it was read, only once it
/// has settled, only for the same manifest, and only within one boot of the
/// machine (`verified_files`). Returns that identity, or `None` when the bytes
/// match but the file was too new or changed meanwhile.
fn verify_snapshot_disk(
    path: &Path,
    disk: &File,
    integrity: &tarit_proto::ArtifactIntegrity,
    chunk_size: u64,
    manifest_digest: &str,
) -> Result<Option<FileIdentity>, OrchError> {
    let identity = || {
        disk.metadata()
            .map(|metadata| FileIdentity::of(&metadata))
            .map_err(|error| OrchError::BadRequest(format!("stat snapshot disk: {error}")))
    };
    let before = identity()?;
    let settled = before.settled();
    if settled && is_verified_disk(before, manifest_digest) {
        return Ok(Some(before));
    }
    #[cfg(test)]
    {
        let mut reads = test_disk_reads().lock().unwrap();
        *reads.entry(before.inode()).or_default() += 1;
    }
    verify_file_artifact_integrity(disk, integrity, chunk_size, "snapshot disk")?;
    if !settled || identity()? != before {
        return Ok(None);
    }
    keep_verified_disk(before, manifest_digest.to_string());
    crate::verified_files::remember(
        crate::verified_files::Kind::SnapshotDisk,
        path,
        before,
        manifest_digest,
    );
    Ok(Some(before))
}

/// Let `verify_snapshot_disk` take the disk for verified against that manifest
/// for as long as it is as `identity` says.
pub(crate) fn keep_verified_disk(identity: FileIdentity, manifest_digest: String) {
    let mut known = verified_disks().lock().unwrap_or_else(|e| e.into_inner());
    if known.len() >= VERIFIED_DISK_ENTRIES {
        known.clear();
    }
    known.insert(identity.inode(), (identity, manifest_digest));
}

fn is_verified_disk(identity: FileIdentity, manifest_digest: &str) -> bool {
    let known = verified_disks().lock().unwrap_or_else(|e| e.into_inner());
    known
        .get(&identity.inode())
        .is_some_and(|(seen, digest)| *seen == identity && digest == manifest_digest)
}

/// [`verify_snapshot_integrity`] on a thread that may block. The first time it
/// reads a whole disk, for which the API must not stand still.
///
/// Many VMs started from one snapshot at once would all read that disk, and so
/// slow each other down. One reads it, and the others then find the result. If
/// it fails, the next one reads. `cancelled` ends the wait with its error.
pub(crate) async fn verify_snapshot_integrity_async(
    record: &tarit_store::SnapshotRecord,
    cancelled: impl Fn() -> Option<OrchError>,
) -> Result<VerifiedSnapshotIntegrity, OrchError> {
    let turn = turn_to_read_disk(record, cancelled).await?;
    let record = record.clone();
    tokio::task::spawn_blocking(move || {
        // Here, so that it lasts as long as the reading.
        let _turn = turn;
        verify_snapshot_integrity(&record)
    })
    .await
    .map_err(|error| OrchError::Internal(format!("snapshot verification: {error}")))?
}

/// Wait while somebody else reads the snapshot's disk. `None` when there is
/// nothing to read, or when the result will not be remembered, because the file
/// is too new: then nobody would gain from waiting.
async fn turn_to_read_disk(
    record: &tarit_store::SnapshotRecord,
    cancelled: impl Fn() -> Option<OrchError>,
) -> Result<Option<tokio::sync::OwnedMutexGuard<()>>, OrchError> {
    type Readers = Mutex<HashMap<(u64, u64), Weak<tokio::sync::Mutex<()>>>>;
    static READERS: std::sync::OnceLock<Readers> = std::sync::OnceLock::new();
    const LOOK_FOR_CANCELLATION: Duration = Duration::from_millis(50);

    let (Some(path), Some(digest)) = (&record.overlay_path, &record.content_digest) else {
        return Ok(None);
    };
    // Whatever is wrong with the file is for the verification to say.
    let Ok(identity) = std::fs::symlink_metadata(path).map(|file| FileIdentity::of(&file)) else {
        return Ok(None);
    };
    if !identity.settled() || is_verified_disk(identity, digest) {
        return Ok(None);
    }
    let reader = {
        let mut readers = READERS
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        readers.retain(|_, reader| reader.strong_count() > 0);
        let known = readers.get(&identity.inode()).and_then(Weak::upgrade);
        known.unwrap_or_else(|| {
            let reader = Arc::default();
            readers.insert(identity.inode(), Arc::downgrade(&reader));
            reader
        })
    };
    let turn = reader.lock_owned();
    tokio::pin!(turn);
    loop {
        tokio::select! {
            turn = &mut turn => {
                return Ok((!is_verified_disk(identity, digest)).then_some(turn));
            }
            () = tokio::time::sleep(LOOK_FOR_CANCELLATION) => {
                if let Some(error) = cancelled() {
                    return Err(error);
                }
            }
        }
    }
}

/// Authenticate the durable chunk manifest, validate artifact shapes, and
/// eagerly verify only the disk upper. RAM remains lazy: the VMM verifies each
/// authenticated chunk from a stable private buffer before UFFDIO_COPY.
pub(crate) fn verify_snapshot_integrity(
    record: &tarit_store::SnapshotRecord,
) -> Result<VerifiedSnapshotIntegrity, OrchError> {
    let expected_digest = record.content_digest.as_deref().ok_or_else(|| {
        OrchError::BadRequest(
            "snapshot predates authenticated artifact metadata; create a new snapshot".into(),
        )
    })?;
    let expected_size = record.size_bytes.ok_or_else(|| {
        OrchError::BadRequest(
            "snapshot predates authenticated artifact sizing; create a new snapshot".into(),
        )
    })?;
    let artifacts = [
        OwnedArtifact::capture(Path::new(&record.path)).map_err(|error| {
            OrchError::BadRequest(format!(
                "snapshot RAM artifact is unsafe or unavailable: {error}"
            ))
        })?,
    ];
    let ram_size = artifacts[0]
        ._file
        .metadata()
        .map_err(|error| OrchError::BadRequest(format!("stat snapshot RAM: {error}")))?
        .len();
    let overlay = record
        .overlay_path
        .as_deref()
        .map(|path| {
            OwnedArtifact::capture(Path::new(path)).map_err(|error| {
                OrchError::BadRequest(format!(
                    "snapshot disk artifact is unsafe or unavailable: {error}"
                ))
            })
        })
        .transpose()?;
    let overlay_size = overlay
        .as_ref()
        .map(|artifact| artifact._file.metadata().map(|metadata| metadata.len()))
        .transpose()
        .map_err(|error| OrchError::BadRequest(format!("stat snapshot disk: {error}")))?
        .unwrap_or(0);
    if ram_size.checked_add(overlay_size) != Some(expected_size) {
        return Err(OrchError::BadRequest(
            "snapshot artifact integrity verification failed".into(),
        ));
    }
    let manifest_path = snapshot_manifest_path(&record.path);
    let manifest_artifact = OwnedArtifact::capture(&manifest_path).map_err(|error| {
        OrchError::BadRequest(format!(
            "snapshot integrity manifest is unsafe or unavailable: {error}"
        ))
    })?;
    let manifest_len = manifest_artifact
        ._file
        .metadata()
        .map_err(|error| OrchError::BadRequest(format!("stat snapshot manifest: {error}")))?
        .len();
    if manifest_len > 128 * 1024 * 1024 {
        return Err(OrchError::BadRequest(
            "snapshot integrity manifest is oversized".into(),
        ));
    }
    let mut encoded = vec![0u8; manifest_len as usize];
    read_exact_at(
        &manifest_artifact._file,
        &mut encoded,
        0,
        "integrity manifest",
    )?;
    let actual_digest = format!("sha256:{:x}", Sha256::digest(&encoded));
    if actual_digest != expected_digest {
        return Err(OrchError::BadRequest(
            "snapshot integrity manifest authentication failed".into(),
        ));
    }
    let manifest = tarit_proto::IntegrityManifest::decode(&encoded).map_err(|error| {
        OrchError::BadRequest(format!("invalid snapshot integrity manifest: {error}"))
    })?;
    let memory = manifest
        .artifact(tarit_proto::ArtifactKind::Ram)
        .ok_or_else(|| OrchError::BadRequest("snapshot manifest has no RAM entry".into()))?;
    let metadata = manifest
        .artifact(tarit_proto::ArtifactKind::SnapshotMetadata)
        .ok_or_else(|| OrchError::BadRequest("snapshot manifest has no metadata entry".into()))?;
    if metadata.len.checked_add(memory.len) != Some(ram_size) {
        return Err(OrchError::BadRequest(
            "snapshot manifest RAM size mismatch".into(),
        ));
    }
    let verified_disk = match (
        overlay.as_ref(),
        manifest.artifact(tarit_proto::ArtifactKind::Overlay),
    ) {
        (None, None) => None,
        (Some(overlay), Some(integrity)) if integrity.len == overlay_size => verify_snapshot_disk(
            Path::new(record.overlay_path.as_deref().unwrap_or_default()),
            &overlay._file,
            integrity,
            manifest.chunk_size as u64,
            &actual_digest,
        )?,
        _ => {
            return Err(OrchError::BadRequest(
                "snapshot manifest disk shape mismatch".into(),
            ))
        }
    };
    Ok(VerifiedSnapshotIntegrity {
        manifest_path: manifest_path.display().to_string(),
        manifest_sha256: actual_digest,
        overlay: manifest
            .artifact(tarit_proto::ArtifactKind::Overlay)
            .cloned(),
        chunk_size: manifest.chunk_size as u64,
        verified_disk,
    })
}

fn verify_file_artifact_integrity(
    file: &File,
    integrity: &tarit_proto::ArtifactIntegrity,
    chunk_size: u64,
    what: &str,
) -> Result<(), OrchError> {
    verify_file_artifact_integrity_checked(file, integrity, chunk_size, what, &|| Ok(()))
}

/// [`verify_file_artifact_integrity`] that stops at `check`'s first error,
/// polled once per hash window.
fn verify_file_artifact_integrity_checked(
    file: &File,
    integrity: &tarit_proto::ArtifactIntegrity,
    chunk_size: u64,
    what: &str,
    check: &dyn Fn() -> Result<(), OrchError>,
) -> Result<(), OrchError> {
    let actual =
        hash_artifact_range_checked(file, integrity.kind, 0, integrity.len, chunk_size, check)?;
    if actual.chunk_hashes != integrity.chunk_hashes {
        return Err(OrchError::BadRequest(format!(
            "{what} integrity verification failed"
        )));
    }
    Ok(())
}

impl Drop for SnapshotBundle {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn scratch_identity_from_metadata(metadata: &std::fs::Metadata) -> ScratchIdentity {
    let (created_secs, created_nanos) = metadata
        .created()
        .ok()
        .and_then(|created| {
            created
                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                .ok()
                .and_then(|duration| {
                    i64::try_from(duration.as_secs())
                        .ok()
                        .map(|seconds| (Some(seconds), Some(duration.subsec_nanos())))
                })
        })
        .unwrap_or((None, None));
    ScratchIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        created_secs,
        created_nanos,
    }
}

impl ManagedProcess {
    fn new(child: Child) -> Self {
        let pid = child.id();
        Self {
            pid,
            handle: ProcessHandle::Owned(Arc::new(Mutex::new(child))),
            stopped_at: Arc::new(Mutex::new(None)),
        }
    }

    /// Track a VMM that survived a taritd restart. taritd is no longer its
    /// parent, so it is identified and signalled through a pidfd that pins the
    /// exact process instance rather than through a `Child` handle.
    fn adopted(pid: u32, pidfd: OwnedFd) -> Self {
        Self {
            pid,
            handle: ProcessHandle::Adopted(Arc::new(pidfd)),
            stopped_at: Arc::new(Mutex::new(None)),
        }
    }

    #[cfg(test)]
    fn owned_child(&self) -> &Arc<Mutex<Child>> {
        match &self.handle {
            ProcessHandle::Owned(child) => child,
            ProcessHandle::Adopted(_) => panic!("adopted process has no owned child handle"),
        }
    }

    /// Whether a successful `kill_wait` has confirmed this process dead.
    fn death_confirmed(&self) -> bool {
        self.stopped_at
            .lock()
            .map(|stopped| stopped.is_some())
            .unwrap_or(false)
    }

    fn kill_wait(&self) -> Result<(), OrchError> {
        match &self.handle {
            ProcessHandle::Owned(child) => Self::kill_wait_owned(child),
            ProcessHandle::Adopted(pidfd) => self.kill_wait_adopted(pidfd),
        }?;
        self.stopped_at
            .lock()
            .map_err(|_| OrchError::Internal("process death boundary poisoned".into()))?
            .get_or_insert_with(|| (tarit_types::Timestamp::now(), Instant::now()));
        Ok(())
    }

    fn try_exit(&self) -> Result<Option<String>, OrchError> {
        match &self.handle {
            ProcessHandle::Owned(child) => child
                .lock()
                .map_err(|_| OrchError::Internal("VMM child lock poisoned".into()))?
                .try_wait()
                .map(|status| status.map(|status| status.to_string()))
                .map_err(|error| OrchError::Internal(format!("check VMM exit: {error}"))),
            ProcessHandle::Adopted(pidfd) => {
                use std::os::fd::AsRawFd;
                let mut poll_fd = libc::pollfd {
                    fd: pidfd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut poll_fd, 1, 0) };
                if rc < 0 {
                    Err(OrchError::Internal(format!(
                        "poll adopted VMM {}: {}",
                        self.pid,
                        std::io::Error::last_os_error()
                    )))
                } else if rc == 0 {
                    Ok(None)
                } else {
                    Ok(Some("adopted VMM exited".into()))
                }
            }
        }
    }

    fn kill_wait_owned(child: &Arc<Mutex<Child>>) -> Result<(), OrchError> {
        let mut child = child
            .lock()
            .map_err(|_| OrchError::Internal("VMM child lock poisoned".into()))?;
        if child
            .try_wait()
            .map_err(|error| OrchError::Internal(format!("check VMM exit: {error}")))?
            .is_some()
        {
            return Ok(());
        }
        if let Err(error) = child.kill() {
            if child
                .try_wait()
                .map_err(|check| OrchError::Internal(format!("check VMM exit: {check}")))?
                .is_none()
            {
                return Err(OrchError::Internal(format!("kill VMM: {error}")));
            }
            return Ok(());
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut pause = Duration::from_millis(1);
        loop {
            if child
                .try_wait()
                .map_err(|error| OrchError::Internal(format!("wait for VMM exit: {error}")))?
                .is_some()
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(OrchError::Internal(format!(
                    "VMM {} did not exit after SIGKILL",
                    child.id()
                )));
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_millis(10));
        }
    }

    /// Terminate a re-adopted VMM through its pidfd. Signalling the pidfd targets
    /// the exact pinned process, so SIGKILL can never hit a PID that was recycled
    /// after adoption. taritd is not the parent, so it polls the pidfd for exit
    /// notification instead of reaping. A process that already exited counts as
    /// terminated.
    #[cfg(target_os = "linux")]
    fn kill_wait_adopted(&self, pidfd: &OwnedFd) -> Result<(), OrchError> {
        use std::os::fd::AsRawFd;
        let fd = pidfd.as_raw_fd();
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd,
                libc::SIGKILL,
                std::ptr::null_mut::<libc::siginfo_t>(),
                0,
            )
        };
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            return Err(OrchError::Internal(format!(
                "kill adopted VMM {}: {error}",
                self.pid
            )));
        }
        let mut poll_fd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(OrchError::Internal(format!(
                    "adopted VMM {} did not exit after SIGKILL",
                    self.pid
                )));
            }
            let timeout_ms = remaining.as_millis().min(1000) as libc::c_int;
            let rc = unsafe { libc::poll(&mut poll_fd, 1, timeout_ms) };
            if rc < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(OrchError::Internal(format!(
                    "await adopted VMM {} exit: {error}",
                    self.pid
                )));
            }
            if rc > 0 && (poll_fd.revents & libc::POLLIN) != 0 {
                return Ok(());
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn kill_wait_adopted(&self, _pidfd: &OwnedFd) -> Result<(), OrchError> {
        let pid = self.pid as libc::pid_t;
        if unsafe { libc::kill(pid, 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        {
            return Ok(());
        }
        if unsafe { libc::kill(pid, libc::SIGKILL) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            return Err(OrchError::Internal(format!(
                "kill adopted VMM {pid}: {error}"
            )));
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if unsafe { libc::kill(pid, 0) } != 0
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(OrchError::Internal(format!(
                    "adopted VMM {pid} did not exit after SIGKILL"
                )));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// How a registered boot ended, as seen by everyone waiting on it.
///
/// Joiners only care whether the runtime was published. Teardown waiters
/// (DELETE, stop-all) must also know whether cleanup is still owed: a boot that
/// failed and released everything it held must never be cleaned up again,
/// because its VM id may already belong to a newer boot.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BootCompletion {
    /// The runtime was published, or the boot succeeded and its owner tore it
    /// down deliberately. Nothing is owed.
    Succeeded,
    /// The boot failed and its owner released everything it held for it. The
    /// `booting` entry was removed in the same step.
    FailedCleaned(String),
    /// The boot failed or its owner was abandoned, and cleanup is still owed.
    /// The `booting` entry for this exact control stays registered (which also
    /// blocks a newer boot of the same id) until a retry succeeds.
    CleanupOwed(String),
}

impl BootCompletion {
    fn into_join_result(self) -> Result<(), OrchError> {
        match self {
            Self::Succeeded => Ok(()),
            Self::FailedCleaned(error) | Self::CleanupOwed(error) => {
                Err(OrchError::Internal(error))
            }
        }
    }
}

#[derive(Debug)]
struct BootControl {
    purpose: SpawnPurpose,
    cancelled: AtomicBool,
    cancellation: (Mutex<bool>, Condvar),
    completion: (Mutex<Option<BootCompletion>>, Condvar),
    /// Serializes retried cleanup of this exact boot, so two teardown waiters
    /// cannot both act on it and neither can act after the entry is released.
    cleanup: Mutex<()>,
}

/// Tracks a lifecycle worker independently of the API/refill future that waits
/// for it. A worker remains enumerable until it has either completed its
/// publication or compensation path; request cancellation only marks it.
#[derive(Debug)]
pub(crate) struct OwnedTaskControl {
    cancelled: AtomicBool,
    terminal_converged: AtomicBool,
    cancellation: (Mutex<bool>, Condvar),
    completion: (Mutex<Option<Result<(), String>>>, Condvar),
    // Keep queued wakes behind this worker until its registry entry is removed.
    activation: std::sync::OnceLock<crate::ops::OwnedActivationGuard>,
    /// The boot this worker registered, so a worker failure cleans up exactly
    /// that boot and never whatever later holds the same VM id.
    boot: Mutex<Option<BootIdentity>>,
}

impl OwnedTaskControl {
    pub(crate) fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            terminal_converged: AtomicBool::new(false),
            cancellation: (Mutex::new(false), Condvar::new()),
            completion: (Mutex::new(None), Condvar::new()),
            activation: Default::default(),
            boot: Mutex::new(None),
        }
    }

    pub(crate) fn hold_activation(&self, guard: crate::ops::OwnedActivationGuard) {
        self.activation
            .set(guard)
            .expect("one activation guard per lifecycle");
    }

    pub(crate) fn attach_boot(&self, boot: BootIdentity) {
        *self
            .boot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(boot);
    }

    fn attached_boot(&self) -> Option<BootIdentity> {
        self.boot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn request_cancellation(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Ok(mut cancelled) = self.cancellation.0.lock() {
            *cancelled = true;
            self.cancellation.1.notify_all();
        }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub(crate) fn mark_terminal_converged(&self) {
        self.terminal_converged.store(true, Ordering::SeqCst);
    }

    fn terminal_converged(&self) -> bool {
        self.terminal_converged.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn wait_for_cancellation(&self) {
        let mut cancelled = self.cancellation.0.lock().unwrap();
        while !*cancelled {
            cancelled = self.cancellation.1.wait(cancelled).unwrap();
        }
    }

    fn complete(&self, result: Result<(), OrchError>) {
        let completion = result.map_err(|error| error.to_string());
        if let Ok(mut completed) = self.completion.0.lock() {
            if completed.is_none() {
                *completed = Some(completion);
                self.completion.1.notify_all();
            }
        }
    }

    fn wait_for_completion(&self) -> Result<(), OrchError> {
        self.wait_for_outcome()?.map_err(OrchError::Internal)
    }

    /// Wait for the worker to end: `Err` when that could not be observed,
    /// otherwise how its operation ended.
    fn wait_for_outcome(&self) -> Result<Result<(), String>, OrchError> {
        let mut completed = self
            .completion
            .0
            .lock()
            .map_err(|_| OrchError::Internal("owned task completion lock poisoned".into()))?;
        while completed.is_none() {
            completed =
                self.completion.1.wait(completed).map_err(|_| {
                    OrchError::Internal("owned task completion lock poisoned".into())
                })?;
        }
        completed.clone().ok_or_else(|| {
            OrchError::Internal("owned task completion disappeared after wait".into())
        })
    }
}

#[cfg(test)]
#[derive(Clone, Default)]
struct SpawnAttachmentPause {
    state: Arc<(Mutex<(bool, bool)>, Condvar)>,
}

#[cfg(test)]
impl SpawnAttachmentPause {
    fn entered(&self) -> bool {
        self.state.0.lock().map(|state| state.0).unwrap_or(true)
    }

    fn wait_until_entered(&self) {
        let mut state = self.state.0.lock().unwrap();
        while !state.0 {
            state = self.state.1.wait(state).unwrap();
        }
    }

    fn release(&self) {
        if let Ok(mut state) = self.state.0.lock() {
            state.1 = true;
            self.state.1.notify_all();
        }
    }

    fn wait_after_spawn(&self) {
        let mut state = self.state.0.lock().unwrap();
        state.0 = true;
        self.state.1.notify_all();
        while !state.1 {
            state = self.state.1.wait(state).unwrap();
        }
    }
}

impl BootControl {
    fn new(purpose: SpawnPurpose) -> Self {
        Self {
            purpose,
            cancelled: AtomicBool::new(false),
            cancellation: (Mutex::new(false), Condvar::new()),
            completion: (Mutex::new(None), Condvar::new()),
            cleanup: Mutex::new(()),
        }
    }

    fn request_cancellation(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Ok(mut cancelled) = self.cancellation.0.lock() {
            *cancelled = true;
            self.cancellation.1.notify_all();
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    fn wait_for_cancellation(&self) {
        let mut cancelled = self.cancellation.0.lock().unwrap();
        while !*cancelled {
            cancelled = self.cancellation.1.wait(cancelled).unwrap();
        }
    }

    /// `Ok` means nothing is owed; `Err` means cleanup is still owed.
    fn complete(&self, result: Result<(), OrchError>) {
        self.finish(match result {
            Ok(()) => BootCompletion::Succeeded,
            Err(error) => BootCompletion::CleanupOwed(error.to_string()),
        });
    }

    /// The boot failed and its owner already released everything it held.
    fn complete_failed_cleaned(&self, cause: &OrchError) {
        self.finish(BootCompletion::FailedCleaned(cause.to_string()));
    }

    fn finish(&self, completion: BootCompletion) {
        let mut completed = self
            .completion
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if completed.is_none() {
            *completed = Some(completion);
            self.completion.1.notify_all();
        }
    }

    fn outcome(&self) -> Option<BootCompletion> {
        self.completion
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Joiners: `Ok` only when the runtime was published.
    fn wait_for_completion(&self) -> Result<(), OrchError> {
        self.wait_for_outcome()?.into_join_result()
    }

    /// Teardown waiters: how the boot ended, including whether cleanup is owed.
    fn wait_for_outcome(&self) -> Result<BootCompletion, OrchError> {
        let mut completed = self
            .completion
            .0
            .lock()
            .map_err(|_| OrchError::Internal("boot completion lock poisoned".into()))?;
        while completed.is_none() {
            completed = self
                .completion
                .1
                .wait(completed)
                .map_err(|_| OrchError::Internal("boot completion lock poisoned".into()))?;
        }
        completed
            .clone()
            .ok_or_else(|| OrchError::Internal("boot completion disappeared after wait".into()))
    }
}

/// Own a just-spawned child until the registry can find it during unwind.
struct UnregisteredBootProcess(Option<ManagedProcess>);

impl Drop for UnregisteredBootProcess {
    fn drop(&mut self) {
        if let Some(process) = self.0.take() {
            if let Err(error) = process.kill_wait() {
                tracing::error!(pid = process.pid, %error, "cleanup unregistered boot process");
            }
        }
    }
}

/// The sole completion owner travels with the ticket/runtime through every
/// synchronous and async handoff. An early `?`, panic, or dropped future cannot
/// strand DELETE/shutdown waiters. Cleanup remains with the registered boot and
/// existing join/terminal retry paths; a drop never claims runtime publication.
struct BootCompletionGuard {
    control: Arc<BootControl>,
}

impl BootCompletionGuard {
    fn new(control: &Arc<BootControl>) -> Self {
        Self {
            control: Arc::clone(control),
        }
    }
}

impl Drop for BootCompletionGuard {
    fn drop(&mut self) {
        if self.control.outcome().is_some() {
            return;
        }
        self.control.request_cancellation();
        // The owner left without publishing or cleaning up, so cleanup is owed.
        // Its `booting` entry stays registered for DELETE/stop-all to retry.
        self.control.finish(BootCompletion::CleanupOwed(
            "boot owner exited before runtime publication or cleanup completed".into(),
        ));
    }
}

/// The exact boot a ticket belongs to. A caller that hands its ticket to a
/// worker keeps this, so failure handling after the worker is gone acts only on
/// that boot and never on a newer boot that reuses the VM id.
#[derive(Clone, Debug)]
pub(crate) struct BootIdentity {
    id: Uuid,
    control: Arc<BootControl>,
}

#[derive(Debug, Clone)]
struct BootingVm {
    socket_path: PathBuf,
    process: Option<ManagedProcess>,
    control: Arc<BootControl>,
    purpose: SpawnPurpose,
}

/// A pre-booted VM held in the warm pool, ready to be assigned instantly.
#[derive(Debug)]
struct WarmVm {
    /// The refill gave it its class's egress list. Any other waiting VM can
    /// reach nothing, and a claim leaves its network alone.
    given_egress: bool,
    // Retain cleanup ownership without offering this runtime to new creates.
    retiring: bool,
    retirement: WarmRetirement,
    id: Uuid,
    vm: RunningVm,
    spec: VmSpawnConfig,
    /// What its hook left for the create that gets it.
    handover: Option<Handover>,
}

/// Cleanup state of a retiring warm VM whose teardown failed.
#[derive(Debug, Default, Clone, Copy)]
struct WarmRetirement {
    failed_attempts: u32,
    /// When the exit scan may retry; `None` means now.
    next_attempt_at: Option<Instant>,
    /// Its scheduler reservation was already given back, so a later
    /// successful cleanup must not release it again.
    capacity_released: bool,
}

impl WarmRetirement {
    fn due(&self, now: Instant) -> bool {
        match self.next_attempt_at {
            Some(at) => now >= at,
            None => true,
        }
    }
}

fn warm_cleanup_retry_delay(failed_attempts: u32) -> Duration {
    let doublings = failed_attempts.saturating_sub(1).min(16);
    WARM_CLEANUP_RETRY_INITIAL
        .saturating_mul(1u32 << doublings)
        .min(WARM_CLEANUP_RETRY_MAX)
}

/// A warm class added for a shape creates asked for (see
/// [`VmmSupervisor::learn_warm_class`]).
#[derive(Debug, Clone)]
struct LearnedClass {
    class: WarmClass,
    last_demand: Instant,
}

/// Prefix of the error a boot gets when the host has no capacity for it.
pub(crate) const HOST_CAPACITY_EXHAUSTED: &str = "host resource capacity exhausted";

/// Log target for opt-in lifecycle timings (`RUST_LOG=taritd_perf_diag=debug`),
/// the counterpart of the VMM's `vmm_perf_diag`.
pub(crate) const PERF_DIAG_TARGET: &str = "taritd_perf_diag";

/// Microseconds spent in each named phase, in order. Diagnostic only: does
/// nothing unless [`PERF_DIAG_TARGET`] is enabled when it starts.
pub(crate) struct PhaseTimer(Option<(Instant, String)>);

impl PhaseTimer {
    pub(crate) fn start() -> Self {
        Self(
            tracing::enabled!(target: PERF_DIAG_TARGET, tracing::Level::DEBUG)
                .then(|| (Instant::now(), String::new())),
        )
    }

    pub(crate) fn mark(&mut self, phase: &str) {
        use std::fmt::Write as _;
        if let Some((last, phases)) = &mut self.0 {
            let now = Instant::now();
            let _ = write!(
                phases,
                " {phase}_us={}",
                now.duration_since(*last).as_micros()
            );
            *last = now;
        }
    }

    pub(crate) fn log(&self, what: &str, id: Uuid) {
        if let Some((_, phases)) = &self.0 {
            tracing::debug!(target: PERF_DIAG_TARGET, %id, "perfdiag {what}{phases}");
        }
    }
}

/// Run a warm class's prewarm command, or `true` without one, in the VM at
/// `socket_path`. `what` names the VM in errors.
async fn run_prewarm(socket_path: &Path, class: &WarmClass, what: &str) -> Result<(), OrchError> {
    let socket_path = socket_path.to_path_buf();
    let command = class.prewarm.clone().unwrap_or_else(|| "true".into());
    match tokio::task::spawn_blocking(move || {
        VmmClient::new(&socket_path)
            .with_request_timeout(LIFECYCLE_OP_TIMEOUT)
            .exec(&command, GOLDEN_PREWARM_TIMEOUT_MS)
    })
    .await
    {
        Ok(Ok((0, ..))) => Ok(()),
        Ok(Ok((code, _, stderr, _))) => Err(OrchError::Vmm(format!(
            "{what} prewarm exited {code}: {}",
            stderr.trim().chars().take(512).collect::<String>()
        ))),
        Ok(Err(error)) => Err(OrchError::Vmm(format!("{what} prewarm: {error}"))),
        Err(error) => Err(OrchError::Internal(format!("{what} prewarm task: {error}"))),
    }
}

/// A create counted in [`VmmSupervisor::wait_for_capacity`].
pub(crate) struct CapacityWaiter<'a> {
    waiters: &'a AtomicUsize,
}

impl Drop for CapacityWaiter<'_> {
    fn drop(&mut self) {
        self.waiters.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One lifecycle gate per VM, found by id. Ids share gates once there are more
/// VMs than gates, which only makes unrelated VMs wait for each other.
struct VmGates(Box<[tokio::sync::RwLock<()>]>);

impl VmGates {
    const COUNT: usize = 1024;

    fn new() -> Self {
        Self(
            (0..Self::COUNT)
                .map(|_| tokio::sync::RwLock::new(()))
                .collect(),
        )
    }

    fn of(&self, id: Uuid) -> &tokio::sync::RwLock<()> {
        // The low bits of a random UUID are random.
        &self.0[(id.as_u128() % Self::COUNT as u128) as usize]
    }
}

/// Shared hold on one VM's lifecycle; fields release the VM's gate first.
struct SharedVmLifecycle<'a> {
    _vm: tokio::sync::RwLockReadGuard<'a, ()>,
    _all: tokio::sync::RwLockReadGuard<'a, ()>,
}

/// Exclusive hold on one VM's lifecycle; fields release the VM's gate first.
struct ExclusiveVmLifecycle<'a> {
    _vm: tokio::sync::RwLockWriteGuard<'a, ()>,
    _all: tokio::sync::RwLockReadGuard<'a, ()>,
}

/// A warm VM selected by one claim. Dropping it, however the claim ends,
/// makes the VM selectable again if it is still parked.
struct WarmClaim<'a> {
    claims: &'a Mutex<HashSet<Uuid>>,
    id: Uuid,
}

impl Drop for WarmClaim<'_> {
    fn drop(&mut self) {
        self.claims
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.id);
    }
}

/// Why a VM's VMM is no longer there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuntimeEnd {
    /// taritd stopped or replaced it.
    Withdrawn,
    /// It exited on its own.
    Died,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpawnPurpose {
    Live,
    Refill,
}

/// A registered boot that owns a scheduler reservation until either its cleanup
/// succeeds or its terminal lifecycle transition releases it.
pub(crate) struct BootTicket {
    id: Uuid,
    control: Arc<BootControl>,
    purpose: SpawnPurpose,
    shape: ResourceShape,
    completion: BootCompletionGuard,
}

impl BootTicket {
    pub(crate) fn identity(&self) -> BootIdentity {
        BootIdentity {
            id: self.id,
            control: Arc::clone(&self.control),
        }
    }
}

pub(crate) struct BootedVm {
    id: Uuid,
    vm: RunningVm,
    control: Arc<BootControl>,
    completion: BootCompletionGuard,
}

/// A lifecycle publisher may retain a fully booted VM when an external
/// publication step has committed but the next one failed. The supervisor then
/// transfers the VM into its running map instead of tearing down resources that
/// the durable lifecycle state still owns.
pub(crate) struct PublicationFailure(pub(crate) OrchError);

/// The result of handing a warm VM to a user lifecycle. In particular, callers
/// must not treat a retained publication failure like a pre-runtime claim
/// failure: the former still owns a live VMM and its reservation.
pub(crate) enum WarmClaimOutcome<T> {
    NoMatch,
    /// With what the VM's hook left for this create.
    Published(T, Option<Handover>),
    PreRuntimeFailure(OrchError),
    RetainedPublicationFailure(OrchError),
}

#[derive(Default)]
pub(crate) struct VmAdmissionGate {
    closed: AtomicBool,
    /// Admitted operations share this lock so they never serialize behind one
    /// another; `close` takes it exclusively to wait for every one in flight.
    operation: RwLock<()>,
}

impl VmAdmissionGate {
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let _operation = self
            .operation
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }

    pub(crate) fn enter(&self) -> Result<RwLockReadGuard<'_, ()>, OrchError> {
        // Reject before queueing behind a pending `close`, which waits for
        // every in-flight operation to drain.
        if self.is_closed() {
            return Err(shutdown_error());
        }
        let operation = self
            .operation
            .read()
            .map_err(|_| OrchError::Internal("supervisor admission lock poisoned".into()))?;
        if self.is_closed() {
            return Err(shutdown_error());
        }
        Ok(operation)
    }

    #[cfg(test)]
    fn admit<T>(&self, operation: impl FnOnce() -> T) -> Result<T, OrchError> {
        let _operation = self.enter()?;
        Ok(operation())
    }
}

fn shutdown_error() -> OrchError {
    OrchError::Overloaded {
        message: "taritd is shutting down".into(),
        retry_after_secs: 1,
    }
}

pub struct VmmSupervisor {
    config: Config,
    running: Mutex<HashMap<Uuid, RunningVm>>,
    runtime_deaths: Mutex<HashMap<Uuid, tarit_types::Timestamp>>,
    /// Authoritative ownership for UUID-scoped runtime artifacts. An id enters
    /// before any jail/overlay can be created and leaves only after teardown
    /// succeeds, so registry-to-registry lifecycle handoffs cannot expose a GC
    /// deletion gap.
    artifact_owners: Mutex<HashMap<Uuid, Instant>>,
    /// A death boundary was removed but the journal directory's sync failed,
    /// so the next clear syncs it even if it removes nothing.
    death_journal_unsynced: AtomicBool,
    #[cfg(test)]
    death_journal_clears: AtomicUsize,
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    before_death_publish: Mutex<Option<Box<dyn FnOnce(&VmmSupervisor) + Send>>>,
    network_leases: Mutex<HashMap<Uuid, NetworkLeaseState>>,
    booting: Mutex<HashMap<Uuid, BootingVm>>,
    /// Orders VMM spawn registration and lifecycle publication against
    /// shutdown's boot cancellation sweep and re-adoption, which hold it
    /// exclusively and so never interleave with any VM's. Everything that
    /// touches one VM's entries holds it shared, together with that VM's gate
    /// in `vm_gates`; see [`VmmSupervisor::share_vm_lifecycle`].
    ///
    /// Lifecycle publication orders locks as `boot_gate` -> `running`/`warm` ->
    /// `booting`. It is async because Running publication intentionally holds it
    /// through fleet and durable-store acknowledgement, never while holding a
    /// synchronous supervisor lock.
    boot_gate: tokio::sync::RwLock<()>,
    /// Orders one VM's boots, publications and warm claim (shared) against its
    /// stop, exit reconciliation and warm cleanup (exclusive). Taken after
    /// `boot_gate`, one VM at a time.
    vm_gates: VmGates,
    /// Warm VMs a claim has selected and not yet finished with, so that
    /// concurrent claims select different VMs.
    warm_claims: Mutex<HashSet<Uuid>>,
    /// Pre-booted, unassigned VMs kept ready by the warm-pool replenisher.
    warm: Mutex<VecDeque<WarmVm>>,
    /// Creates waiting for host capacity. While any wait, warm refills defer
    /// to them instead of taking the capacity they are waiting for.
    capacity_waiters: AtomicUsize,
    /// Warm VMs handed out within the last moments.
    pub(crate) claim_burst: crate::warmpool::ClaimBurst,
    /// Async lifecycle/refill workers are owned here rather than by the API or
    /// replenisher future that awaits their result. Shutdown can therefore mark,
    /// enumerate, and wait every worker before tearing resources down.
    owned_tasks: Mutex<HashMap<Uuid, Arc<OwnedTaskControl>>>,
    #[cfg(test)]
    spawn_attachment_pause: Mutex<Option<SpawnAttachmentPause>>,
    #[cfg(test)]
    warm_spawn_attempts: AtomicUsize,
    #[cfg(test)]
    warm_handoff_pause: Mutex<Option<SpawnAttachmentPause>>,
    scheduler: Arc<Scheduler>,
    golden_artifacts: Mutex<Vec<OwnedArtifact>>,
    /// Ready golden snapshot of each restore warm class, by the class's
    /// spawn configuration. Its files live until the class is retired or
    /// taritd shuts down.
    goldens: Mutex<HashMap<VmSpawnConfig, OperatorGolden>>,
    /// When the last clone of a class's golden failed to restore. The next
    /// clone that restores removes the entry.
    restore_failures: Mutex<HashMap<VmSpawnConfig, Instant>>,
    /// How many clones of each class's golden failed to restore, for metrics.
    restore_failure_counts: Mutex<HashMap<VmSpawnConfig, u64>>,
    /// Warm classes taritd added on its own for VM shapes that creates ask
    /// for, with when each was last asked for.
    learned: Mutex<HashMap<VmSpawnConfig, LearnedClass>>,
    in_progress_artifacts: Arc<Mutex<HashSet<PathBuf>>>,
    /// Bounds snapshot captures running at once (TARIT_MAX_CONCURRENT_SNAPSHOTS).
    snapshot_permits: Arc<tokio::sync::Semaphore>,
    unexpected_exits: Mutex<VecDeque<UnexpectedVmmExit>>,
    net: Option<NetProvisioner>,
    jails: Option<JailManager>,
    disk_pressure: Arc<DiskPressure>,
    shutting_down: AtomicBool,
    /// Mirror of this node's fleet cordon, refreshed by the heartbeat.
    cordoned: AtomicBool,
    admission: Arc<VmAdmissionGate>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnexpectedVmmExit {
    pub(crate) id: Uuid,
    pub(crate) pid: u32,
    pub(crate) status: String,
    pub(crate) cleanup_error: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct ShutdownSummary {
    pub running_ids: Vec<Uuid>,
    pub booting_ids: Vec<Uuid>,
    pub warm_ids: Vec<Uuid>,
    pub internal_booting_ids: Vec<Uuid>,
    pub running: usize,
    pub warm: usize,
    pub booting: usize,
    /// Successfully cleaned internal refill/golden boots. They have no user VM
    /// record, but their scheduler reservations must still be released.
    pub internal_booting: usize,
}

impl ShutdownSummary {
    pub fn total(&self) -> usize {
        self.running + self.warm + self.booting + self.internal_booting
    }
}

#[derive(Debug)]
pub(crate) struct ShutdownFailure {
    pub(crate) summary: ShutdownSummary,
    pub(crate) error: Box<OrchError>,
}

impl From<OrchError> for ShutdownFailure {
    fn from(error: OrchError) -> Self {
        Self {
            summary: ShutdownSummary::default(),
            error: Box::new(error),
        }
    }
}

#[derive(Default)]
struct ShutdownTransitions {
    summary: ShutdownSummary,
    failures: Vec<String>,
}

impl ShutdownTransitions {
    fn running(&mut self, id: Uuid, result: Result<(), OrchError>) -> bool {
        match result {
            Ok(()) => {
                self.summary.running_ids.push(id);
                self.summary.running += 1;
                true
            }
            Err(error) => {
                self.failures.push(format!(
                    "VM {id} teardown retained allocation for retry: {error}"
                ));
                false
            }
        }
    }

    fn warm(&mut self, id: Uuid, result: Result<(), OrchError>) -> bool {
        match result {
            Ok(()) => {
                self.summary.warm_ids.push(id);
                self.summary.warm += 1;
                true
            }
            Err(error) => {
                self.failures.push(format!(
                    "warm VM {id} teardown retained allocation for retry: {error}"
                ));
                false
            }
        }
    }

    fn booting(&mut self, id: Uuid, purpose: SpawnPurpose, result: Result<(), OrchError>) {
        match result {
            Ok(()) => {
                if purpose == SpawnPurpose::Live {
                    self.summary.booting_ids.push(id);
                    self.summary.booting += 1;
                } else {
                    self.summary.internal_booting_ids.push(id);
                    self.summary.internal_booting += 1;
                }
            }
            Err(error) => self.failures.push(format!(
                "booting VM {id} cleanup retained allocation for retry: {error}"
            )),
        }
    }

    fn record_internal_failure(&mut self, error: OrchError) {
        self.failures.push(error.to_string());
    }

    fn finish(self) -> Result<ShutdownSummary, Box<ShutdownFailure>> {
        if self.failures.is_empty() {
            Ok(self.summary)
        } else {
            Err(Box::new(ShutdownFailure {
                summary: self.summary,
                error: Box::new(OrchError::Internal(self.failures.join("; "))),
            }))
        }
    }
}

impl VmmSupervisor {
    #[cfg(test)]
    pub fn new(config: Config) -> Self {
        let scheduler = Arc::new(Scheduler::new(config.clone()));
        Self::new_with_live_vms(
            config,
            std::iter::empty(),
            &[],
            scheduler,
            &HashMap::new(),
            &HashMap::new(),
        )
        .expect("test supervisor networking setup must succeed")
    }

    pub fn new_with_live_vms(
        config: Config,
        live_vm_ids: impl IntoIterator<Item = Uuid>,
        preflight_taps: &[String],
        scheduler: Arc<Scheduler>,
        stored_exits: &HashMap<Uuid, String>,
        committed_egress: &HashMap<Uuid, crate::net::CommittedEgress>,
    ) -> Result<Self, OrchError> {
        std::fs::create_dir_all(&config.socket_dir)
            .map_err(|error| OrchError::Internal(format!("create runtime directory: {error}")))?;
        let death_dir = config.socket_dir.join("runtime-deaths");
        std::fs::create_dir_all(&death_dir)
            .and_then(|()| {
                std::fs::set_permissions(&death_dir, std::fs::Permissions::from_mode(0o700))
            })
            .map_err(|error| {
                OrchError::Internal(format!("create runtime death journal: {error}"))
            })?;
        let overlay_dir = config.socket_dir.join("overlays");
        std::fs::create_dir_all(&overlay_dir)
            .map_err(|error| OrchError::Internal(format!("create overlay directory: {error}")))?;
        std::fs::set_permissions(&overlay_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| OrchError::Internal(format!("protect overlay directory: {error}")))?;
        let snapshot_dir = config.socket_dir.join("snapshots");
        std::fs::create_dir_all(&snapshot_dir).map_err(|error| {
            OrchError::Internal(format!("create snapshot artifact directory: {error}"))
        })?;
        std::fs::set_permissions(&snapshot_dir, std::fs::Permissions::from_mode(0o700)).map_err(
            |error| OrchError::Internal(format!("protect snapshot artifact directory: {error}")),
        )?;
        let live_vm_ids = live_vm_ids.into_iter().collect::<Vec<_>>();
        let artifact_owners = live_vm_ids.iter().map(|id| (*id, Instant::now())).collect();
        let jails = config.vm_jail.clone().map(JailManager::new).transpose()?;
        let mut pressure_roots = vec![config.socket_dir.clone()];
        if let Some(jail) = &config.vm_jail {
            pressure_roots.push(jail.base_dir.clone());
        } else {
            pressure_roots.push(std::env::temp_dir());
        }
        let disk_pressure = Arc::new(DiskPressure::new(
            config.disk_pressure.clone(),
            pressure_roots,
        )?);
        validate_network_startup_mode(config.enable_net, preflight_taps)?;
        let net = if config.enable_net {
            let mut tap_owners = HashMap::new();
            if let Some(jails) = &jails {
                for id in &live_vm_ids {
                    if let Some(identity) = jails.identity(*id)? {
                        tap_owners.insert(*id, identity);
                    }
                }
            }
            let provisioner = NetProvisioner::new_with_tap_owners(
                config.net_state_path.clone(),
                live_vm_ids.iter().copied(),
                config.vm_net_quota.clone(),
                tap_owners,
                &config.deny_egress_cidrs,
                &config.egress_exits,
                stored_exits,
                committed_egress,
            )?;
            tracing::info!(uplink = provisioner.uplink(), "per-VM networking enabled");
            Some(provisioner)
        } else {
            None
        };
        let snapshot_permits = Arc::new(tokio::sync::Semaphore::new(
            config.max_concurrent_snapshots.max(1),
        ));
        Ok(Self {
            config,
            running: Mutex::new(HashMap::new()),
            runtime_deaths: Mutex::new(HashMap::new()),
            artifact_owners: Mutex::new(artifact_owners),
            death_journal_unsynced: AtomicBool::new(false),
            #[cfg(test)]
            death_journal_clears: AtomicUsize::new(0),
            #[cfg(test)]
            before_death_publish: Mutex::new(None),
            network_leases: Mutex::new(HashMap::new()),
            booting: Mutex::new(HashMap::new()),
            boot_gate: tokio::sync::RwLock::new(()),
            vm_gates: VmGates::new(),
            warm_claims: Mutex::new(HashSet::new()),
            warm: Mutex::new(VecDeque::new()),
            capacity_waiters: AtomicUsize::new(0),
            claim_burst: crate::warmpool::ClaimBurst::new(
                std::thread::available_parallelism().map_or(1, usize::from),
            ),
            owned_tasks: Mutex::new(HashMap::new()),
            #[cfg(test)]
            spawn_attachment_pause: Mutex::new(None),
            #[cfg(test)]
            warm_spawn_attempts: AtomicUsize::new(0),
            #[cfg(test)]
            warm_handoff_pause: Mutex::new(None),
            scheduler,
            golden_artifacts: Mutex::new(Vec::new()),
            goldens: Mutex::new(HashMap::new()),
            restore_failures: Mutex::new(HashMap::new()),
            restore_failure_counts: Mutex::new(HashMap::new()),
            learned: Mutex::new(HashMap::new()),
            in_progress_artifacts: Arc::new(Mutex::new(HashSet::new())),
            snapshot_permits,
            unexpected_exits: Mutex::new(VecDeque::new()),
            net,
            jails,
            disk_pressure,
            shutting_down: AtomicBool::new(false),
            cordoned: AtomicBool::new(false),
            admission: Arc::new(VmAdmissionGate::default()),
        })
    }

    /// The first confirmed process-death boundary survives cleanup failures
    /// and daemon restart. It is independent of runtime/artifact ownership.
    pub(crate) fn runtime_stopped_at(
        &self,
        id: Uuid,
    ) -> Result<Option<tarit_types::Timestamp>, OrchError> {
        if let Some(end) = self
            .runtime_deaths
            .lock()
            .map_err(|_| OrchError::Internal("runtime death registry poisoned".into()))?
            .get(&id)
        {
            return Ok(Some(*end));
        }
        let path = self
            .config
            .socket_dir
            .join("runtime-deaths")
            .join(id.to_string());
        match std::fs::read_to_string(path) {
            Ok(value) => value
                .trim()
                .parse::<tarit_types::Timestamp>()
                .map(Some)
                .map_err(|error| {
                    OrchError::Internal(format!("read runtime death boundary for {id}: {error}"))
                }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(OrchError::Internal(format!(
                "read runtime death journal for {id}: {error}"
            ))),
        }
    }

    #[cfg(test)]
    pub(crate) fn record_runtime_stopped(&self, id: Uuid) -> Result<(), OrchError> {
        self.record_runtime_stopped_at(id, (tarit_types::Timestamp::now(), Instant::now()))
    }

    fn record_runtime_stopped_at(
        &self,
        id: Uuid,
        observation: RuntimeDeathObservation,
    ) -> Result<(), OrchError> {
        use std::io::Write;
        // Serialize against UUID reuse. A delayed cleanup retains its original
        // monotonic death observation and cannot freeze a newer runtime.
        let superseded = |owners: &HashMap<Uuid, Instant>| {
            owners
                .get(&id)
                .is_some_and(|started| observation.1 < *started)
        };
        let end = {
            let owners = self.lock_artifact_owners()?;
            if superseded(&owners) {
                return Ok(());
            }
            let observed = self.runtime_stopped_at(id)?.unwrap_or(observation.0);
            // Retain the first boundary even when the disk is unavailable: the
            // periodic meter must stop immediately, and a retry persists this
            // value.
            *self.lock_runtime_deaths()?.entry(id).or_insert(observed)
        };
        // Every boot registers under the ownership lock, so the disk syncs run
        // outside it. Only naming the file needs it, and is skipped if a
        // runtime that started meanwhile has cleared the boundary.
        let dir = self.config.socket_dir.join("runtime-deaths");
        let temporary = dir.join(format!(".{id}-{}", Uuid::new_v4()));
        let written = (|| -> std::io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&temporary)?;
            file.write_all(end.to_rfc3339().as_bytes())?;
            file.sync_all()
        })();
        #[cfg(test)]
        self.run_before_death_publish_hook();
        let result = written
            .map_err(|error| error.to_string())
            .and_then(|()| {
                let owners = self
                    .lock_artifact_owners()
                    .map_err(|error| error.to_string())?;
                let current = self
                    .lock_runtime_deaths()
                    .map_err(|error| error.to_string())?
                    .get(&id)
                    == Some(&end);
                if superseded(&owners) || !current {
                    return Ok(false);
                }
                std::fs::rename(&temporary, dir.join(id.to_string()))
                    .map(|()| true)
                    .map_err(|error| error.to_string())
            })
            .and_then(|named| {
                if named {
                    sync_directory(&dir).map_err(|error| error.to_string())?;
                }
                Ok(())
            });
        let _ = std::fs::remove_file(temporary);
        result.map_err(|error| {
            OrchError::Internal(format!("persist runtime death boundary for {id}: {error}"))
        })
    }

    pub(crate) fn clear_runtime_stopped(&self, id: Uuid) -> Result<(), OrchError> {
        let dir = self.config.socket_dir.join("runtime-deaths");
        let failed = |error: std::io::Error| {
            OrchError::Internal(format!("clear runtime death boundary for {id}: {error}"))
        };
        let removed = match std::fs::remove_file(dir.join(id.to_string())) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(failed(error)),
        };
        // Every boot comes through here, nearly always with nothing to clear,
        // and holds the ownership lock: sync only a removal, or one whose
        // earlier sync failed.
        if removed || self.death_journal_unsynced.load(Ordering::Acquire) {
            self.death_journal_unsynced.store(true, Ordering::Release);
            #[cfg(test)]
            self.death_journal_clears.fetch_add(1, Ordering::SeqCst);
            sync_directory(&dir).map_err(failed)?;
            self.death_journal_unsynced.store(false, Ordering::Release);
        }
        self.lock_runtime_deaths()?.remove(&id);
        Ok(())
    }

    fn lock_artifact_owners(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, HashMap<Uuid, Instant>>, OrchError> {
        self.artifact_owners
            .lock()
            .map_err(|_| OrchError::Internal("artifact ownership registry poisoned".into()))
    }

    fn lock_runtime_deaths(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, HashMap<Uuid, tarit_types::Timestamp>>, OrchError> {
        self.runtime_deaths
            .lock()
            .map_err(|_| OrchError::Internal("runtime death registry poisoned".into()))
    }

    #[cfg(test)]
    fn run_before_death_publish_hook(&self) {
        let hook = self.before_death_publish.lock().unwrap().take();
        if let Some(hook) = hook {
            hook(self);
        }
    }

    fn socket_path_for(&self, id: Uuid) -> PathBuf {
        match &self.jails {
            Some(jails) => jails.root_for(id).join("run/vmm.sock"),
            None => self.config.socket_dir.join(format!("{id}.sock")),
        }
    }

    /// Refuse at startup a directory whose VMM sockets no address can hold.
    /// Otherwise the node serves, and every create fails after waiting for a
    /// socket that its VMM could not bind.
    pub(crate) fn ensure_socket_paths_fit(&self) -> Result<(), OrchError> {
        let socket = self.socket_path_for(Uuid::nil());
        std::os::unix::net::SocketAddr::from_pathname(&socket)
            .map(drop)
            .map_err(|_| {
                OrchError::BadRequest(format!(
                    "VMM socket paths such as {} are too long for a Unix socket; \
                     use a shorter TARIT_SOCKET_DIR",
                    socket.display()
                ))
            })
    }

    fn overlay_path_for(&self, id: Uuid) -> String {
        match &self.jails {
            Some(jails) => jails.root_for(id).join("assets/rootfs.cow"),
            None => self
                .config
                .socket_dir
                .join("overlays")
                .join(format!("{id}.cow")),
        }
        .display()
        .to_string()
    }

    /// Where a golden keeps its disk while it is built. Its snapshot saves this
    /// path as the VMM sees it, and the VMM refuses to restore a clone onto the
    /// saved path. In a jail every VM sees the same ordinary path, so a golden
    /// needs another name there.
    fn golden_overlay_path_for(&self, id: Uuid) -> String {
        match &self.jails {
            Some(jails) => jails
                .root_for(id)
                .join("assets/golden-rootfs.cow")
                .display()
                .to_string(),
            None => self.overlay_path_for(id),
        }
    }

    fn restore_overlay_path_for(&self, id: Uuid) -> String {
        match &self.jails {
            Some(jails) => jails
                .root_for(id)
                .join(jail_restore_overlay_path(id).trim_start_matches('/')),
            None => self
                .config
                .socket_dir
                .join("overlays")
                .join(format!("{id}.cow")),
        }
        .display()
        .to_string()
    }

    fn restore_overlay_path_for_snapshot(&self, id: Uuid, snapshot_path: &Path) -> String {
        let digest = Sha256::digest(snapshot_path.as_os_str().as_bytes());
        let token = digest[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        match &self.jails {
            Some(jails) => jails
                .root_for(id)
                .join(format!("assets/restored-rootfs-{id}-{token}.cow")),
            None => self
                .config
                .socket_dir
                .join("overlays")
                .join(format!("{id}-restore-{token}.cow")),
        }
        .display()
        .to_string()
    }

    /// Where a VM restored from `snapshot_path` keeps its private disk.
    ///
    /// A pool clone has a new id, so it takes the ordinary name: its record is
    /// written when a create claims it, by code that does not know which
    /// snapshot it came from. A VM restored under an id it already had gets a
    /// name of its own per snapshot.
    fn restored_overlay_path(
        &self,
        purpose: SpawnPurpose,
        id: Uuid,
        snapshot_path: &Path,
    ) -> String {
        match purpose {
            SpawnPurpose::Refill => self.overlay_path_for(id),
            SpawnPurpose::Live => self.restore_overlay_path_for_snapshot(id, snapshot_path),
        }
    }

    /// The private disk VM `id` runs on, given the path in its record. Pool
    /// clones of older versions of taritd have the ordinary name recorded but
    /// keep their disk under a per-snapshot one.
    pub(crate) fn live_overlay_path(&self, id: Uuid, recorded: &Path) -> PathBuf {
        if recorded.exists() {
            return recorded.to_path_buf();
        }
        let mut restored = recorded
            .parent()
            .and_then(|directory| std::fs::read_dir(directory).ok())
            .into_iter()
            .flatten()
            .filter_map(|entry| Some(entry.ok()?.path()))
            .filter(|path| self.is_valid_restore_overlay_path(id, path));
        match (restored.next(), restored.next()) {
            (Some(path), None) => path,
            _ => recorded.to_path_buf(),
        }
    }

    pub(crate) fn runtime_layout_for_config(
        &self,
        id: Uuid,
        cfg: &VmSpawnConfig,
    ) -> VmRuntimeLayout {
        self.runtime_layout_with_overlay(id, cfg, self.overlay_path_for(id))
    }

    pub(crate) fn runtime_layout_for_restore_config(
        &self,
        id: Uuid,
        cfg: &VmSpawnConfig,
    ) -> VmRuntimeLayout {
        self.runtime_layout_with_overlay(id, cfg, self.restore_overlay_path_for(id))
    }

    pub(crate) fn runtime_layout_for_snapshot_restore(
        &self,
        id: Uuid,
        cfg: &VmSpawnConfig,
        snapshot_path: &Path,
    ) -> VmRuntimeLayout {
        self.runtime_layout_with_overlay(
            id,
            cfg,
            self.restore_overlay_path_for_snapshot(id, snapshot_path),
        )
    }

    fn runtime_layout_with_overlay(
        &self,
        id: Uuid,
        cfg: &VmSpawnConfig,
        overlay: String,
    ) -> VmRuntimeLayout {
        let overlay_path = cfg.rootfs_path.is_some().then_some(overlay);
        let jail_path = self
            .jails
            .as_ref()
            .map(|jails| jails.root_for(id).display().to_string());
        let mut artifact_paths = vec![self.socket_path_for(id).display().to_string()];
        if let Some(path) = &overlay_path {
            artifact_paths.push(path.clone());
        }
        if let Some(path) = &jail_path {
            artifact_paths.push(path.clone());
        }
        VmRuntimeLayout {
            overlay_path,
            jail_path,
            artifact_paths,
        }
    }

    fn expected_runtime_layout(&self, record: &VmRecord) -> VmRuntimeLayout {
        let config = VmSpawnConfig {
            boot_memory_mib: None,
            target_memory_mib: None,
            memory_mib: record.memory_mib,
            vcpus: record.vcpus,
            kernel_path: PathBuf::from(&record.kernel_path),
            rootfs_path: record.rootfs_path.as_ref().map(PathBuf::from),
            cmdline: record.cmdline.clone(),
            read_only: record.rootfs_read_only,
            egress_declared: Vec::new(),
            egress_allowlist: Vec::new(),
            egress_allow_existing: false,
            data_volumes: Vec::new(),
        };
        if record.startup_path == Some(tarit_types::VmStartupPath::SnapshotRestore) {
            let persisted_overlay = record
                .runtime_layout
                .as_ref()
                .and_then(|layout| layout.overlay_path.as_deref())
                .filter(|path| self.is_valid_restore_overlay_path(record.id, Path::new(path)));
            match persisted_overlay {
                Some(path) => {
                    self.runtime_layout_with_overlay(record.id, &config, path.to_string())
                }
                None => self.runtime_layout_for_restore_config(record.id, &config),
            }
        } else {
            self.runtime_layout_for_config(record.id, &config)
        }
    }

    fn is_valid_restore_overlay_path(&self, id: Uuid, path: &Path) -> bool {
        if path == Path::new(&self.restore_overlay_path_for(id)) {
            return true;
        }
        let (expected_parent, prefix) = match &self.jails {
            Some(jails) => (
                jails.root_for(id).join("assets"),
                format!("restored-rootfs-{id}-"),
            ),
            None => (
                self.config.socket_dir.join("overlays"),
                format!("{id}-restore-"),
            ),
        };
        if path.parent() != Some(expected_parent.as_path()) {
            return false;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return false;
        };
        let Some(token) = name
            .strip_prefix(&prefix)
            .and_then(|name| name.strip_suffix(".cow"))
        else {
            return false;
        };
        token.len() == 16
            && token
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }

    fn register_artifact_owner(&self, id: Uuid) -> Result<(), OrchError> {
        let mut owners = self
            .artifact_owners
            .lock()
            .map_err(|_| OrchError::Internal("artifact ownership registry poisoned".into()))?;
        if owners.contains_key(&id) {
            return Err(OrchError::Conflict(format!(
                "VM {id} already owns runtime artifacts"
            )));
        }
        // Reset only after exclusivity is proven, before a new runtime starts.
        self.clear_runtime_stopped(id)?;
        owners.insert(id, Instant::now());
        Ok(())
    }

    fn protect_artifact_owner(&self, id: Uuid) -> Result<(), OrchError> {
        self.artifact_owners
            .lock()
            .map_err(|_| OrchError::Internal("artifact ownership registry poisoned".into()))?
            .entry(id)
            .or_insert_with(Instant::now);
        Ok(())
    }

    fn release_artifact_owner(&self, id: Uuid) -> Result<(), OrchError> {
        self.artifact_owners
            .lock()
            .map_err(|_| OrchError::Internal("artifact ownership registry poisoned".into()))?
            .remove(&id);
        Ok(())
    }

    fn snapshot_overlay_path(&self) -> PathBuf {
        self.config
            .socket_dir
            .join("snapshots")
            .join(format!("{}.cow", Uuid::new_v4()))
    }

    fn snapshot_overlay_staging_path(&self) -> PathBuf {
        self.config
            .socket_dir
            .join("snapshots")
            .join(format!(".stage-{}.cow", Uuid::new_v4()))
    }

    fn snapshot_ram_path(&self) -> PathBuf {
        self.config
            .socket_dir
            .join("snapshots")
            .join(format!("bundle-{}.ram", Uuid::new_v4()))
    }

    fn snapshot_ram_staging_path(&self) -> PathBuf {
        self.config
            .socket_dir
            .join("snapshots")
            .join(format!(".stage-{}.ram", Uuid::new_v4()))
    }

    /// Fill a new jail with what its VMM opens, and return the directory of
    /// the VMM to execute. The caller releases the jail if this fails.
    fn stage_jail_files(
        &self,
        id: Uuid,
        lease: &JailLease,
        vm_config: &VmSpawnConfig,
        snapshot: Option<(&Path, RestoreMemoryPolicy)>,
    ) -> Result<File, OrchError> {
        let jails = self
            .jails
            .as_ref()
            .ok_or_else(|| OrchError::Internal("VM jails are not configured".into()))?;
        let reserve = |source: &Path| self.reserve_jail_copy(&lease.root, source);
        let mut timer = PhaseTimer::start();
        prepare_jail_layout(lease)?;
        timer.mark("layout");
        let vmm_directory = {
            let _staging = configured_vmm_path(&self.config.vmm_bin)
                .ok()
                .map(|vmm| reserve(&vmm))
                .transpose()?;
            stage_jail_vmm(&self.config.vmm_bin, &lease.root, &jails.assets)?
        };
        timer.mark("vmm");
        let share = |source: &Path, in_jail: &str, immutable: bool| {
            let destination = lease.root.join(in_jail.trim_start_matches('/'));
            let linked = jails
                .assets
                .link(source, &destination, immutable, |from, to, length| {
                    let _staging = reserve(source)?;
                    copy_artifact_data(from, to, length).map_err(JailLinkError::from)
                })
                .map_err(|error| error.describe(source))?;
            if !linked {
                let _staging = reserve(source)?;
                copy_jail_asset(source, &destination, lease.uid, lease.gid, &|| Ok(()))?;
            }
            Ok::<_, OrchError>(())
        };
        share(&vm_config.kernel_path, JAIL_KERNEL_PATH, false)?;
        if let Some(rootfs) = &vm_config.rootfs_path {
            share(rootfs, JAIL_ROOTFS_PATH, false)?;
        }
        timer.mark("shared");
        // Only an image that the VMM reads into its own memory is shared:
        // guests of different tenants must not share physical pages. The jail
        // gets its own copy of any other from `seed_jail_memory`.
        if let Some((image, RestoreMemoryPolicy::Eager)) = snapshot {
            share(image, JAIL_RESTORE_PATH, true)?;
        }
        timer.mark("memory");
        timer.log("jail", id);
        Ok(vmm_directory)
    }

    /// Reserve the space of a copy of `source` in the jail while it is written,
    /// so concurrent launches cannot all pass admission and then exhaust space.
    /// Once written, a copy counts as used space. Copies keep sparseness, so
    /// count allocated blocks.
    fn reserve_jail_copy(&self, root: &Path, source: &Path) -> Result<DiskReservation, OrchError> {
        let bytes =
            std::fs::metadata(source).map_or(0, |metadata| metadata.blocks().saturating_mul(512));
        self.disk_pressure.reserve_growth(
            "VM jail staging",
            [PathGrowth {
                path: root.to_path_buf(),
                bytes,
                inodes: 1,
            }],
        )
    }

    /// Start copying the memory image of a snapshot into the jail that is
    /// restored from it.
    fn seed_jail_memory(
        &self,
        jail: &JailLease,
        image: &Path,
        boot: Arc<BootControl>,
    ) -> Result<FileSeeding, OrchError> {
        let staging = self.reserve_jail_copy(&jail.root, image)?;
        let destination = jail.root.join(JAIL_RESTORE_PATH.trim_start_matches('/'));
        let (image, target) = (image.to_path_buf(), destination.clone());
        let (uid, gid) = (jail.uid, jail.gid);
        Ok(FileSeeding::spawn(
            destination,
            Some(boot),
            move |cancellation| {
                let _staging = staging;
                copy_jail_asset(&image, &target, uid, gid, &|| cancellation.check())
            },
        ))
    }

    fn prepare_runtime(
        &self,
        id: Uuid,
        vm_config: &VmSpawnConfig,
        overlay_path: String,
        snapshot: Option<(&Path, RestoreMemoryPolicy)>,
    ) -> Result<PreparedRuntime, OrchError> {
        let data_volumes = self.prepare_data_volumes(&vm_config.data_volumes)?;
        let Some(jails) = &self.jails else {
            let host_overlay = vm_config
                .rootfs_path
                .as_ref()
                .map(|_| PathBuf::from(&overlay_path));
            return Ok(PreparedRuntime {
                host_socket: self.socket_path_for(id),
                socket_argument: self.socket_path_for(id),
                vm_config: vm_config.clone(),
                host_rootfs: vm_config.rootfs_path.clone(),
                guest_overlay: host_overlay.as_ref().map(|path| path.display().to_string()),
                host_overlay,
                guest_snapshot: snapshot.map(|(path, _)| path.display().to_string()),
                data_volumes,
                jail: None,
                vmm_directory: None,
            });
        };
        let lease = jails.lease(id)?;
        let staged = self.stage_jail_files(id, &lease, vm_config, snapshot);
        let vmm_directory = match staged {
            Ok(directory) => directory,
            Err(error) => {
                let _ = jails.release(id);
                return Err(error);
            }
        };
        let (rootfs_path, host_overlay, guest_overlay) = if vm_config.rootfs_path.is_some() {
            // VMM-created scratch paths are returned to taritd for an
            // inode-identity ownership handoff. Keep every jailed VMM
            // path absolute so host_path_for_vmm maps it back beneath
            // this VM's jail root; a relative `assets/...` path would
            // incorrectly resolve against taritd's working directory.
            let overlay_path = jail_guest_path(&lease.root, Path::new(&overlay_path))?;
            (
                Some(PathBuf::from(JAIL_ROOTFS_PATH)),
                Some(lease.root.join(overlay_path.trim_start_matches('/'))),
                Some(overlay_path),
            )
        } else {
            (None, None, None)
        };
        Ok(PreparedRuntime {
            host_socket: lease.root.join(JAIL_SOCKET_PATH.trim_start_matches('/')),
            socket_argument: PathBuf::from(JAIL_SOCKET_PATH),
            vm_config: vm_config.with_jail_paths(rootfs_path),
            host_rootfs: vm_config
                .rootfs_path
                .as_ref()
                .map(|_| lease.root.join(JAIL_ROOTFS_PATH.trim_start_matches('/'))),
            host_overlay,
            guest_overlay,
            guest_snapshot: snapshot.map(|_| JAIL_RESTORE_PATH.to_string()),
            data_volumes,
            jail: Some(lease),
            vmm_directory: Some(vmm_directory),
        })
    }

    fn prepare_data_volumes(
        &self,
        volumes: &[VmDataVolumeConfig],
    ) -> Result<Vec<PreparedBlockAttachment>, OrchError> {
        if volumes.is_empty() {
            return Ok(Vec::new());
        }
        volumes
            .iter()
            .map(|volume| {
                let provider = crate::volume_provider::open(&self.config, &volume.provider)?;
                provider
                    .prepare(
                        volume.backing_name(),
                        volume.size_bytes,
                        if volume.read_only {
                            AccessMode::ReadOnlyMany
                        } else {
                            AccessMode::ReadWriteOnce
                        },
                        volume.generation,
                    )
                    .map_err(|error| {
                        tracing::error!(volume_id = %volume.id, %error,
                            "prepare runtime volume failed closed");
                        OrchError::Internal(format!("prepare runtime volume {} failed", volume.id))
                    })
            })
            .collect()
    }

    fn release_jail(&self, id: Uuid) -> Result<(), OrchError> {
        match &self.jails {
            Some(jails) => jails.release(id),
            None => Ok(()),
        }
    }

    fn jail_identity(&self, id: Uuid) -> Result<Option<(u32, u32)>, OrchError> {
        match &self.jails {
            Some(jails) => jails.identity(id),
            None => Ok(None),
        }
    }

    fn host_path_for_vmm(&self, id: Uuid, path: &str) -> PathBuf {
        match &self.jails {
            Some(jails) if Path::new(path).is_absolute() => {
                jails.root_for(id).join(path.trim_start_matches('/'))
            }
            _ => PathBuf::from(path),
        }
    }

    /// Poll every locally owned process without allocating a thread per VM.
    /// The caller runs this on the bounded blocking pool from the existing
    /// lifecycle reconciliation cadence.
    pub(crate) fn scan_for_exited_processes(&self) {
        let processes = self
            .running
            .lock()
            .map(|running| {
                running
                    .iter()
                    .map(|(id, vm)| (*id, vm.process.clone(), Arc::clone(&vm.operation_gate)))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        // User VMs first: their exits are what users and the lifecycle
        // reconciler wait on, and warm cleanup retries can be slow.
        for (id, process, operation_gate) in processes {
            match process.try_exit() {
                Ok(Some(status)) => {
                    self.reconcile_process_exit(id, process.pid, &status, operation_gate);
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::error!(vm = %id, pid = process.pid, %error, "VMM exit scan failed");
                }
            }
        }
        let now = Instant::now();
        let warm_processes = self
            .warm
            .lock()
            .map(|warm| {
                warm.iter()
                    .map(|entry| {
                        (
                            entry.id,
                            entry.vm.clone(),
                            entry.retiring,
                            entry.retirement.due(now),
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for (id, vm, retiring, due) in warm_processes {
            if retiring {
                // A failed warm cleanup is retried with backoff, never once
                // per scan.
                if due {
                    let _ = self.cleanup_retiring_warm(id, &vm, true);
                }
            } else {
                match vm.process.try_exit() {
                    Ok(Some(status)) => self.reconcile_process_exit(
                        id,
                        vm.pid,
                        &status,
                        Arc::clone(&vm.operation_gate),
                    ),
                    Ok(None) => {}
                    Err(error) => {
                        tracing::error!(vm = %id, pid = vm.pid, %error, "warm VMM exit scan failed")
                    }
                }
            }
        }
        if let Some(net) = &self.net {
            net.retry_pending_cleanup();
        }
    }

    fn reconcile_process_exit(
        &self,
        id: Uuid,
        pid: u32,
        status: &str,
        operation_gate: Arc<AsyncMutex<()>>,
    ) {
        enum Location {
            Running(RunningVm),
            Warm(RunningVm),
        }

        // A completed live operation persists its state before releasing this
        // gate. Once the dead runtime is removed below, no new operation can
        // obtain the gate, preventing a late pause/resume result from replacing
        // the terminal error state.
        let _operation = operation_gate.blocking_lock();
        let gate = self.blocking_fence_vm_lifecycle(id);
        let location = self
            .running
            .lock()
            .ok()
            .and_then(|mut running| {
                running
                    .get(&id)
                    .is_some_and(|vm| vm.pid == pid)
                    .then(|| running.remove(&id).map(Location::Running))
                    .flatten()
            })
            .or_else(|| {
                self.warm.lock().ok().and_then(|mut warm| {
                    warm.iter_mut()
                        .find(|vm| vm.id == id && vm.vm.pid == pid)
                        .map(|entry| {
                            entry.retiring = true;
                            entry.handover = None;
                            Location::Warm(entry.vm.clone())
                        })
                })
            });
        drop(gate);

        let Some(location) = location else {
            // Expected teardown removed ownership before signalling the child.
            return;
        };
        let vm = match location {
            Location::Running(vm) => vm,
            Location::Warm(vm) => {
                drop(_operation);
                tracing::warn!(vm = %id, pid, %status, "warm VMM exited; capacity will be replenished");
                let _ = self.cleanup_retiring_warm(id, &vm, false);
                return;
            }
        };
        let cleanup_error = self.teardown_vm(id, &vm).err().map(|error| {
            tracing::error!(vm = %id, pid, %error, "unexpected VMM exit cleanup incomplete");
            error.to_string()
        });
        self.release_reservation_after_cleanup(id);
        tracing::error!(vm = %id, pid, %status, "VMM exited unexpectedly");
        if let Ok(mut exits) = self.unexpected_exits.lock() {
            exits.push_back(UnexpectedVmmExit {
                id,
                pid,
                status: status.to_string(),
                cleanup_error,
            });
        }
    }

    /// Inspect local runtime failures without withdrawing their retry ownership. The
    /// process watcher already removed runtime resources and released capacity;
    /// callers must persist an Error/Stopped observed state for these VM ids.
    pub(crate) fn pending_unexpected_exits(&self) -> Vec<UnexpectedVmmExit> {
        self.unexpected_exits
            .lock()
            .map(|exits| exits.iter().cloned().collect())
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) fn enqueue_unexpected_exit_for_test(&self, exit: UnexpectedVmmExit) {
        self.unexpected_exits.lock().unwrap().push_back(exit);
    }

    /// Acknowledge only after a retryable lifecycle intent owns this exit.
    pub(crate) fn acknowledge_unexpected_exit(&self, exit: &UnexpectedVmmExit) {
        if let Ok(mut exits) = self.unexpected_exits.lock() {
            exits.retain(|pending| pending != exit);
        }
    }

    /// Build `vmm serve` cgroup arguments from the exact scheduler reservation.
    /// Cold boot and restore receive identical CPU, memory and PID enforcement.
    fn cgroup_args(
        &self,
        id: Uuid,
        shape: ResourceShape,
        runtime: &PreparedRuntime,
    ) -> Result<Vec<String>, OrchError> {
        let Some(path) = self.exact_vm_cgroup_path(id) else {
            return Ok(Vec::new());
        };
        let cpu_millis = shape
            .vcpus
            .checked_mul(1_000)
            .ok_or_else(|| OrchError::BadRequest("vCPU cgroup limit overflow".into()))?;
        let max_mib = shape
            .memory_mib
            .checked_add(shape.memory_mib / 2)
            .and_then(|value| value.checked_add(256))
            .ok_or_else(|| OrchError::BadRequest("memory cgroup limit overflow".into()))?;
        let mut args = vec![
            "--cgroup".to_string(),
            path.display().to_string(),
            "--cgroup-pids-max".to_string(),
            self.config.vm_cgroup_pids_max.to_string(),
            "--cgroup-cpu-max".to_string(),
            format!("{cpu_millis}m"),
            "--cgroup-memory-max".to_string(),
            format!("{max_mib}M"),
        ];
        if let Some(io_max) = self.cgroup_io_max_arg(runtime)? {
            args.push("--cgroup-io-max".to_string());
            args.push(io_max);
        }
        Ok(args)
    }

    #[cfg(target_os = "linux")]
    fn cgroup_io_max_arg(&self, runtime: &PreparedRuntime) -> Result<Option<String>, OrchError> {
        self.cgroup_io_max_for_backings(
            runtime.host_rootfs.as_deref(),
            runtime.host_overlay.as_deref(),
            runtime.data_volumes.iter().map(|volume| {
                volume.file.metadata().map_err(|error| {
                    OrchError::Internal(format!(
                        "inspect persistent volume for cgroup io.max: {error}"
                    ))
                })
            }),
        )
    }

    #[cfg(any(target_os = "linux", test))]
    fn cgroup_io_max_for_backings(
        &self,
        rootfs: Option<&Path>,
        overlay: Option<&Path>,
        data_volumes: impl IntoIterator<Item = Result<std::fs::Metadata, OrchError>>,
    ) -> Result<Option<String>, OrchError> {
        use std::collections::BTreeSet;

        let quota = &self.config.vm_io_quota;
        if !quota.is_configured() {
            return Ok(None);
        }

        let mut devices = BTreeSet::new();
        if let Some(rootfs) = rootfs {
            let metadata = std::fs::metadata(rootfs).map_err(|error| {
                OrchError::Internal(format!(
                    "stat VM rootfs {} for cgroup io.max: {error}",
                    rootfs.display()
                ))
            })?;
            devices.insert(cgroup_device_number(&metadata)?);
            let overlay = overlay.ok_or_else(|| {
                OrchError::Internal("rootfs-backed VM is missing an overlay path".into())
            })?;
            let overlay_backing = if overlay.exists() {
                overlay
            } else {
                overlay.parent().ok_or_else(|| {
                    OrchError::Internal(format!(
                        "overlay path {} has no backing directory",
                        overlay.display()
                    ))
                })?
            };
            let metadata = std::fs::metadata(overlay_backing).map_err(|error| {
                OrchError::Internal(format!(
                    "stat VM overlay backing {} for cgroup io.max: {error}",
                    overlay_backing.display()
                ))
            })?;
            devices.insert(cgroup_device_number(&metadata)?);
        }
        for metadata in data_volumes {
            devices.insert(cgroup_device_number(&metadata?)?);
        }
        if devices.is_empty() {
            return Ok(None);
        }

        let suffix = [
            quota.read_bps_max.map(|value| format!(" rbps={value}")),
            quota.write_bps_max.map(|value| format!(" wbps={value}")),
            quota.read_iops_max.map(|value| format!(" riops={value}")),
            quota.write_iops_max.map(|value| format!(" wiops={value}")),
        ]
        .into_iter()
        .flatten()
        .collect::<String>();
        Ok((!suffix.is_empty()).then(|| {
            devices
                .into_iter()
                .map(|device| format!("{device}{suffix}"))
                .collect::<Vec<_>>()
                .join("\n")
        }))
    }

    #[cfg(not(target_os = "linux"))]
    fn cgroup_io_max_arg(&self, _runtime: &PreparedRuntime) -> Result<Option<String>, OrchError> {
        Ok(None)
    }

    fn readopted_cgroup_limit_plan(
        &self,
        record: &VmRecord,
        volumes: &[VmDataVolumeConfig],
    ) -> Result<CgroupLimitPlan, OrchError> {
        let cpu_quota = u64::from(record.vcpus)
            .checked_mul(100_000)
            .ok_or_else(|| OrchError::BadRequest("vCPU cgroup limit overflow".into()))?;
        let max_mib = record
            .memory_mib
            .checked_add(record.memory_mib / 2)
            .and_then(|value| value.checked_add(256))
            .ok_or_else(|| OrchError::BadRequest("memory cgroup limit overflow".into()))?;
        let memory_max = max_mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| OrchError::BadRequest("memory cgroup byte limit overflow".into()))?;
        let io_max = self.readopted_cgroup_io_max(record, volumes)?;
        Ok(CgroupLimitPlan {
            cpu_max: Some(format!("{cpu_quota} 100000")),
            cpu_weight: Some(NORMAL_CGROUP_CPU_WEIGHT),
            memory_max: Some(memory_max),
            pids_max: Some(self.config.vm_cgroup_pids_max),
            io_weight: self.config.vm_io_quota.is_configured().then_some(100),
            io_max,
            ..CgroupLimitPlan::default()
        })
    }

    #[cfg(any(target_os = "linux", test))]
    fn readopted_cgroup_io_max(
        &self,
        record: &VmRecord,
        volumes: &[VmDataVolumeConfig],
    ) -> Result<Option<String>, OrchError> {
        let layout = record.runtime_layout.as_ref().ok_or_else(|| {
            OrchError::Internal(format!(
                "VM {} has no runtime layout for cgroup recovery",
                record.id
            ))
        })?;
        let rootfs = record.rootfs_path.as_ref().map(|rootfs| {
            layout
                .jail_path
                .as_ref()
                .map(|jail| Path::new(jail).join(JAIL_ROOTFS_PATH.trim_start_matches('/')))
                .unwrap_or_else(|| PathBuf::from(rootfs))
        });
        let overlay = layout
            .overlay_path
            .as_deref()
            .map(|path| self.live_overlay_path(record.id, Path::new(path)));
        // The surviving VMM holds the writer lock. Reopening an attachment
        // would conflict with that lock even when the backing is healthy.
        let metadata = volumes.iter().filter_map(|volume| {
            let result = crate::volume_provider::open(&self.config, &volume.provider)
                .and_then(|provider| provider.backing_metadata(volume.backing_name(), volume.size_bytes)
                    .map_err(|e| OrchError::Internal(e.to_string())));
            match result {
                Ok(metadata) => Some(Ok(metadata)),
                Err(error) => {
                    tracing::warn!(vm = %record.id, volume = %volume.id, %error, "could not restore volume I/O limit");
                    None
                }
            }
        });
        self.cgroup_io_max_for_backings(rootfs.as_deref(), overlay.as_deref(), metadata)
    }

    #[cfg(all(not(target_os = "linux"), not(test)))]
    fn readopted_cgroup_io_max(
        &self,
        _record: &VmRecord,
        _volumes: &[VmDataVolumeConfig],
    ) -> Result<Option<String>, OrchError> {
        Ok(None)
    }

    fn reconcile_readopted_cgroup(
        &self,
        record: &VmRecord,
        pid: u32,
        volumes: &[VmDataVolumeConfig],
    ) -> Result<(), OrchError> {
        let Some(path) = self.exact_vm_cgroup_path(record.id) else {
            return Ok(());
        };
        let parent = self
            .config
            .vm_cgroup_parent
            .as_deref()
            .map(Path::new)
            .ok_or_else(|| OrchError::Internal("VM cgroup parent disappeared".into()))?;
        validate_owned_vm_cgroup(parent, &path, record.id, pid).map_err(|error| {
            OrchError::Internal(format!(
                "verify exact cgroup ownership for adopted VM {}: {error}",
                record.id
            ))
        })?;
        let apply = |volumes: &[VmDataVolumeConfig]| {
            let plan = self.readopted_cgroup_limit_plan(record, volumes)?;
            apply_and_verify_cgroup_limits(&path, &plan).map_err(|error| {
                OrchError::Internal(format!(
                    "reapply cgroup limits for adopted VM {} in {}: {error}",
                    record.id,
                    path.display()
                ))
            })
        };
        match apply(volumes) {
            // Limiting the attached volumes is an addition: when it cannot be
            // done, keep the VM with the rootfs and overlay limits alone.
            Err(error) if !volumes.is_empty() => {
                tracing::warn!(vm = %record.id, %error,
                    "re-adopting VM without attached-volume I/O limits");
                apply(&[])
            }
            result => result,
        }
    }

    /// The VMM creates this child and applies the VM's exact CPU, memory and PID
    /// limits to it. Warm-pool prioritization may change `cpu.weight` inside
    /// this child, but must never move the process to a different cgroup.
    fn exact_vm_cgroup_path(&self, id: Uuid) -> Option<PathBuf> {
        self.config
            .vm_cgroup_parent
            .as_ref()
            .map(|parent| Path::new(parent).join(format!("tarit-{id}")))
    }

    /// Whether every process that can hold this VM's disks is known to have
    /// exited. Its exact cgroup holds them all and is removable only once
    /// they have closed their files, so it must be gone. Without one, the
    /// tracked process must be the VMM itself: a PID-namespace launcher's
    /// death says nothing about the VMM child it leaves.
    /// [`Self::disk_writers_exited`], first removing the exact cgroup if it
    /// has emptied since teardown gave up on it: only an empty one goes.
    pub(crate) fn disk_writers_exited_now(&self, id: Uuid) -> bool {
        if let Some(path) = self.exact_vm_cgroup_path(id) {
            let _ = remove_dir_if_present(&path);
        }
        self.disk_writers_exited(id)
    }

    pub(crate) fn disk_writers_exited(&self, id: Uuid) -> bool {
        match self.exact_vm_cgroup_path(id) {
            Some(path) => std::fs::symlink_metadata(path)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            None => !self
                .config
                .vm_jail
                .as_ref()
                .is_some_and(|jail| jail.pid_namespace),
        }
    }

    /// Whether a VM is being started, woken or put to sleep, or a pooled one made.
    pub(crate) fn is_starting_vms(&self) -> bool {
        self.owned_tasks.lock().is_ok_and(|tasks| !tasks.is_empty())
            || self.booting.lock().is_ok_and(|booting| !booting.is_empty())
    }

    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire) || self.admission.is_closed()
    }

    /// A cordoned node keeps serving its VMs but creates no new ones.
    pub(crate) fn is_cordoned(&self) -> bool {
        self.cordoned.load(Ordering::Acquire)
    }

    pub(crate) fn set_cordoned(&self, cordoned: bool) {
        if self.cordoned.swap(cordoned, Ordering::AcqRel) != cordoned {
            if cordoned {
                tracing::warn!("node cordoned: new VMs are placed on other nodes");
            } else {
                tracing::info!("node uncordoned: accepting new VMs");
            }
        }
    }

    pub fn begin_shutdown(&self) {
        self.admission.close();
        self.shutting_down.store(true, Ordering::Release);
    }

    pub(crate) fn admission_gate(&self) -> Arc<VmAdmissionGate> {
        Arc::clone(&self.admission)
    }

    pub(crate) fn disk_pressure_snapshot(&self) -> DiskPressureSnapshot {
        self.disk_pressure.snapshot()
    }

    pub(crate) fn refresh_disk_pressure(&self) -> Result<DiskPressureSnapshot, OrchError> {
        self.disk_pressure.refresh()
    }

    /// Wait for a turn to capture a snapshot. Held until the snapshot's
    /// files are durable, so writes and syncs of different VMs' snapshots do
    /// not all share the device at once.
    pub(crate) async fn snapshot_permit(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, OrchError> {
        Arc::clone(&self.snapshot_permits)
            .acquire_owned()
            .await
            .map_err(|_| OrchError::Unavailable("snapshot capture is shut down".into()))
    }

    pub(crate) fn disk_sweep_interval(&self) -> Duration {
        self.disk_pressure.sweep_interval()
    }

    fn reserve_snapshot_space(
        &self,
        id: Uuid,
        memory_mib: u64,
        overlay: Option<&Path>,
    ) -> Result<DiskReservation, OrchError> {
        let ram_bytes = memory_mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| OrchError::BadRequest("snapshot RAM estimate overflow".into()))?;
        let overlay_bytes = if let Some(path) = overlay {
            match std::fs::metadata(path) {
                Ok(metadata) => metadata.blocks().saturating_mul(512),
                Err(error) => {
                    return Err(OrchError::Internal(format!(
                        "estimate snapshot overlay {}: {error}",
                        path.display()
                    )))
                }
            }
        } else {
            0
        };
        let scratch_path = match &self.jails {
            Some(jails) => jails.root_for(id).join("tmp"),
            None => std::env::temp_dir(),
        };
        let mut growth = vec![
            PathGrowth {
                path: scratch_path,
                bytes: ram_bytes,
                inodes: 1,
            },
            PathGrowth {
                path: self.snapshot_ram_staging_path(),
                bytes: ram_bytes,
                inodes: 1,
            },
            PathGrowth {
                path: self
                    .config
                    .socket_dir
                    .join("snapshots")
                    .join(".integrity-reservation"),
                bytes: ram_bytes
                    .saturating_add(overlay_bytes)
                    .div_ceil(u64::from(tarit_proto::INTEGRITY_CHUNK_SIZE))
                    .saturating_mul(32)
                    .saturating_add(4096),
                inodes: 1,
            },
        ];
        if overlay.is_some() {
            growth.push(PathGrowth {
                path: self.snapshot_overlay_staging_path(),
                bytes: overlay_bytes,
                inodes: 1,
            });
        }
        self.disk_pressure.reserve_growth("VM snapshot", growth)
    }

    pub(crate) fn reserve_artifact_localization(
        &self,
        directory: PathBuf,
        bytes: u64,
        inodes: u64,
    ) -> Result<DiskReservation, OrchError> {
        self.disk_pressure.reserve_growth(
            "artifact localization",
            [PathGrowth {
                path: directory,
                bytes,
                inodes,
            }],
        )
    }

    pub(crate) fn sweep_owned_artifacts(
        &self,
        mut references: ArtifactReferences,
    ) -> Result<GcReport, OrchError> {
        // Hold the authoritative runtime registry through deletion. Creation
        // registers before materializing artifacts, and teardown unregisters
        // only after deletion, so every live jail/overlay is continuously
        // protected even while moving between booting, warm, and running maps.
        let owners = self
            .artifact_owners
            .lock()
            .map_err(|_| OrchError::Internal("artifact ownership registry poisoned".into()))?;
        references.active_vm_ids.extend(owners.keys().copied());
        references.runtime_paths.extend(
            owners
                .keys()
                .map(|id| PathBuf::from(self.overlay_path_for(*id))),
        );
        // Publication holds this registry while staging names are atomically
        // renamed into the GC namespace. Holding the same lock through the
        // sweep closes the rename-to-registration race.
        let in_progress = self
            .in_progress_artifacts
            .lock()
            .map_err(|_| OrchError::Internal("artifact publication registry poisoned".into()))?;
        references.runtime_paths.extend(in_progress.iter().cloned());
        if let Ok(golden) = self.golden_artifacts.lock() {
            references
                .runtime_paths
                .extend(golden.iter().map(|artifact| artifact.path().to_path_buf()));
        }
        let report = crate::disk::sweep_owned_artifacts(
            &self.config.socket_dir,
            self.config
                .vm_jail
                .as_ref()
                .map(|jail| jail.base_dir.as_path()),
            &references,
            self.disk_pressure.artifact_min_age(),
        )?;
        if let Some(jails) = &self.jails {
            jails.reconcile_present()?;
            jails.assets.sweep(self.disk_pressure.artifact_min_age());
        }
        self.disk_pressure.record_sweep(&report);
        self.disk_pressure.refresh()?;
        Ok(report)
    }

    fn publish_artifacts(
        &self,
        artifacts: &mut [(OwnedArtifact, PathBuf)],
    ) -> Result<Vec<PathBuf>, OrchError> {
        let mut registered = self
            .in_progress_artifacts
            .lock()
            .map_err(|_| OrchError::Internal("artifact publication registry poisoned".into()))?;
        let paths = artifacts
            .iter()
            .map(|(_, destination)| destination.clone())
            .collect::<Vec<_>>();
        registered.extend(paths.iter().cloned());
        for (artifact, destination) in artifacts.iter_mut() {
            if let Err(error) = artifact.publish(destination) {
                for path in &paths {
                    registered.remove(path);
                }
                return Err(OrchError::Internal(format!(
                    "publish snapshot artifact {}: {error}",
                    destination.display()
                )));
            }
        }
        Ok(paths)
    }

    #[cfg(test)]
    pub(crate) fn admission_is_closed(&self) -> bool {
        self.admission.is_closed()
    }

    /// Why a boot, restore or warm claim stopped before it published. While
    /// taritd shuts down that is the shutdown, and the request can be sent
    /// again (429). Otherwise its own lifecycle was cancelled by a delete or a
    /// stop of the VM, and asking again cannot succeed: the VM is gone. A wake
    /// racing a delete used to be told taritd was shutting down.
    fn shutdown_error(&self) -> OrchError {
        if self.is_shutting_down() {
            shutdown_error()
        } else {
            OrchError::NotFound("the VM was deleted while it was starting".into())
        }
    }

    fn configure_refill_cgroup(&self, id: Uuid, pid: u32) -> Result<(), OrchError> {
        let cgroup = &self.config.warm_pool.refill_cgroup;
        if let Some(path) = self.exact_vm_cgroup_path(id) {
            return write_cgroup_cpu_weight(&path, cgroup.cpu_weight).map_err(|error| {
                OrchError::Internal(format!(
                    "set refill CPU weight for exact VM cgroup {} (VM {id}, PID {pid}): {error}",
                    path.display()
                ))
            });
        }
        let Some(path) = cgroup.path.as_ref() else {
            return Ok(());
        };
        if let Err(e) = move_pid_to_configured_refill_cgroup(pid, path, cgroup.cpu_weight) {
            tracing::warn!(
                pid,
                path = %path.display(),
                cpu_weight = cgroup.cpu_weight,
                "refill cgroup placement skipped: {e}"
            );
        }
        Ok(())
    }

    fn configure_leased_cgroup(&self, id: Uuid, pid: u32) {
        if let Some(path) = self.exact_vm_cgroup_path(id) {
            if let Err(error) = write_cgroup_cpu_weight(&path, NORMAL_CGROUP_CPU_WEIGHT) {
                tracing::warn!(
                    vm = %id,
                    pid,
                    path = %path.display(),
                    cpu_weight = NORMAL_CGROUP_CPU_WEIGHT,
                    "failed to restore leased VM CPU weight in the exact VM cgroup: {error}"
                );
            }
            return;
        }
        if self.config.warm_pool.refill_cgroup.path.is_none() {
            return;
        }
        match default_cgroup_path() {
            Some(path) => {
                if let Err(e) = write_pid_to_cgroup(&path, pid) {
                    tracing::warn!(
                        pid,
                        path = %path.display(),
                        "failed to move leased warm VM back to default cgroup: {e}"
                    );
                }
            }
            None => {
                tracing::warn!(
                    pid,
                    "failed to move leased warm VM back to default cgroup: cgroup v2 path unavailable"
                );
            }
        }
    }

    /// [`Self::begin_boot_with_registration`] for a VM that somebody is
    /// waiting for and that only this host can start: a restore, a fork's
    /// child, or the wake of a hibernated VM. When the host is full, idle warm
    /// VMs, which nobody is using, are stopped one after another until it
    /// fits. A refill already under way parks a VM that can be stopped next,
    /// so it is waited for, briefly.
    ///
    /// Creates do the same in their admission loop, but try other nodes first.
    pub(crate) async fn begin_restore_with_registration<F, Fut>(
        self: &Arc<Self>,
        id: Uuid,
        shape: ResourceShape,
        mut on_registered: F,
    ) -> Result<BootTicket, OrchError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<(), OrchError>>,
    {
        const REFILL_WAIT: Duration = Duration::from_secs(2);
        const POLL: Duration = Duration::from_millis(5);
        let deadline = Instant::now() + REFILL_WAIT;
        let mut waiter = None;
        loop {
            let full = match self
                .begin_boot_with_registration(id, SpawnPurpose::Live, shape, &mut on_registered)
                .await
            {
                Err(error @ OrchError::HostCapacity { .. }) => error,
                result => return result,
            };
            // Holds off new refills, which would take the room made here.
            waiter.get_or_insert_with(|| self.wait_for_capacity());
            let refilling = self.is_refilling();
            let supervisor = Arc::clone(self);
            let reclaimed = tokio::task::spawn_blocking(move || supervisor.reclaim_idle_warm())
                .await
                .unwrap_or(false);
            if reclaimed {
                continue;
            }
            if !refilling || Instant::now() >= deadline {
                return Err(full);
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// Whether a warm-pool refill is booting or restoring a VM.
    fn is_refilling(&self) -> bool {
        self.booting.lock().is_ok_and(|booting| {
            booting
                .values()
                .any(|boot| boot.purpose == SpawnPurpose::Refill)
        })
    }

    pub(crate) async fn begin_boot_with_registration<F, Fut>(
        &self,
        id: Uuid,
        purpose: SpawnPurpose,
        shape: ResourceShape,
        on_registered: F,
    ) -> Result<BootTicket, OrchError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(), OrchError>>,
    {
        self.disk_pressure.ensure_admission(match purpose {
            SpawnPurpose::Live => "VM create or restore",
            SpawnPurpose::Refill => "warm-pool refill",
        })?;
        let _gate = self.share_vm_lifecycle(id).await;
        if self.is_shutting_down() {
            return Err(self.shutdown_error());
        }

        if self
            .booting
            .lock()
            .map_err(|_| OrchError::Internal("supervisor booting lock poisoned".into()))?
            .contains_key(&id)
        {
            return Err(OrchError::Conflict(format!(
                "VM {id} already has a registered boot"
            )));
        }

        let control = Arc::new(BootControl::new(purpose));
        let socket_path = self.socket_path_for(id);
        // The ownership registration is atomic, so of two concurrent boots of
        // one id only one gets past it.
        self.register_artifact_owner(id)?;
        let registered = self
            .booting
            .lock()
            .map_err(|_| OrchError::Internal("supervisor booting lock poisoned".into()))
            .map(|mut booting| {
                booting.insert(
                    id,
                    BootingVm {
                        socket_path,
                        process: None,
                        control: Arc::clone(&control),
                        purpose,
                    },
                );
            });
        if let Err(error) = registered {
            let _ = self.release_artifact_owner(id);
            return Err(error);
        }
        let completion = BootCompletionGuard::new(&control);
        // Reserve capacity before the durable registration so capacity
        // rejections leave no durable trace: the admission loop retries the
        // same id, and a leftover Error tombstone from a rejected attempt
        // would make the re-registration fail with an incarnation conflict.
        if let Err(error) = self.scheduler.try_reserve(id, shape) {
            let cause = match error {
                ReservationError::AlreadyReserved => {
                    OrchError::Conflict(format!("VM {id} already has a boot reservation"))
                }
                ReservationError::AccountingOverflow => {
                    OrchError::Internal("scheduler resource accounting failed".into())
                }
                ReservationError::VmLimit
                | ReservationError::VcpuLimit
                | ReservationError::MemoryLimit => OrchError::HostCapacity {
                    message: format!("{HOST_CAPACITY_EXHAUSTED}: {error:?}"),
                    retry_after_secs: 1,
                },
            };
            self.complete_cleaned_boot_failure(id, &control, &cause);
            self.release_artifact_owner(id)?;
            return Err(cause);
        }
        if let Err(error) = on_registered().await {
            self.scheduler.release(id);
            self.complete_cleaned_boot_failure(id, &control, &error);
            self.release_artifact_owner(id)?;
            return Err(error);
        }
        Ok(BootTicket {
            id,
            control,
            purpose,
            shape,
            completion,
        })
    }

    /// Wait for a boot already registered for this VM, or recognize the narrow
    /// handoff window after the runtime moved to `running`. The boot entry and
    /// its completion signal share one control object, so callers cannot mistake
    /// an unrelated leaked scheduler reservation for the active incarnation.
    pub(crate) async fn wait_for_registered_boot_or_running(
        &self,
        id: Uuid,
    ) -> Result<bool, OrchError> {
        let control = self
            .booting
            .lock()
            .map_err(|_| OrchError::Internal("supervisor booting lock poisoned".into()))?
            .get(&id)
            .map(|booting| Arc::clone(&booting.control));
        let Some(control) = control else {
            return self
                .running
                .lock()
                .map_err(|_| OrchError::Internal("supervisor lock poisoned".into()))
                .map(|running| running.contains_key(&id));
        };
        tokio::task::spawn_blocking(move || control.wait_for_completion())
            .await
            .map_err(|error| OrchError::Internal(format!("wait for registered boot: {error}")))??;
        Ok(true)
    }

    /// Register an operation before spawning its async worker. The API/refill
    /// caller only waits on a result channel; dropping that waiter never owns or
    /// cancels the registered operation.
    pub(crate) fn begin_owned_task(
        &self,
        id: Uuid,
        _purpose: SpawnPurpose,
    ) -> Result<Arc<OwnedTaskControl>, OrchError> {
        if self.is_shutting_down() {
            return Err(self.shutdown_error());
        }
        let mut tasks = self
            .owned_tasks
            .lock()
            .map_err(|_| OrchError::Internal("owned task lock poisoned".into()))?;
        if self.is_shutting_down() {
            return Err(self.shutdown_error());
        }
        if tasks.contains_key(&id) {
            return Err(OrchError::Conflict(format!(
                "VM {id} already has a supervisor-owned lifecycle task"
            )));
        }
        let control = Arc::new(OwnedTaskControl::new());
        tasks.insert(id, Arc::clone(&control));
        Ok(control)
    }

    pub(crate) fn finish_owned_task(
        &self,
        control: &Arc<OwnedTaskControl>,
        result: Result<(), OrchError>,
    ) {
        control.complete(result);
        if let Ok(mut tasks) = self.owned_tasks.lock() {
            tasks.retain(|_, current| !Arc::ptr_eq(current, control));
        }
    }

    fn bind_owned_task(&self, id: Uuid, control: &OwnedTaskControl) -> Result<(), OrchError> {
        let mut tasks = self
            .owned_tasks
            .lock()
            .map_err(|_| OrchError::Internal("owned task lock poisoned".into()))?;
        let existing_key = tasks.iter().find_map(|(existing_id, current)| {
            std::ptr::eq(Arc::as_ptr(current), control).then_some(*existing_id)
        });
        let Some(existing_key) = existing_key else {
            // Unit-level supervisor tests may exercise warm transfer without an
            // API-owned task. Production callers always register first.
            return Ok(());
        };
        if existing_key == id {
            return Ok(());
        }
        if tasks.contains_key(&id) {
            return Err(OrchError::Conflict(format!(
                "VM {id} already has a supervisor-owned lifecycle task"
            )));
        }
        let control = tasks.remove(&existing_key).ok_or_else(|| {
            OrchError::Internal(format!(
                "owned task key {existing_key} disappeared during warm transfer"
            ))
        })?;
        tasks.insert(id, control);
        Ok(())
    }

    pub(crate) async fn run_owned_task<T, F, Fut>(
        self: &Arc<Self>,
        id: Uuid,
        purpose: SpawnPurpose,
        operation: F,
    ) -> Result<T, OrchError>
    where
        T: Send + 'static,
        F: FnOnce(Arc<OwnedTaskControl>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T, OrchError>> + Send + 'static,
    {
        let control = self.begin_owned_task(id, purpose)?;
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        let worker_control = Arc::clone(&control);
        let worker = tokio::spawn(async move { operation(worker_control).await });
        let supervisor = Arc::clone(self);
        tokio::spawn(async move {
            let result = match worker.await {
                Ok(result) => result,
                Err(error) => {
                    let cause = OrchError::Internal(format!(
                        "supervisor-owned lifecycle worker failed: {error}"
                    ));
                    Err(match control.attached_boot() {
                        Some(boot) => supervisor.cleanup_registered_boot_failure(&boot, cause),
                        None => cause,
                    })
                }
            };
            let completion = match &result {
                Ok(_) => Ok(()),
                Err(_) if control.is_cancelled() && control.terminal_converged() => Ok(()),
                Err(error) => Err(OrchError::Internal(error.to_string())),
            };
            supervisor.finish_owned_task(&control, completion);
            let _ = result_tx.send(result);
        });
        result_rx.await.map_err(|_| {
            OrchError::Internal("supervisor-owned lifecycle worker ended before reporting".into())
        })?
    }

    #[cfg(test)]
    pub(crate) fn owned_task_is_cancelled_for_test(&self, id: Uuid) -> bool {
        let tasks = self.owned_tasks.lock().unwrap();
        tasks.get(&id).is_some_and(|task| task.is_cancelled())
    }

    #[cfg(test)]
    pub(crate) fn has_owned_task(&self, id: Uuid) -> bool {
        self.owned_tasks
            .lock()
            .map(|tasks| tasks.contains_key(&id))
            .unwrap_or(true)
    }

    fn request_boot_cancellation(&self, id: Uuid) {
        if let Ok(booting) = self.booting.lock() {
            if let Some(booting_vm) = booting.get(&id) {
                booting_vm.control.request_cancellation();
            }
        }
    }

    /// Cancel the VM's lifecycle worker, if it has one, and wait for it to
    /// end. Returns whether it left the VM terminal.
    ///
    /// How the worker's own operation ended is that request's answer, not the
    /// caller's: a rollback refused because the VM is busy must not fail the
    /// DELETE that waited for it. Once the worker is gone its gates are free,
    /// and what it left is for the caller to find under them, as a second
    /// DELETE would.
    pub(crate) fn cancel_and_wait_owned_task(&self, id: Uuid) -> Result<bool, OrchError> {
        let control = self
            .owned_tasks
            .lock()
            .map_err(|_| OrchError::Internal("owned task lock poisoned".into()))?
            .get(&id)
            .cloned();
        let Some(control) = control else {
            return Ok(false);
        };
        control.request_cancellation();
        self.request_boot_cancellation(id);
        if let Err(error) = control.wait_for_outcome()? {
            tracing::info!(vm = %id, %error, "the lifecycle operation a delete waited for had failed");
        }
        Ok(control.terminal_converged())
    }

    fn registered_owned_tasks(&self) -> Result<Vec<(Uuid, Arc<OwnedTaskControl>)>, OrchError> {
        Ok(self
            .owned_tasks
            .lock()
            .map_err(|_| OrchError::Internal("owned task lock poisoned".into()))?
            .iter()
            .map(|(id, control)| (*id, Arc::clone(control)))
            .collect())
    }

    fn signal_owned_tasks(&self) -> Result<Vec<(Uuid, Arc<OwnedTaskControl>)>, OrchError> {
        let tasks = self.registered_owned_tasks()?;
        for (id, control) in &tasks {
            control.request_cancellation();
            self.request_boot_cancellation(*id);
        }
        Ok(tasks)
    }

    fn wait_for_owned_tasks(
        tasks: Vec<(Uuid, Arc<OwnedTaskControl>)>,
    ) -> Vec<Result<(), OrchError>> {
        tasks
            .into_iter()
            .map(|(_, control)| control.wait_for_completion())
            .collect()
    }

    /// Admission is closed. Let workers finish their publication or rollback
    /// before the daemon runtime exits, including when VM reaping is disabled.
    pub(crate) async fn wait_all_owned_tasks(&self) -> Result<(), OrchError> {
        let tasks = self.registered_owned_tasks()?;
        tokio::task::spawn_blocking(move || Self::wait_for_owned_tasks(tasks))
            .await
            .map_err(|error| OrchError::Internal(format!("owned task wait join: {error}")))?
            .into_iter()
            .collect()
    }

    pub(crate) fn cancel_and_wait_all_owned_tasks(&self) -> Result<(), OrchError> {
        let outcomes = Self::wait_for_owned_tasks(self.signal_owned_tasks()?);
        let failures = outcomes
            .into_iter()
            .filter_map(Result::err)
            .map(|error| error.to_string())
            .collect::<Vec<_>>();
        if failures.is_empty() {
            Ok(())
        } else {
            Err(OrchError::Internal(failures.join("; ")))
        }
    }

    #[cfg(test)]
    fn pause_after_spawn_before_registry_attachment_for_test(&self) -> SpawnAttachmentPause {
        let pause = SpawnAttachmentPause::default();
        *self.spawn_attachment_pause.lock().unwrap() = Some(pause.clone());
        pause
    }

    #[cfg(test)]
    fn wait_after_spawn_before_registry_attachment(&self) {
        let pause = self
            .spawn_attachment_pause
            .lock()
            .ok()
            .and_then(|pause| pause.clone());
        if let Some(pause) = pause {
            pause.wait_after_spawn();
        }
    }

    #[cfg(test)]
    fn pause_after_warm_dequeue_for_test(&self) -> SpawnAttachmentPause {
        let pause = SpawnAttachmentPause::default();
        *self.warm_handoff_pause.lock().unwrap() = Some(pause.clone());
        pause
    }

    #[cfg(test)]
    fn wait_after_warm_dequeue_before_running_insert(&self) {
        let pause = self
            .warm_handoff_pause
            .lock()
            .ok()
            .and_then(|pause| pause.clone());
        if let Some(pause) = pause {
            pause.wait_after_spawn();
        }
    }

    #[cfg(test)]
    fn track_booting(
        &self,
        id: Uuid,
        socket_path: PathBuf,
        process: ManagedProcess,
        purpose: SpawnPurpose,
    ) -> Result<Arc<BootControl>, OrchError> {
        let control = Arc::new(BootControl::new(purpose));
        self.register_artifact_owner(id)?;
        let mut booting = self.booting.lock().map_err(|_| {
            let _ = self.release_artifact_owner(id);
            OrchError::Internal("supervisor booting lock poisoned".into())
        })?;
        booting.insert(
            id,
            BootingVm {
                socket_path,
                process: Some(process),
                control: Arc::clone(&control),
                purpose,
            },
        );
        Ok(control)
    }

    /// Hold VM `id`'s lifecycle for a boot, publication or claim. These hold
    /// it through fleet and store acknowledgements, so a stop waits only for
    /// its own VM's and never holds up another's.
    async fn share_vm_lifecycle(&self, id: Uuid) -> SharedVmLifecycle<'_> {
        let all = self.boot_gate.read().await;
        SharedVmLifecycle {
            _vm: self.vm_gates.of(id).read().await,
            _all: all,
        }
    }

    fn blocking_share_vm_lifecycle(&self, id: Uuid) -> SharedVmLifecycle<'_> {
        let all = self.boot_gate.blocking_read();
        SharedVmLifecycle {
            _vm: self.vm_gates.of(id).blocking_read(),
            _all: all,
        }
    }

    /// Exclude VM `id`'s boots, publications and claims, and shutdown.
    fn blocking_fence_vm_lifecycle(&self, id: Uuid) -> ExclusiveVmLifecycle<'_> {
        let all = self.boot_gate.blocking_read();
        ExclusiveVmLifecycle {
            _vm: self.vm_gates.of(id).blocking_write(),
            _all: all,
        }
    }

    /// Whether any create, restore or wake is waiting for host capacity.
    pub(crate) fn creates_waiting_for_capacity(&self) -> bool {
        self.capacity_waiters.load(Ordering::Acquire) > 0
    }

    /// Count a request as waiting for host capacity until the guard drops.
    pub(crate) fn wait_for_capacity(&self) -> CapacityWaiter<'_> {
        self.capacity_waiters.fetch_add(1, Ordering::AcqRel);
        CapacityWaiter {
            waiters: &self.capacity_waiters,
        }
    }

    /// Stop one idle warm VM so that a create which found the host full can
    /// take its capacity. Only VMs no claim has selected are eligible; a
    /// waiting create's own class has none of those, or it would have claimed
    /// one. Returns whether a VM was stopped and its capacity released.
    pub(crate) fn reclaim_idle_warm(&self) -> bool {
        self.reclaim_idle_warm_where(|_| true)
    }

    /// Whether any parked warm VM's spawn configuration fails `keep`.
    pub(crate) fn has_warm_outside(&self, keep: impl Fn(&VmSpawnConfig) -> bool) -> bool {
        self.warm
            .lock()
            .map(|warm| warm.iter().any(|vm| !vm.retiring && !keep(&vm.spec)))
            .unwrap_or(false)
    }

    /// Stop one unclaimed warm VM whose spawn configuration `select` accepts.
    pub(crate) fn reclaim_idle_warm_where(&self, select: impl Fn(&VmSpawnConfig) -> bool) -> bool {
        // Marked retiring under the warm lock, where claims select, and only if
        // no claim has it; the gate orders this against shutdown.
        let gate = self.boot_gate.blocking_read();
        if self.is_shutting_down() {
            return false;
        }
        let taken = self.warm.lock().ok().and_then(|mut warm| {
            let claims = self.warm_claims.lock().ok()?;
            let restoring = self.owned_tasks.lock().ok()?;
            let index = warm.iter().position(|vm| {
                !vm.retiring
                    && !claims.contains(&vm.id)
                    && !restoring.contains_key(&vm.id)
                    && select(&vm.spec)
            })?;
            let vm = warm.get_mut(index)?;
            vm.retiring = true;
            vm.handover = None;
            Some((vm.id, vm.vm.clone()))
        });
        drop(gate);
        let Some((id, vm)) = taken else {
            return false;
        };
        self.cleanup_retiring_warm(id, &vm, false).unwrap_or(false)
    }

    /// Retry failed warm teardown even while its process is still alive. The
    /// entry stays owned (unclaimable) until every cleanup step succeeds; its
    /// capacity is given back exactly once, at the latest by that success
    /// (see [`Self::record_failed_warm_cleanup`] for the earlier cases).
    /// `backed_off` (the exit scan's retry) skips an entry whose next retry
    /// is not due yet, checked after the operation gate so a retry queued
    /// behind a failing attempt does not run straight after it.
    fn cleanup_retiring_warm(
        &self,
        id: Uuid,
        vm: &RunningVm,
        backed_off: bool,
    ) -> Result<bool, OrchError> {
        let _operation = vm.operation_gate.blocking_lock();
        #[cfg(test)]
        TEST_WARM_CLEANUP_SAW_UNEXPECTED_EXITS
            .with(|seen| seen.set(self.unexpected_exits.lock().map(|exits| exits.len()).ok()));
        let now = Instant::now();
        if !self.warm.lock().is_ok_and(|warm| {
            warm.iter().any(|entry| {
                entry.id == id
                    && entry.vm.pid == vm.pid
                    && entry.retiring
                    && (!backed_off || entry.retirement.due(now))
            })
        }) {
            return Ok(false);
        }
        if let Err(error) = self.teardown_vm(id, vm) {
            self.record_failed_warm_cleanup(id, vm, &error);
            return Err(error);
        }
        let _gate = self.blocking_fence_vm_lifecycle(id);
        let removed = self.warm.lock().ok().and_then(|mut warm| {
            let index = warm
                .iter()
                .position(|entry| entry.id == id && entry.vm.pid == vm.pid && entry.retiring)?;
            warm.remove(index)
        });
        let Some(removed) = removed else {
            return Ok(false);
        };
        if !removed.retirement.capacity_released {
            self.release_reservation_after_cleanup(id);
        }
        tracing::info!(vm = %id, "retired warm VM cleaned up");
        Ok(true)
    }

    /// Keep both cleanup ownership and capacity until the VMM is confirmed
    /// dead. Once dead, release capacity even if a non-runtime cleanup step
    /// failed. The flag set under the warm lock makes release happen once.
    fn record_failed_warm_cleanup(&self, id: Uuid, vm: &RunningVm, error: &OrchError) {
        let dead = vm.process.death_confirmed();
        let now = Instant::now();
        let mut release = false;
        let mut attempts = 0;
        if let Ok(mut warm) = self.warm.lock() {
            if let Some(entry) = warm
                .iter_mut()
                .find(|entry| entry.id == id && entry.vm.pid == vm.pid && entry.retiring)
            {
                let retirement = &mut entry.retirement;
                retirement.failed_attempts = retirement.failed_attempts.saturating_add(1);
                attempts = retirement.failed_attempts;
                retirement.next_attempt_at = Some(now + warm_cleanup_retry_delay(attempts));
                if dead && !retirement.capacity_released {
                    retirement.capacity_released = true;
                    release = true;
                }
            }
        }
        if release {
            self.release_reservation_after_cleanup(id);
            tracing::error!(vm = %id, pid = vm.pid, attempts, %error, "warm VMM is dead but its cleanup failed; capacity released, cleanup retained for retry");
        } else if !dead {
            tracing::error!(vm = %id, pid = vm.pid, attempts, %error, "warm VMM death could not be confirmed; keeping its capacity reserved; operator intervention may be required");
        } else {
            tracing::error!(vm = %id, pid = vm.pid, attempts, %error, "warm VM teardown incomplete; retaining it for retry");
        }
    }

    #[cfg(test)]
    fn make_warm_cleanup_due_for_test(&self, id: Uuid) {
        for entry in self.warm.lock().unwrap().iter_mut() {
            if entry.id == id {
                entry.retirement.next_attempt_at = None;
            }
        }
    }

    fn release_reservation_after_cleanup(&self, id: Uuid) {
        self.scheduler.release(id);
    }

    /// A boot for the warm pool is cleaned up and was never published. No VM
    /// record will ever ask when its process ended, so nothing else would
    /// clear that boundary.
    fn finish_unpublished_cleanup(&self, id: Uuid) {
        self.release_reservation_after_cleanup(id);
        if let Err(error) = self.clear_runtime_stopped(id) {
            tracing::warn!(vm = %id, %error, "death boundary of an unpublished VM remains");
        }
    }

    pub(crate) fn release_reservation_after_terminal(&self, id: Uuid) -> Result<(), OrchError> {
        self.scheduler.release(id);
        Ok(())
    }

    /// Complete a registered live boot that failed before any VMM work began.
    /// The lifecycle owner performs the durable Error/Stopped transition and
    /// releases its reservation afterwards, so this only removes the boot entry.
    pub(crate) async fn abort_unstarted_boot(&self, ticket: &BootTicket) {
        let _gate = self.share_vm_lifecycle(ticket.id).await;
        let is_current = self
            .booting
            .lock()
            .ok()
            .and_then(|booting| booting.get(&ticket.id).cloned())
            .is_some_and(|booting_vm| Arc::ptr_eq(&booting_vm.control, &ticket.control));
        if is_current {
            self.complete_cleaned_boot_failure(
                ticket.id,
                &ticket.control,
                &OrchError::Internal("boot aborted before VMM startup".into()),
            );
            let _ = self.release_artifact_owner(ticket.id);
            if ticket.purpose == SpawnPurpose::Refill {
                self.release_reservation_after_cleanup(ticket.id);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn reserve_existing_for_test(&self, id: Uuid) {
        self.scheduler
            .try_reserve(id, ResourceShape::new(1, 1))
            .unwrap();
    }

    #[cfg(test)]
    pub(crate) fn warm_spawn_attempts_for_test(&self) -> usize {
        self.warm_spawn_attempts.load(Ordering::Relaxed)
    }

    /// A golden whose files do not exist: no clone of it restores.
    #[cfg(test)]
    pub(crate) fn publish_missing_golden_for_test(&self, spec: VmSpawnConfig) {
        self.publish_golden(
            spec,
            OperatorGolden {
                snapshot_path: "target/never-created/golden.snap".into(),
                overlay_path: None,
            },
        );
    }

    #[cfg(test)]
    pub(crate) fn seed_warm_for_test(
        &self,
        id: Uuid,
        spec: VmSpawnConfig,
    ) -> Result<(), OrchError> {
        self.seed_warm_process_for_test(id, spec, &mut Command::new("true"))
    }

    /// Park a VM of `class` as a refill does. An idle process stands in for
    /// its VMM; its network and its publication are the real ones.
    #[cfg(test)]
    pub(crate) async fn refill_for_test(
        self: &Arc<Self>,
        class: WarmClass,
    ) -> Result<Uuid, OrchError> {
        let id = Uuid::new_v4();
        let spec = VmSpawnConfig::from_warm_class(&self.config, &class);
        self.scheduler
            .try_reserve(id, spec.resource_shape())
            .unwrap();
        let process = ManagedProcess::new(Command::new("sleep").arg("60").spawn().unwrap());
        let socket = self.socket_path_for(id);
        let control =
            self.track_booting(id, socket.clone(), process.clone(), SpawnPurpose::Refill)?;
        let net = match &self.net {
            Some(net) => Some(net.provision(id)?),
            None => None,
        };
        let booted = BootedVm {
            id,
            vm: RunningVm::new(process.pid, socket, process, net),
            completion: BootCompletionGuard::new(&control),
            control,
        };
        self.publish_warm(booted, spec, class.egress, None).await?;
        Ok(id)
    }

    /// The network of a waiting or running VM.
    #[cfg(test)]
    pub(crate) fn network_for_test(&self, id: Uuid) -> Option<NetAlloc> {
        self.net.as_ref()?.allocation_for_vm(id).unwrap()
    }

    /// Take a VM's network down, as after a failed change to it.
    #[cfg(test)]
    pub(crate) fn contain_for_test(&self, id: Uuid) {
        let alloc = self.network_for_test(id).unwrap();
        let cause = OrchError::Internal("test".into());
        self.net.as_ref().unwrap().contain(&alloc, cause);
    }

    #[cfg(test)]
    pub(crate) fn enforces_for_test(&self, id: Uuid, allowlist: &[String]) -> bool {
        self.network_for_test(id)
            .is_some_and(|alloc| self.net.as_ref().unwrap().enforces(&alloc, allowlist))
    }

    #[cfg(test)]
    pub(crate) fn seed_warm_process_for_test(
        &self,
        id: Uuid,
        spec: VmSpawnConfig,
        vmm: &mut Command,
    ) -> Result<(), OrchError> {
        self.register_artifact_owner(id)?;
        self.scheduler
            .try_reserve(id, spec.resource_shape())
            .unwrap();
        let process = ManagedProcess::new(
            vmm.spawn()
                .map_err(|error| OrchError::Internal(format!("spawn warm test VMM: {error}")))?,
        );
        self.warm
            .lock()
            .map_err(|_| OrchError::Internal("warm lock poisoned".into()))?
            .push_back(WarmVm {
                given_egress: false,
                retiring: false,
                retirement: WarmRetirement::default(),
                id,
                vm: RunningVm::new(
                    process.pid,
                    PathBuf::from(format!("warm-test-{id}.sock")),
                    process,
                    None,
                ),
                spec,
                handover: None,
            });
        Ok(())
    }

    fn complete_booting(
        &self,
        id: Uuid,
        control: &Arc<BootControl>,
        result: Result<(), OrchError>,
    ) {
        if result.is_ok() {
            if let Ok(mut booting) = self.booting.lock() {
                if booting
                    .get(&id)
                    .is_some_and(|booting_vm| Arc::ptr_eq(&booting_vm.control, control))
                {
                    booting.remove(&id);
                }
            }
        }
        control.complete(result);
    }

    /// Cleanup success is not boot success: joiners must still observe the
    /// original failure. Teardown waiters see that nothing is owed, so they
    /// never re-run id-keyed cleanup against a newer boot of the same id.
    fn complete_cleaned_boot_failure(
        &self,
        id: Uuid,
        control: &Arc<BootControl>,
        cause: &OrchError,
    ) {
        if let Ok(mut booting) = self.booting.lock() {
            if booting
                .get(&id)
                .is_some_and(|vm| Arc::ptr_eq(&vm.control, control))
            {
                booting.remove(&id);
            }
        }
        control.complete_failed_cleaned(cause);
    }

    /// Retry the cleanup still owed by one exact boot. Acts only while that
    /// boot's own `booting` entry is registered; while it is, no newer boot of
    /// the id can register, so id-keyed teardown cannot reach another boot.
    /// Returns whether this call performed the cleanup (`false` when the boot
    /// is no longer registered because it was cleaned or published already).
    fn retry_owed_boot_cleanup(
        &self,
        id: Uuid,
        control: &Arc<BootControl>,
    ) -> Result<bool, OrchError> {
        let _cleanup = control
            .cleanup
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let booting_vm = self
            .booting
            .lock()
            .map_err(|_| OrchError::Internal("supervisor booting lock poisoned".into()))?
            .get(&id)
            .filter(|booting_vm| Arc::ptr_eq(&booting_vm.control, control))
            .cloned();
        let Some(booting_vm) = booting_vm else {
            return Ok(false);
        };
        self.retry_booting_cleanup(id, &booting_vm)?;
        self.complete_booting(id, control, Ok(()));
        Ok(true)
    }

    /// A teardown waiter's half of a cancelled boot: wait for its owner, then
    /// retry cleanup only if that exact boot still owes it.
    fn settle_cancelled_boot(&self, id: Uuid, control: &Arc<BootControl>) -> Result<(), OrchError> {
        match control.wait_for_outcome()? {
            BootCompletion::Succeeded | BootCompletion::FailedCleaned(_) => Ok(()),
            BootCompletion::CleanupOwed(completion_error) => self
                .retry_owed_boot_cleanup(id, control)
                .map(|_| ())
                .map_err(|retry_error| {
                    OrchError::Internal(format!(
                        "{completion_error}; retrying boot cleanup failed: {retry_error}"
                    ))
                }),
        }
    }

    fn cleanup_boot_failure(
        &self,
        id: Uuid,
        control: &Arc<BootControl>,
        vm: &RunningVm,
        cause: OrchError,
    ) -> OrchError {
        #[cfg(test)]
        note_boot_failure_cleanup();
        let mut cleanup_failures = self
            .teardown_vm(id, vm)
            .err()
            .map(|error| vec![error.to_string()])
            .unwrap_or_default();
        if vm.net.is_none() {
            if let Some(net) = &self.net {
                if let Err(error) = net.teardown_vm_id(id) {
                    cleanup_failures.push(format!(
                        "teardown partially provisioned network allocation: {error}"
                    ));
                }
            }
        }
        if cleanup_failures.is_empty() {
            self.complete_cleaned_boot_failure(id, control, &cause);
            if control.purpose == SpawnPurpose::Refill {
                self.finish_unpublished_cleanup(id);
            }
            cause
        } else {
            let cleanup = cleanup_failures.join("; ");
            let error = OrchError::Internal(format!(
                "{cause}; shutdown cleanup retained booting VM {id} for retry: {cleanup}"
            ));
            self.complete_booting(
                id,
                control,
                Err(OrchError::Internal(format!(
                    "boot cleanup retained resources for retry: {cleanup}"
                ))),
            );
            error
        }
    }

    fn cleanup_boot_failure_without_process(
        &self,
        id: Uuid,
        control: &Arc<BootControl>,
        cause: OrchError,
    ) -> OrchError {
        #[cfg(test)]
        note_boot_failure_cleanup();
        let mut cleanup_failures = Vec::new();
        if let Some(net) = &self.net {
            if let Err(error) = net.teardown_vm_id(id) {
                cleanup_failures.push(format!("teardown network allocation: {error}"));
            }
        }
        if let Err(error) = self.release_jail(id) {
            cleanup_failures.push(format!("release staged jail: {error}"));
        }
        if cleanup_failures.is_empty() {
            self.complete_cleaned_boot_failure(id, control, &cause);
            let _ = self.release_artifact_owner(id);
            if control.purpose == SpawnPurpose::Refill {
                self.release_reservation_after_cleanup(id);
            }
            cause
        } else {
            let cleanup = cleanup_failures.join("; ");
            let error = OrchError::Internal(format!(
                "{cause}; cleanup retained booting VM {id} for retry: {cleanup}"
            ));
            self.complete_booting(
                id,
                control,
                Err(OrchError::Internal(format!(
                    "boot cleanup retained resources for retry: {cleanup}"
                ))),
            );
            error
        }
    }

    pub(crate) fn cleanup_boot_join_failure(
        &self,
        boot: &BootIdentity,
        context: &str,
        join_error: tokio::task::JoinError,
    ) -> OrchError {
        self.cleanup_registered_boot_failure(
            boot,
            OrchError::Internal(format!("{context}: {join_error}")),
        )
    }

    /// Clean up after a boot whose owner is gone (its worker panicked or was
    /// dropped). Acts only on that exact boot: a boot that already completed
    /// its own cleanup, or a newer boot that reuses the id, is never touched.
    fn cleanup_registered_boot_failure(&self, boot: &BootIdentity, cause: OrchError) -> OrchError {
        let BootIdentity { id, control } = boot;
        let id = *id;
        control.request_cancellation();
        // The owner is gone, so its completion guard has already fired; this
        // only covers an owner that somehow left without one.
        if control.outcome().is_none() {
            control.complete(Err(OrchError::Internal(cause.to_string())));
        }
        if !matches!(control.outcome(), Some(BootCompletion::CleanupOwed(_))) {
            return cause;
        }
        match self.retry_owed_boot_cleanup(id, control) {
            Ok(cleaned) => {
                if cleaned && control.purpose == SpawnPurpose::Refill {
                    self.finish_unpublished_cleanup(id);
                }
                cause
            }
            Err(cleanup_error) => OrchError::Internal(format!(
                "{cause}; cleanup retained booting VM {id} for retry: {cleanup_error}"
            )),
        }
    }

    /// The supervisor-owned lifecycle worker observed cancellation after the
    /// synchronous boot completed but before publication transferred ownership.
    /// Clean the attached VMM/network before allowing terminal compensation.
    pub(crate) fn discard_booted_vm(&self, booted: BootedVm) -> OrchError {
        self.cleanup_boot_failure(
            booted.id,
            &booted.control,
            &booted.vm,
            self.shutdown_error(),
        )
    }

    pub(crate) async fn publish_running_with<T, F, Fut>(
        self: &Arc<Self>,
        booted: BootedVm,
        publish_lifecycle: F,
    ) -> Result<T, OrchError>
    where
        T: Send,
        F: FnOnce(u32, PathBuf) -> Fut + Send,
        Fut: std::future::Future<Output = Result<T, PublicationFailure>> + Send,
    {
        let BootedVm {
            id,
            vm,
            control,
            completion: _completion,
        } = booted;
        let pid = vm.pid;
        let socket_path = vm.socket_path.clone();
        let gate = self.share_vm_lifecycle(id).await;
        let boot_is_current = match self.booting.lock() {
            Ok(booting) => {
                boot_can_publish(&control, self.is_shutting_down())
                    && booting
                        .get(&id)
                        .is_some_and(|booting_vm| Arc::ptr_eq(&booting_vm.control, &control))
            }
            Err(_) => {
                drop(gate);
                return Err(self.cleanup_boot_failure(
                    id,
                    &control,
                    &vm,
                    OrchError::Internal("supervisor booting lock poisoned".into()),
                ));
            }
        };
        if !boot_is_current {
            drop(gate);
            return Err(self.cleanup_boot_failure(id, &control, &vm, self.shutdown_error()));
        }

        let (published, retained_error) = match publish_lifecycle(pid, socket_path.clone()).await {
            Ok(published) => (Some(published), None),
            Err(PublicationFailure(error)) => (None, Some(error)),
        };

        let mut running = match self.running.lock() {
            Ok(running) => running,
            Err(_) => {
                drop(gate);
                return Err(OrchError::Internal(
                    "supervisor lock poisoned after lifecycle publication; boot retained for retry"
                        .into(),
                ));
            }
        };
        let mut booting = match self.booting.lock() {
            Ok(booting) => booting,
            Err(_) => {
                drop(running);
                drop(gate);
                return Err(OrchError::Internal(
                    "supervisor booting lock poisoned after lifecycle publication; boot retained for retry"
                        .into(),
                ));
            }
        };
        if !boot_can_publish(&control, self.is_shutting_down())
            || !booting
                .get(&id)
                .is_some_and(|booting_vm| Arc::ptr_eq(&booting_vm.control, &control))
        {
            drop(booting);
            drop(running);
            drop(gate);
            return Err(self.cleanup_boot_failure(id, &control, &vm, self.shutdown_error()));
        }
        booting.remove(&id);
        running.insert(id, vm);
        control.complete(Ok(()));
        drop(booting);
        drop(running);
        drop(gate);
        match retained_error {
            Some(error) => Err(error),
            None => Ok(published.expect("successful publication has a result")),
        }
    }

    /// Park a VM that is ready. `egress` is its class's list.
    async fn publish_warm(
        self: &Arc<Self>,
        booted: BootedVm,
        spec: VmSpawnConfig,
        egress: Vec<String>,
        handover: Option<Handover>,
    ) -> Result<(), OrchError> {
        let BootedVm {
            id,
            vm,
            control,
            completion: _completion,
        } = booted;
        // The network opens last. A golden, and a clone until its repair, hook
        // and prewarm are done, can reach nothing.
        let given_egress = !egress.is_empty() && vm.net.is_some();
        if let (true, Some(alloc)) = (given_egress, vm.net.clone()) {
            let worker = Arc::clone(self);
            let set = tokio::task::spawn_blocking(move || match &worker.net {
                Some(net) => net.apply_egress(&alloc, &egress, &egress, false).map(drop),
                None => Ok(()),
            })
            .await
            .unwrap_or_else(|error| Err(OrchError::Internal(format!("warm egress: {error}"))));
            if let Err(error) = set {
                return Err(self.cleanup_boot_failure(id, &control, &vm, error));
            }
        }
        let gate = self.share_vm_lifecycle(id).await;
        let mut warm = match self.warm.lock() {
            Ok(warm) => warm,
            Err(_) => {
                drop(gate);
                return Err(self.cleanup_boot_failure(
                    id,
                    &control,
                    &vm,
                    OrchError::Internal("warm lock poisoned".into()),
                ));
            }
        };
        let mut booting = match self.booting.lock() {
            Ok(booting) => booting,
            Err(_) => {
                drop(warm);
                drop(gate);
                return Err(self.cleanup_boot_failure(
                    id,
                    &control,
                    &vm,
                    OrchError::Internal("supervisor booting lock poisoned".into()),
                ));
            }
        };
        if !boot_can_publish(&control, self.is_shutting_down())
            || !booting
                .get(&id)
                .is_some_and(|booting_vm| Arc::ptr_eq(&booting_vm.control, &control))
        {
            drop(booting);
            drop(warm);
            drop(gate);
            return Err(self.cleanup_boot_failure(id, &control, &vm, self.shutdown_error()));
        }
        booting.remove(&id);
        warm.push_back(WarmVm {
            given_egress,
            retiring: false,
            retirement: WarmRetirement::default(),
            id,
            vm,
            spec,
            handover,
        });
        control.complete(Ok(()));
        drop(booting);
        drop(warm);
        drop(gate);
        Ok(())
    }

    fn finish_booted_vm(
        &self,
        id: Uuid,
        control: Arc<BootControl>,
        vm: &RunningVm,
    ) -> Result<(), OrchError> {
        match self.teardown_vm(id, vm) {
            Ok(()) => {
                self.complete_booting(id, &control, Ok(()));
                if control.purpose == SpawnPurpose::Refill {
                    self.finish_unpublished_cleanup(id);
                }
                Ok(())
            }
            Err(error) => {
                self.complete_booting(
                    id,
                    &control,
                    Err(OrchError::Internal(format!(
                        "boot cleanup retained resources for retry: {error}"
                    ))),
                );
                Err(error)
            }
        }
    }

    fn wait_for_socket_or_cancellation(
        &self,
        socket_path: &Path,
        control: &BootControl,
    ) -> Result<(), OrchError> {
        let start = Instant::now();
        let mut delay = SOCKET_WAIT_INITIAL;
        while start.elapsed() < Duration::from_secs(30) {
            if control.is_cancelled() || self.is_shutting_down() {
                return Err(self.shutdown_error());
            }
            if socket_path.exists() {
                return Ok(());
            }
            std::thread::sleep(delay);
            delay = next_socket_wait_delay(delay);
        }
        Err(OrchError::Vmm(format!(
            "wait for socket: timed out waiting for {}",
            socket_path.display()
        )))
    }

    fn signal_booting_tasks(&self) -> Result<Vec<(Uuid, BootingVm)>, OrchError> {
        let booting = self
            .booting
            .lock()
            .map_err(|_| OrchError::Internal("supervisor booting lock poisoned".into()))?
            .iter()
            .map(|(id, booting_vm)| (*id, booting_vm.clone()))
            .collect::<Vec<_>>();
        for (_, booting_vm) in &booting {
            booting_vm.control.request_cancellation();
        }
        Ok(booting)
    }

    fn complete_cancelled_booting_tasks(
        &self,
        booting: Vec<(Uuid, BootingVm)>,
    ) -> Vec<(Uuid, SpawnPurpose, Result<(), OrchError>)> {
        booting
            .into_iter()
            .map(|(id, booting_vm)| {
                let outcome = self.settle_cancelled_boot(id, &booting_vm.control);
                (id, booting_vm.purpose, outcome)
            })
            .collect()
    }

    fn retry_booting_cleanup(&self, id: Uuid, booting_vm: &BootingVm) -> Result<(), OrchError> {
        let mut failures = booting_vm
            .process
            .as_ref()
            .and_then(|process| {
                self.teardown_vm(
                    id,
                    &RunningVm::new(
                        process.pid,
                        booting_vm.socket_path.clone(),
                        process.clone(),
                        None,
                    ),
                )
                .err()
            })
            .map(|error| vec![error.to_string()])
            .unwrap_or_default();
        if let Some(net) = &self.net {
            if let Err(error) = net.teardown_vm_id(id) {
                failures.push(format!("teardown retained network allocation: {error}"));
            }
        }
        if booting_vm.process.is_none() {
            if let Err(error) = self.release_jail(id) {
                failures.push(format!("release staged jail: {error}"));
            }
            if failures.is_empty() {
                if let Err(error) = self.release_artifact_owner(id) {
                    failures.push(format!("release boot artifact ownership: {error}"));
                }
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(OrchError::Internal(failures.join("; ")))
        }
    }

    fn spawn_server_for_boot(
        &self,
        ticket: &BootTicket,
        runtime: &PreparedRuntime,
        net_alloc: Option<NetAlloc>,
    ) -> Result<RunningVm, OrchError> {
        self.spawn_server_for_boot_with_writer(ticket, runtime, net_alloc, &mut Vec::new())
    }

    /// `writers` are the private files of a restore that are still being copied
    /// alongside the spawn. Every failure cleanup below cancels and joins them
    /// first, so jail/overlay removal never races a live writer.
    fn spawn_server_for_boot_with_writer(
        &self,
        ticket: &BootTicket,
        runtime: &PreparedRuntime,
        net_alloc: Option<NetAlloc>,
        writers: &mut Vec<FileSeeding>,
    ) -> Result<RunningVm, OrchError> {
        let id = ticket.id;
        let socket_path = runtime.host_socket.clone();
        let _ = std::fs::remove_file(&socket_path);
        // Every failure before the child exists cleans up and completes this
        // exact boot here, so callers never need an id-keyed cleanup.
        let cgroup_args = match self.cgroup_args(id, ticket.shape, runtime) {
            Ok(args) => args,
            Err(error) => {
                writers.clear();
                return Err(self.cleanup_boot_failure_without_process(id, &ticket.control, error));
            }
        };
        let boot_gate = self.blocking_share_vm_lifecycle(id);
        // The poisoned guard is dropped inside `map_err`, so nothing below
        // re-locks `booting` while this thread still holds it.
        let registered = self
            .booting
            .lock()
            .map_err(|_| OrchError::Internal("supervisor booting lock poisoned".into()))
            .map(|booting| {
                booting
                    .get(&id)
                    .is_some_and(|booting_vm| Arc::ptr_eq(&booting_vm.control, &ticket.control))
            });
        let registered = match registered {
            Ok(registered) => registered,
            Err(error) => {
                // The completion guard reports the failure; DELETE/stop-all own
                // the retry once the registry is usable again.
                drop(boot_gate);
                return Err(error);
            }
        };
        if !registered {
            // Not this boot's registration any more: id-keyed cleanup here could
            // reach a newer boot. The completion guard reports the failure.
            drop(boot_gate);
            return Err(OrchError::Conflict(format!(
                "boot registration changed for VM {id}"
            )));
        }
        if self.is_shutting_down() || ticket.control.is_cancelled() {
            drop(boot_gate);
            writers.clear();
            return Err(self.cleanup_boot_failure_without_process(
                id,
                &ticket.control,
                self.shutdown_error(),
            ));
        }
        #[cfg(target_os = "linux")]
        if let Err(error) = close_range_cloexec_supported() {
            drop(boot_gate);
            writers.clear();
            return Err(self.cleanup_boot_failure_without_process(id, &ticket.control, error));
        }
        let program = match (&runtime.jail, &runtime.vmm_directory) {
            (Some(_), Some(directory)) => Ok(staged_vmm_program(directory)),
            (Some(_), None) => Err(std::io::Error::other("jailed VMM was not staged")),
            (None, _) => configured_vmm_path(&self.config.vmm_bin),
        };
        let mut command = match program {
            Ok(program) => vmm_command(
                &program,
                runtime.jail.is_some(),
                !self.config.reap_on_shutdown,
            ),
            Err(error) => {
                drop(boot_gate);
                writers.clear();
                return Err(self.cleanup_boot_failure_without_process(
                    id,
                    &ticket.control,
                    OrchError::Internal(format!("resolve VMM executable: {error}")),
                ));
            }
        };
        command
            .arg("serve")
            .arg("--socket")
            .arg(&runtime.socket_argument)
            .args(&cgroup_args);
        if let Some(jail) = &runtime.jail {
            // Keep argv[0] the staged path that process checks and operators see.
            #[cfg(target_os = "linux")]
            command.arg0(jail.root.join(JAIL_VMM_BINARY));
            command
                .arg("--jail")
                .arg(&jail.root)
                .arg("--uid")
                .arg(jail.uid.to_string())
                .arg("--gid")
                .arg(jail.gid.to_string())
                .arg("--seccomp");
            if let Some(jail_config) = &self.config.vm_jail {
                if jail_config.pid_namespace {
                    command.arg("--pid-namespace");
                }
                if jail_config.network_namespace {
                    command.arg("--isolate-network");
                }
            }
        }
        #[cfg(target_os = "linux")]
        let inherited_tap = match net_alloc
            .as_ref()
            .map(|allocation| open_inherited_tap(&allocation.tap))
            .transpose()
        {
            Ok(fd) => fd,
            Err(error) => {
                drop(boot_gate);
                writers.clear();
                return Err(self.cleanup_boot_failure_without_process(id, &ticket.control, error));
            }
        };
        #[cfg(target_os = "linux")]
        let inherited_kvm = if runtime.jail.is_some() {
            match open_inherited_kvm() {
                Ok(file) => Some(file),
                Err(error) => {
                    drop(boot_gate);
                    writers.clear();
                    return Err(self.cleanup_boot_failure_without_process(
                        id,
                        &ticket.control,
                        error,
                    ));
                }
            }
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        {
            let mut keep = runtime
                .data_volumes
                .iter()
                .map(|v| v.file.as_raw_fd())
                .collect::<Vec<_>>();
            if let Some(file) = &inherited_kvm {
                let fd = file.as_raw_fd();
                command.env("VMM_KVM_FD", fd.to_string());
                keep.push(fd);
            }
            if let (Some(allocation), Some(tap)) = (&net_alloc, &inherited_tap) {
                let fd = tap.as_raw_fd();
                command.env("VMM_TAP_FDS", format!("{}={fd}", allocation.tap));
                keep.push(fd);
            }
            inherit_vmm_fds(&mut command, keep);
        }
        let child = match command
            .stdin(Stdio::null())
            // Preserve VMM diagnostics without per-VM log-pump threads. The
            // service manager owns bounded collection/rotation for taritd's
            // inherited stdout and stderr.
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
        {
            Ok(child) => child,
            Err(error) => {
                drop(boot_gate);
                writers.clear();
                return Err(self.cleanup_boot_failure_without_process(
                    id,
                    &ticket.control,
                    OrchError::Internal(format!("spawn vmm: {error}")),
                ));
            }
        };

        let process = ManagedProcess::new(child);
        let mut unregistered = UnregisteredBootProcess(Some(process.clone()));
        let pid = process.pid;
        // Attach cleanup ownership before observing cancellation. A cancelled
        // boot must remain retryable if its first teardown attempt fails.
        #[cfg(test)]
        self.wait_after_spawn_before_registry_attachment();
        let mut registration_lost = false;
        let attached = self
            .booting
            .lock()
            .map_err(|_| OrchError::Internal("supervisor booting lock poisoned".into()))
            .and_then(|mut booting| match booting.get_mut(&id) {
                Some(booting_vm) if Arc::ptr_eq(&booting_vm.control, &ticket.control) => {
                    booting_vm.socket_path = socket_path.clone();
                    booting_vm.process = Some(process.clone());
                    if ticket.control.is_cancelled() || self.is_shutting_down() {
                        Err(self.shutdown_error())
                    } else {
                        Ok(())
                    }
                }
                _ => {
                    registration_lost = true;
                    Err(OrchError::Conflict(format!(
                        "boot registration changed for VM {id}"
                    )))
                }
            });
        drop(boot_gate);
        if registration_lost {
            // This boot no longer owns the id, so id-keyed teardown could reach
            // a newer boot. `unregistered` kills only this child on return.
            return Err(attached.expect_err("lost registration is an error"));
        }
        // From here either the registry or the explicit failure cleanup owns it.
        unregistered.0 = None;
        let vm = RunningVm::new(pid, socket_path, process, net_alloc);
        if let Err(error) = attached {
            writers.clear();
            return Err(self.cleanup_boot_failure(id, &ticket.control, &vm, error));
        }
        Ok(vm)
    }

    /// Boot a VM (spawn `vmm serve`, wait for its socket, provision networking,
    /// send Create) without holding the running/warm locks.
    fn boot_vm(
        &self,
        ticket: BootTicket,
        vm_config: &VmSpawnConfig,
    ) -> Result<BootedVm, OrchError> {
        let overlay_path = self.overlay_path_for(ticket.id);
        self.boot_vm_with_overlay(ticket, vm_config, overlay_path)
    }

    fn boot_vm_with_overlay(
        &self,
        ticket: BootTicket,
        vm_config: &VmSpawnConfig,
        overlay_path: String,
    ) -> Result<BootedVm, OrchError> {
        let id = ticket.id;
        let runtime = match self.prepare_runtime(id, vm_config, overlay_path, None) {
            Ok(runtime) => runtime,
            Err(error) => {
                return Err(self.cleanup_boot_failure_without_process(id, &ticket.control, error));
            }
        };
        let net_alloc = match &self.net {
            Some(provisioner) => {
                match provisioner.provision_with_owner_and_policy(
                    id,
                    self.jail_identity(id).map_err(|error| {
                        self.cleanup_boot_failure_without_process(id, &ticket.control, error)
                    })?,
                    &vm_config.egress_declared,
                    &vm_config.egress_allowlist,
                    vm_config.egress_allow_existing,
                ) {
                    Ok(allocation) => Some(allocation),
                    Err(error) => {
                        let cause = match error {
                            error @ OrchError::Overloaded { .. } => error,
                            error => OrchError::Internal(format!("net provision: {error}")),
                        };
                        return Err(self.cleanup_boot_failure_without_process(
                            id,
                            &ticket.control,
                            cause,
                        ));
                    }
                }
            }
            None => None,
        };
        let base_vm = self.spawn_server_for_boot(&ticket, &runtime, net_alloc)?;
        if let Err(error) =
            self.wait_for_socket_or_cancellation(&base_vm.socket_path, &ticket.control)
        {
            return Err(self.cleanup_boot_failure(id, &ticket.control, &base_vm, error));
        }
        // `vmm serve` creates and joins its exact per-VM cgroup before binding
        // the control socket. Apply refill priority only after that readiness
        // boundary so an ENOENT cannot silently leave refills at normal weight.
        if ticket.purpose == SpawnPurpose::Refill {
            if let Err(error) = self.configure_refill_cgroup(id, base_vm.pid) {
                return Err(self.cleanup_boot_failure(id, &ticket.control, &base_vm, error));
            }
        }
        if !boot_can_publish(&ticket.control, self.is_shutting_down()) {
            return Err(self.cleanup_boot_failure(
                id,
                &ticket.control,
                &base_vm,
                self.shutdown_error(),
            ));
        }

        let vm = base_vm;
        if !boot_can_publish(&ticket.control, self.is_shutting_down()) {
            return Err(self.cleanup_boot_failure(id, &ticket.control, &vm, self.shutdown_error()));
        }

        let mut vmm_config = build_vmm_config(
            &runtime.vm_config,
            vm.net.as_ref(),
            &self.config.guest_dns,
            runtime.guest_overlay.clone(),
            &runtime.data_volumes,
        );
        if let Some(rootfs) = &vm_config.rootfs_path {
            skip_inode_table_init(&mut vmm_config.kernel.cmdline, rootfs);
        }
        let client = VmmClient::new(&vm.socket_path);
        if let Err(e) = client.create(vmm_config) {
            return Err(self.cleanup_boot_failure(
                id,
                &ticket.control,
                &vm,
                OrchError::Vmm(format!("create vm: {e}")),
            ));
        }
        if !boot_can_publish(&ticket.control, self.is_shutting_down()) {
            return Err(self.cleanup_boot_failure(id, &ticket.control, &vm, self.shutdown_error()));
        }

        Ok(BootedVm {
            id,
            vm,
            control: ticket.control,
            completion: ticket.completion,
        })
    }

    pub(crate) fn spawn_vm(
        &self,
        ticket: BootTicket,
        vm_config: VmSpawnConfig,
    ) -> Result<BootedVm, OrchError> {
        let booted = self.boot_vm(ticket, &vm_config)?;
        self.require_booted_guest_ready(booted, "cold boot")
    }

    fn require_booted_guest_ready(
        &self,
        booted: BootedVm,
        operation: &str,
    ) -> Result<BootedVm, OrchError> {
        if let Err(error) = self.await_ready(&booted.vm.socket_path, &booted.control) {
            return Err(self.cleanup_boot_failure(
                booted.id,
                &booted.control,
                &booted.vm,
                OrchError::Vmm(format!("{operation} readiness: {error}")),
            ));
        }
        Ok(booted)
    }

    fn require_restored_guest_ready_and_network(
        &self,
        booted: BootedVm,
    ) -> Result<BootedVm, OrchError> {
        let booted = self.require_booted_guest_ready(booted, "restore")?;
        if !boot_can_publish(&booted.control, self.is_shutting_down()) {
            return Err(self.cleanup_boot_failure(
                booted.id,
                &booted.control,
                &booted.vm,
                self.shutdown_error(),
            ));
        }
        if let Some(allocation) = &booted.vm.net {
            let repaired = rebind_restored_guest_network(
                &booted.vm.socket_path,
                allocation,
                &self.config.guest_dns,
            )
            .and_then(|()| verify_restored_guest_connectivity(allocation));
            if let Err(error) = repaired {
                return Err(self.cleanup_boot_failure(
                    booted.id,
                    &booted.control,
                    &booted.vm,
                    error,
                ));
            }
        }
        if !boot_can_publish(&booted.control, self.is_shutting_down()) {
            return Err(self.cleanup_boot_failure(
                booted.id,
                &booted.control,
                &booted.vm,
                self.shutdown_error(),
            ));
        }
        Ok(booted)
    }

    /// Restore a VM from a node-local snapshot file: spawn a fresh `vmm serve`,
    /// send Restore, and register the resumed VM. Host network bindings are
    /// always replaced with a fresh allocation; saved tap/IP bindings are never
    /// reused across VM incarnations. Before returning a publishable VM, the
    /// restored guest address and default route are rebound to that allocation
    /// and both guest configuration and host-to-guest connectivity are checked.
    ///
    /// `require_hook` admits the VM only after the guest's post-fork hook
    /// succeeded, even where the node does not require one.
    #[allow(clippy::too_many_arguments)]
    /// Returns the clone id the VMM gave this restore along with the VM.
    fn spawn_and_restore(
        &self,
        ticket: BootTicket,
        snapshot_path: &str,
        overlay: RestoreOverlay,
        vm_config: &VmSpawnConfig,
        shape: ResourceShape,
        integrity: Option<VerifiedSnapshotIntegrity>,
        require_hook: bool,
    ) -> Result<(BootedVm, Option<String>), OrchError> {
        let id = ticket.id;
        debug_assert_eq!(ticket.shape, shape);
        debug_assert_eq!(vm_config.resource_shape(), shape);
        let mut timer = PhaseTimer::start();
        let image = Path::new(snapshot_path);
        let overlay_path = self.restored_overlay_path(ticket.purpose, id, image);
        // The clones of a golden all start from one memory image. Unjailed VMMs
        // map it. Jailed ones each read it into memory of their own, which
        // spares a copy of the image per jail and keeps tenants apart.
        let memory_policy = if self.jails.is_some() && integrity.is_none() {
            RestoreMemoryPolicy::Eager
        } else {
            RestoreMemoryPolicy::Auto
        };
        let snapshot = Some((image, memory_policy));
        let runtime = match self.prepare_runtime(id, vm_config, overlay_path, snapshot) {
            Ok(runtime) => runtime,
            Err(error) => {
                return Err(self.cleanup_boot_failure_without_process(id, &ticket.control, error));
            }
        };
        timer.mark("prepare");
        let verified_disk = integrity.as_ref().and_then(|known| known.verified_disk);
        let (memory_integrity, overlay_integrity, integrity_chunk_size) = match integrity {
            Some(integrity) => {
                let manifest_path = if let Some(jail) = &runtime.jail {
                    let destination = jail
                        .root
                        .join(JAIL_RESTORE_INTEGRITY_PATH.trim_start_matches('/'));
                    if let Err(error) = copy_jail_asset(
                        Path::new(&integrity.manifest_path),
                        &destination,
                        jail.uid,
                        jail.gid,
                        &|| Ok(()),
                    ) {
                        return Err(self.cleanup_boot_failure_without_process(
                            id,
                            &ticket.control,
                            error,
                        ));
                    }
                    JAIL_RESTORE_INTEGRITY_PATH.to_string()
                } else {
                    integrity.manifest_path
                };
                (
                    Some(tarit_vmm_client::MemoryIntegrity {
                        manifest_path,
                        manifest_sha256: integrity.manifest_sha256,
                    }),
                    integrity.overlay,
                    integrity.chunk_size,
                )
            }
            None => (None, None, 0),
        };
        // Copying the private files needs nothing from the VMM, so it overlaps
        // network provisioning, the VMM spawn and socket readiness. The copies
        // are cancelled with the boot, and every failure cleanup below (and
        // inside spawn_server_for_boot_with_writer) cancels and joins them
        // first, so jail/overlay removal never races a live writer.
        let mut seeding = Vec::new();
        if let (Some(jail), true) = (&runtime.jail, memory_policy != RestoreMemoryPolicy::Eager) {
            match self.seed_jail_memory(jail, image, Arc::clone(&ticket.control)) {
                Ok(writer) => seeding.push(writer),
                Err(error) => {
                    return Err(self.cleanup_boot_failure_without_process(
                        id,
                        &ticket.control,
                        error,
                    ));
                }
            }
        }
        let overlay = match overlay {
            RestoreOverlay::None => None,
            RestoreOverlay::Seeded(source) => {
                let destination = runtime
                    .host_overlay
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(self.overlay_path_for(id)));
                seeding.push(FileSeeding::start(
                    source,
                    destination.clone(),
                    runtime.jail.as_ref().map(|jail| (jail.uid, jail.gid)),
                    overlay_integrity.clone(),
                    integrity_chunk_size,
                    verified_disk,
                    Some(Arc::clone(&ticket.control)),
                ));
                runtime
                    .guest_overlay
                    .clone()
                    .or_else(|| Some(destination.display().to_string()))
            }
        };
        let net_alloc = match &self.net {
            Some(provisioner) => {
                let owner = match self.jail_identity(id) {
                    Ok(owner) => owner,
                    Err(error) => {
                        seeding.clear();
                        return Err(self.cleanup_boot_failure_without_process(
                            id,
                            &ticket.control,
                            error,
                        ));
                    }
                };
                // The guest runs before its repair is acknowledged, so it
                // starts with no egress, as a fork child does.
                match provisioner.provision_with_owner_and_policy(id, owner, &[], &[], false) {
                    Ok(allocation) => Some(allocation),
                    Err(error) => {
                        seeding.clear();
                        return Err(self.cleanup_boot_failure_without_process(
                            id,
                            &ticket.control,
                            error,
                        ));
                    }
                }
            }
            None => None,
        };
        timer.mark("network");
        let base_vm =
            self.spawn_server_for_boot_with_writer(&ticket, &runtime, net_alloc, &mut seeding)?;
        timer.mark("spawn");
        if let Err(error) =
            self.wait_for_socket_or_cancellation(&base_vm.socket_path, &ticket.control)
        {
            seeding.clear();
            return Err(self.cleanup_boot_failure(id, &ticket.control, &base_vm, error));
        }
        timer.mark("socket");
        // Same readiness boundary as boot_vm: restore-based refills must run at
        // refill CPU weight or warm replenishment competes with leased VMs.
        if ticket.purpose == SpawnPurpose::Refill {
            if let Err(error) = self.configure_refill_cgroup(id, base_vm.pid) {
                seeding.clear();
                return Err(self.cleanup_boot_failure(id, &ticket.control, &base_vm, error));
            }
        }
        if !boot_can_publish(&ticket.control, self.is_shutting_down()) {
            seeding.clear();
            return Err(self.cleanup_boot_failure(
                id,
                &ticket.control,
                &base_vm,
                self.shutdown_error(),
            ));
        }

        // The Restore RPC receives only the new UUID-scoped destination. For a
        // durable snapshot this destination is seeded from SnapshotRecord's
        // owned disk artifact; the source overlay path serialized in RAM state
        // is never reopened.
        let copied = seeding.drain(..).try_for_each(FileSeeding::finish);
        if let Err(error) = copied {
            return Err(self.cleanup_boot_failure(id, &ticket.control, &base_vm, error));
        }
        timer.mark("seed_wait");

        let vm = base_vm;
        let net_override = vm
            .net
            .as_ref()
            .map(net_config_for_allocation)
            .into_iter()
            .collect::<Vec<_>>();

        // A restore can legitimately spend longer than the control client's
        // default five-second I/O timeout servicing lazy faults and waiting
        // for the guest clone-repair barrier. Keep the request bounded by the
        // lifecycle deadline used by the other snapshot operations.
        let client = VmmClient::new(&vm.socket_path).with_request_timeout(LIFECYCLE_OP_TIMEOUT);
        let restore_path = runtime.guest_snapshot.as_deref().unwrap_or(snapshot_path);
        let volume_override = runtime_volume_configs(&runtime.data_volumes);
        let restored = client.restore_with_repair_policy(
            restore_path,
            overlay.clone(),
            Some(net_override),
            Some(volume_override),
            memory_policy,
            memory_integrity,
            vm_config.target_memory_mib,
            Some(if require_hook || self.config.require_post_fork_hook {
                tarit_proto::CloneRepairPolicy::RequireHook
            } else {
                tarit_proto::CloneRepairPolicy::Identity
            }),
        );
        let clone_id = match restored {
            Ok(clone_id) => clone_id,
            Err(e) => {
                return Err(self.cleanup_boot_failure(
                    id,
                    &ticket.control,
                    &vm,
                    OrchError::Vmm(format!("restore vm: {e}")),
                ));
            }
        };
        timer.mark("restore_rpc");
        if !boot_can_publish(&ticket.control, self.is_shutting_down()) {
            return Err(self.cleanup_boot_failure(id, &ticket.control, &vm, self.shutdown_error()));
        }
        // The restored snapshot stays in place while the VM runs (in the jail
        // when jailed), so the first checkpoint can use it as its base.
        vm.set_checkpoint_base(Some(restore_path.to_string()));
        let booted = self.require_restored_guest_ready_and_network(BootedVm {
            id,
            vm,
            control: ticket.control,
            completion: ticket.completion,
        })?;
        timer.mark("ready");
        timer.log("restore", id);
        // Repair is acknowledged and the guest network verified: only now
        // may a wake regain its saved egress. A failure tears the restore
        // down, leaving the VM to its caller's retry, like a failed repair.
        if let (Some((allowlist, allow_existing)), Some(provisioner), Some(allocation)) = (
            egress_after_repair(vm_config),
            self.net.as_ref(),
            booted.vm.net.as_ref(),
        ) {
            if let Err(error) = provisioner.apply_egress(
                allocation,
                &vm_config.egress_declared,
                allowlist,
                allow_existing,
            ) {
                return Err(self.cleanup_boot_failure(
                    booted.id,
                    &booted.control,
                    &booted.vm,
                    error,
                ));
            }
        }
        Ok((booted, clone_id))
    }

    pub(crate) fn restore_vm(
        &self,
        ticket: BootTicket,
        snapshot_path: String,
        snapshot_overlay_path: Option<String>,
        vm_config: VmSpawnConfig,
        shape: ResourceShape,
        integrity: VerifiedSnapshotIntegrity,
    ) -> Result<BootedVm, OrchError> {
        let overlay = snapshot_overlay_path
            .map(PathBuf::from)
            .map(RestoreOverlay::Seeded)
            .unwrap_or(RestoreOverlay::None);
        self.spawn_and_restore(
            ticket,
            &snapshot_path,
            overlay,
            &vm_config,
            shape,
            Some(integrity),
            false,
        )
        .map(|(booted, _)| booted)
    }

    /// Boot one warm-pool VM of `class` and park it in the warm queue. The boot
    /// happens without the warm lock held; only the final enqueue takes it.
    /// Block until the guest agent answers its transport-level no-op, so we
    /// never park a still-booting VM. The empty command is handled directly by
    /// the agent and deliberately does not require `/bin/sh`; distroless OCI
    /// guests are valid even though ordinary shell execution returns 127.
    fn await_ready(&self, socket: &Path, control: &BootControl) -> Result<(), OrchError> {
        wait_for_guest_ready(
            readiness_timeout(ReadinessCheck::Boot),
            || {
                if boot_can_publish(control, self.is_shutting_down()) {
                    Ok(())
                } else {
                    Err(self.shutdown_error())
                }
            },
            |remaining| {
                let request_timeout = readiness_request_timeout(remaining);
                let exec_timeout_ms = readiness_exec_timeout_ms(request_timeout);
                let client = VmmClient::new(socket)
                    .with_connect_timeout(request_timeout)
                    .with_request_timeout(request_timeout);
                match client.exec("", exec_timeout_ms) {
                    Ok((0, _, _, _)) => Ok(true),
                    Ok((code, _, _, _)) => {
                        Err(format!("agent readiness probe exited with status {code}"))
                    }
                    Err(error) => Err(error.to_string()),
                }
            },
        )
        .map_err(|error| match error {
            ReadinessWaitError::Cancelled(error) => error,
            ReadinessWaitError::Incompatible(error) => OrchError::Vmm(error),
            ReadinessWaitError::TimedOut(last) => OrchError::Vmm(format!(
                "guest agent never became ready at {}: {last}",
                socket.display()
            )),
        })
    }

    pub(crate) async fn spawn_warm(self: Arc<Self>, class: WarmClass) -> Result<(), OrchError> {
        #[cfg(test)]
        self.warm_spawn_attempts.fetch_add(1, Ordering::Relaxed);
        let id = Uuid::new_v4();
        let worker = Arc::clone(&self);
        self.run_owned_task(id, SpawnPurpose::Refill, move |task| async move {
            worker.spawn_warm_owned(id, class, &task).await
        })
        .await
    }

    async fn spawn_warm_owned(
        self: Arc<Self>,
        id: Uuid,
        class: WarmClass,
        task: &OwnedTaskControl,
    ) -> Result<(), OrchError> {
        let spec = VmSpawnConfig::from_warm_class(&self.config, &class);
        let ticket = self
            .begin_boot_with_registration(
                id,
                SpawnPurpose::Refill,
                spec.resource_shape(),
                || async { Ok(()) },
            )
            .await?;
        let boot = ticket.identity();
        task.attach_boot(boot.clone());
        if task.is_cancelled() {
            self.abort_unstarted_boot(&ticket).await;
            task.mark_terminal_converged();
            return Err(self.shutdown_error());
        }
        let worker = Arc::clone(&self);
        let worker_spec = spec.clone();
        let booted =
            tokio::task::spawn_blocking(move || worker.boot_vm(ticket, &worker_spec)).await;
        let booted = match booted {
            Ok(Ok(booted)) => booted,
            Ok(Err(error)) => {
                if task.is_cancelled() && !self.has_retained_boot(id) {
                    task.mark_terminal_converged();
                }
                return Err(error);
            }
            Err(error) => {
                return Err(self.cleanup_boot_join_failure(&boot, "warm boot task", error));
            }
        };
        if task.is_cancelled() {
            let error = self.discard_booted_vm(booted);
            if !self.has_retained_boot(id) {
                task.mark_terminal_converged();
            }
            return Err(error);
        }
        let socket_path = booted.vm.socket_path.clone();
        let boot_control = Arc::clone(&booted.control);
        let worker = Arc::clone(&self);
        let ready = match tokio::task::spawn_blocking(move || {
            worker.await_ready(&socket_path, &boot_control)
        })
        .await
        {
            Ok(ready) => ready,
            Err(error) => {
                return Err(self.cleanup_boot_failure(
                    id,
                    &booted.control,
                    &booted.vm,
                    OrchError::Internal(format!("warm readiness task: {error}")),
                ));
            }
        };
        if let Err(error) = ready {
            let error = self.cleanup_boot_failure(id, &booted.control, &booted.vm, error);
            if task.is_cancelled() && !self.has_retained_boot(id) {
                task.mark_terminal_converged();
            }
            return Err(error);
        }
        let result = self.publish_warm(booted, spec, class.egress, None).await;
        if task.is_cancelled() && !self.has_retained_boot(id) {
            task.mark_terminal_converged();
        }
        result
    }

    /// Cold-boot one VM for `class`, wait until it is ready, take a full golden
    /// snapshot, then tear down the builder VM. Runtime warm capacity is filled
    /// by restoring clones from the returned snapshot.
    pub(crate) async fn create_golden(
        self: Arc<Self>,
        class: WarmClass,
    ) -> Result<OperatorGolden, OrchError> {
        let id = Uuid::new_v4();
        let worker = Arc::clone(&self);
        self.run_owned_task(id, SpawnPurpose::Refill, move |task| async move {
            worker.create_golden_owned(id, class, &task).await
        })
        .await
    }

    /// Have a golden write to its disk what every clone would otherwise write
    /// and flush again after its restore, a whole pool at once: the resolver
    /// file that the network repair of a clone sets, which an image with its
    /// own does not get at boot, and what the guest still holds back, such as
    /// the access times of the files its boot read. The golden is correct
    /// without either, for example if the image has no `sync`.
    async fn write_guest_disk(&self, vm: &RunningVm, id: Uuid) {
        let socket_path = vm.socket_path.clone();
        let network = vm
            .net
            .clone()
            .filter(|_| !self.config.guest_dns.is_empty())
            .map(|net| (net, self.config.guest_dns.clone()));
        let written = tokio::task::spawn_blocking(move || {
            if let Some((net, dns)) = network {
                rebind_restored_guest_network(&socket_path, &net, &dns)?;
            }
            match VmmClient::new(&socket_path)
                .with_request_timeout(LIFECYCLE_OP_TIMEOUT)
                .exec("sync", GOLDEN_PREWARM_TIMEOUT_MS)
            {
                Ok((0, ..)) => Ok(()),
                Ok((code, ..)) => Err(OrchError::Vmm(format!("guest sync exited {code}"))),
                Err(error) => Err(OrchError::Vmm(format!("guest sync: {error}"))),
            }
        })
        .await
        .unwrap_or_else(|error| Err(OrchError::Internal(format!("golden disk task: {error}"))));
        if let Err(error) = written {
            tracing::info!(%id, %error, "clones of this golden will repeat some disk writes");
        }
    }

    async fn create_golden_owned(
        self: Arc<Self>,
        id: Uuid,
        class: WarmClass,
        task: &OwnedTaskControl,
    ) -> Result<OperatorGolden, OrchError> {
        let spec = VmSpawnConfig::from_warm_class(&self.config, &class);
        let ticket = self
            .begin_boot_with_registration(
                id,
                SpawnPurpose::Refill,
                spec.resource_shape(),
                || async { Ok(()) },
            )
            .await?;
        let boot = ticket.identity();
        task.attach_boot(boot.clone());
        if task.is_cancelled() {
            self.abort_unstarted_boot(&ticket).await;
            task.mark_terminal_converged();
            return Err(self.shutdown_error());
        }
        let worker = Arc::clone(&self);
        let worker_spec = spec.clone();
        let overlay = self.golden_overlay_path_for(id);
        let boot_overlay = overlay.clone();
        let booted = tokio::task::spawn_blocking(move || {
            worker.boot_vm_with_overlay(ticket, &worker_spec, boot_overlay)
        })
        .await;
        let overlay = spec.rootfs_path.is_some().then_some(overlay);
        let booted = match booted {
            Ok(Ok(booted)) => booted,
            Ok(Err(error)) => {
                if task.is_cancelled() && !self.has_retained_boot(id) {
                    task.mark_terminal_converged();
                }
                return Err(error);
            }
            Err(error) => {
                return Err(self.cleanup_boot_join_failure(&boot, "golden boot task", error));
            }
        };
        if task.is_cancelled() {
            let error = self.discard_booted_vm(booted);
            if !self.has_retained_boot(id) {
                task.mark_terminal_converged();
            }
            return Err(error);
        }
        let socket_path = booted.vm.socket_path.clone();
        let boot_control = Arc::clone(&booted.control);
        let worker = Arc::clone(&self);
        let ready = match tokio::task::spawn_blocking(move || {
            worker.await_ready(&socket_path, &boot_control)
        })
        .await
        {
            Ok(ready) => ready,
            Err(error) => {
                return Err(self.cleanup_boot_failure(
                    id,
                    &booted.control,
                    &booted.vm,
                    OrchError::Internal(format!("golden readiness task: {error}")),
                ));
            }
        };
        if let Err(error) = ready {
            let error = self.cleanup_boot_failure(id, &booted.control, &booted.vm, error);
            if task.is_cancelled() && !self.has_retained_boot(id) {
                task.mark_terminal_converged();
            }
            return Err(error);
        }
        if !boot_can_publish(&booted.control, self.is_shutting_down()) {
            let error =
                self.cleanup_boot_failure(id, &booted.control, &booted.vm, self.shutdown_error());
            if task.is_cancelled() && !self.has_retained_boot(id) {
                task.mark_terminal_converged();
            }
            return Err(error);
        }
        // Every command starts through the guest's shell. Running one before
        // the snapshot puts the shell, the loader and libc in every clone's
        // page cache; otherwise each clone reads them from disk on its first
        // command. A failing prewarm fails the golden rather than leaving a
        // class different from what it was configured to be.
        if let Err(error) = run_prewarm(&booted.vm.socket_path, &class, "golden").await {
            return Err(self.cleanup_boot_failure(id, &booted.control, &booted.vm, error));
        }
        self.write_guest_disk(&booted.vm, id).await;
        let _reservation = match self.reserve_snapshot_space(
            id,
            spec.memory_mib,
            overlay.as_deref().map(Path::new),
        ) {
            Ok(reservation) => reservation,
            Err(error) => {
                return Err(self.cleanup_boot_failure(id, &booted.control, &booted.vm, error));
            }
        };
        let socket_path = booted.vm.socket_path.clone();
        // The golden stays paused from here until it is torn down, so its
        // disk upper cannot change between the RAM snapshot and the copy.
        let snapshot_vmm_path = match tokio::task::spawn_blocking(move || {
            let client = VmmClient::new(&socket_path).with_request_timeout(LIFECYCLE_OP_TIMEOUT);
            client
                .pause()
                .map_err(|error| OrchError::Vmm(format!("pause golden: {error}")))?;
            client
                .snapshot_unreleased(false)
                .map_err(|error| OrchError::Vmm(format!("snapshot golden: {error}")))
        })
        .await
        {
            Ok(snapshot) => snapshot,
            Err(error) => {
                return Err(self.cleanup_boot_failure(
                    id,
                    &booted.control,
                    &booted.vm,
                    OrchError::Internal(format!("golden snapshot task: {error}")),
                ));
            }
        }
        .map_err(|error| self.cleanup_boot_failure(id, &booted.control, &booted.vm, error))?;
        let snapshot_host_path = self.host_path_for_vmm(id, &snapshot_vmm_path);
        let scratch_snapshot = OwnedArtifact::capture(&snapshot_host_path).map_err(|error| {
            self.cleanup_boot_failure(
                id,
                &booted.control,
                &booted.vm,
                OrchError::Internal(format!("capture golden snapshot scratch: {error}")),
            )
        })?;
        let expected_uid = self
            .jail_identity(id)?
            .map(|(uid, _)| uid)
            .unwrap_or_else(|| unsafe { libc::geteuid() });
        let durable_snapshot_staging = self.snapshot_ram_staging_path();
        let durable_snapshot_path = self.snapshot_ram_path();
        let durable_snapshot = copy_private_artifact_owned(
            &snapshot_host_path,
            &durable_snapshot_staging,
            expected_uid,
        )
        .map_err(|error| {
            self.cleanup_boot_failure(
                id,
                &booted.control,
                &booted.vm,
                OrchError::Internal(format!("copy golden RAM snapshot: {error}")),
            )
        })?;
        let durable_overlay = match overlay {
            Some(source) => {
                let staging = self.snapshot_overlay_staging_path();
                let destination = self.snapshot_overlay_path();
                match copy_private_artifact_owned(Path::new(&source), &staging, expected_uid) {
                    Ok(artifact) => Some((artifact, destination)),
                    Err(error) => {
                        let _ = durable_snapshot.remove();
                        return Err(self.cleanup_boot_failure(
                            id,
                            &booted.control,
                            &booted.vm,
                            OrchError::Internal(format!("copy golden disk upper: {error}")),
                        ));
                    }
                }
            }
            None => None,
        };
        let overlay_path = durable_overlay
            .as_ref()
            .map(|(_, path)| path.display().to_string());
        let mut publications = vec![(durable_snapshot, durable_snapshot_path.clone())];
        publications.extend(durable_overlay);
        if task.is_cancelled() {
            cleanup_golden_artifacts(publications.into_iter().map(|(artifact, _)| artifact));
            return Err(self.discard_booted_vm(booted));
        }
        let client = VmmClient::new(&booted.vm.socket_path);
        if let Err(error) = client.release_scratch(&snapshot_vmm_path, scratch_snapshot.identity())
        {
            cleanup_golden_artifacts(publications.into_iter().map(|(artifact, _)| artifact));
            return Err(self.cleanup_boot_failure(
                id,
                &booted.control,
                &booted.vm,
                OrchError::Vmm(format!(
                    "release golden scratch {snapshot_vmm_path}: {error}"
                )),
            ));
        }
        if let Err(error) = scratch_snapshot.remove() {
            tracing::warn!(
                path = %snapshot_host_path.display(),
                "released golden snapshot scratch cleanup failed: {error}"
            );
        }
        let registered_paths = match self.publish_artifacts(&mut publications) {
            Ok(paths) => paths,
            Err(error) => {
                cleanup_golden_artifacts(publications.into_iter().map(|(artifact, _)| artifact));
                return Err(self.cleanup_boot_failure(id, &booted.control, &booted.vm, error));
            }
        };
        let mut artifacts = publications
            .into_iter()
            .map(|(artifact, _)| artifact)
            .collect::<Vec<_>>();
        let artifact_keys = artifacts
            .iter()
            .map(|artifact| (artifact.path.clone(), artifact.identity()))
            .collect::<Vec<_>>();
        self.remember_golden_artifacts(&mut artifacts, &registered_paths);
        if task.is_cancelled() {
            cleanup_golden_artifacts(self.take_golden_artifacts(&artifact_keys));
            return Err(self.discard_booted_vm(booted));
        }
        self.finish_booted_vm(id, booted.control, &booted.vm)?;
        Ok(OperatorGolden {
            snapshot_path: durable_snapshot_path.display().to_string(),
            overlay_path,
        })
    }

    /// Restore one warm-pool VM from an existing golden snapshot and park it.
    /// `prewarm` first runs the class's prewarm command in the clone; a
    /// restore some create is waiting for skips it.
    pub(crate) async fn spawn_warm_restore(
        self: Arc<Self>,
        class: WarmClass,
        bundle: OperatorGolden,
        prewarm: bool,
    ) -> Result<(), OrchError> {
        #[cfg(test)]
        self.warm_spawn_attempts.fetch_add(1, Ordering::Relaxed);
        let id = Uuid::new_v4();
        let worker = Arc::clone(&self);
        self.run_owned_task(id, SpawnPurpose::Refill, move |task| async move {
            worker
                .spawn_warm_restore_owned(id, class, bundle, prewarm, &task)
                .await
        })
        .await
    }

    async fn spawn_warm_restore_owned(
        self: Arc<Self>,
        id: Uuid,
        class: WarmClass,
        bundle: OperatorGolden,
        prewarm: bool,
        task: &OwnedTaskControl,
    ) -> Result<(), OrchError> {
        let spec = VmSpawnConfig::from_warm_class(&self.config, &class);
        let ticket = self
            .begin_boot_with_registration(
                id,
                SpawnPurpose::Refill,
                spec.resource_shape(),
                || async { Ok(()) },
            )
            .await?;
        let boot = ticket.identity();
        task.attach_boot(boot.clone());
        if task.is_cancelled() {
            self.abort_unstarted_boot(&ticket).await;
            task.mark_terminal_converged();
            return Err(self.shutdown_error());
        }
        let worker = Arc::clone(&self);
        let shape = spec.resource_shape();
        let restore_spec = spec.clone();
        let require_hook = class.require_post_fork_hook;
        let takes_handover = class.handover;
        let booted = tokio::task::spawn_blocking(move || {
            let (snapshot_path, overlay) = bundle.into_restore_parts();
            let (booted, clone_id) = worker.spawn_and_restore(
                ticket,
                &snapshot_path,
                overlay,
                &restore_spec,
                shape,
                None,
                require_hook,
            )?;
            if !takes_handover {
                return Ok((booted, None));
            }
            // Part of the restore: without it the copy is as good as one
            // whose hook failed.
            let taken = tokio::runtime::Handle::current().block_on(crate::handover::take(
                &booted.vm.socket_path,
                clone_id.as_deref(),
            ));
            match taken {
                Ok(handover) => Ok((booted, Some(handover))),
                Err(error) => {
                    Err(worker.cleanup_boot_failure(booted.id, &booted.control, &booted.vm, error))
                }
            }
        })
        .await;
        let (booted, handover) = match booted {
            Ok(Ok(restored)) => {
                self.note_restore(&spec, None);
                restored
            }
            Ok(Err(error)) => {
                if !task.is_cancelled() {
                    self.note_restore(&spec, Some(&error));
                }
                if task.is_cancelled() && !self.has_retained_boot(id) {
                    task.mark_terminal_converged();
                }
                return Err(error);
            }
            Err(error) => {
                return Err(self.cleanup_boot_join_failure(&boot, "warm restore task", error));
            }
        };
        if prewarm && !task.is_cancelled() {
            // A clone starts with the golden's page cache but none of it
            // mapped, so the first run of a command faults in every page it
            // touches. Take those faults here instead of in the tenant's
            // first command.
            if let Err(error) = run_prewarm(&booted.vm.socket_path, &class, "clone").await {
                let error = self.cleanup_boot_failure(id, &booted.control, &booted.vm, error);
                if task.is_cancelled() && !self.has_retained_boot(id) {
                    task.mark_terminal_converged();
                }
                return Err(error);
            }
        }
        if task.is_cancelled() {
            let error = self.discard_booted_vm(booted);
            if !self.has_retained_boot(id) {
                task.mark_terminal_converged();
            }
            return Err(error);
        }
        let result = self
            .publish_warm(booted, spec, class.egress, handover)
            .await;
        if task.is_cancelled() && !self.has_retained_boot(id) {
            task.mark_terminal_converged();
        }
        result
    }

    /// Reserve an idle warm VM matching `want` for one claim.
    fn select_warm(&self, want: &VmSpawnConfig) -> Result<Option<WarmClaim<'_>>, OrchError> {
        let warm = self
            .warm
            .lock()
            .map_err(|_| OrchError::Internal("warm lock poisoned".into()))?;
        let mut claims = self
            .warm_claims
            .lock()
            .map_err(|_| OrchError::Internal("warm claim lock poisoned".into()))?;
        // A VM whose own restore task has published it but not finished
        // yet still holds that task under its id; a claim taking the id
        // over now would conflict with it, so wait for the next VM.
        let restoring = self
            .owned_tasks
            .lock()
            .map_err(|_| OrchError::Internal("owned task lock poisoned".into()))?;
        let Some(warm_vm) = warm.iter().find(|warm_vm| {
            !warm_vm.retiring
                && &warm_vm.spec == want
                && !claims.contains(&warm_vm.id)
                && !restoring.contains_key(&warm_vm.id)
        }) else {
            return Ok(None);
        };
        claims.insert(warm_vm.id);
        self.claim_burst.claimed(Instant::now());
        Ok(Some(WarmClaim {
            claims: &self.warm_claims,
            id: warm_vm.id,
        }))
    }

    /// Before a claimed warm VM becomes anyone's, make what it can reach what
    /// its create may: its class may have let it reach more. Returns whether
    /// `wanted` (addresses) is in force. If not, the VM can reach nothing, and
    /// the create's policy is set once the VM runs, as without a class list.
    ///
    /// A VM that no class gave a list is left as it is. For the others the
    /// network layer decides, by what it has installed, not by what the pool
    /// meant to install. If the rules cannot be replaced, that layer has cut
    /// the VM off, and the VM is retired instead of handed over.
    pub(crate) fn fit_warm_egress(&self, id: Uuid, wanted: &[String]) -> Result<bool, OrchError> {
        let warm = || {
            self.warm
                .lock()
                .map_err(|_| OrchError::Internal("warm lock poisoned".into()))
        };
        let alloc = match warm()?.iter().find(|warm_vm| warm_vm.id == id) {
            Some(warm_vm) if warm_vm.given_egress => warm_vm.vm.net.clone(),
            _ => return Ok(false),
        };
        let (Some(net), Some(alloc)) = (&self.net, alloc) else {
            return Ok(false);
        };
        if net.enforces(&alloc, wanted) {
            return Ok(true);
        }
        if net.enforces(&alloc, &[]) {
            return Ok(false);
        }
        if let Err(error) = net.apply_egress(&alloc, wanted, wanted, false) {
            self.retire_warm(id);
            return Err(error);
        }
        Ok(net.enforces(&alloc, wanted))
    }

    /// Never hand out this pooled VM. The exit scan tears it down and gives
    /// its capacity back.
    pub(crate) fn retire_warm(&self, id: Uuid) {
        if let Ok(mut warm) = self.warm.lock() {
            for warm_vm in warm.iter_mut().filter(|warm_vm| warm_vm.id == id) {
                warm_vm.retiring = true;
                warm_vm.handover = None;
            }
        }
    }

    /// Claim and publish a matching warm VM under the same lifecycle gate as a
    /// cold boot. A shutdown/delete either waits for this publication then tears
    /// it down, or wins before it starts; no write-behind warm visibility exists.
    pub(crate) async fn take_warm_with_publication<T, R, RFut, F, Fut>(
        &self,
        want: &VmSpawnConfig,
        task: &OwnedTaskControl,
        register_lifecycle: R,
        publish_lifecycle: F,
    ) -> Result<WarmClaimOutcome<T>, OrchError>
    where
        T: Send,
        R: FnOnce(Uuid) -> RFut + Send,
        RFut: std::future::Future<Output = Result<(), OrchError>> + Send,
        F: FnOnce(Uuid, u32, PathBuf) -> Fut + Send,
        Fut: std::future::Future<Output = Result<T, PublicationFailure>> + Send,
    {
        let _all = self.boot_gate.read().await;
        let (claim, _vm) = loop {
            if self.is_shutting_down() || task.is_cancelled() {
                return Ok(WarmClaimOutcome::NoMatch);
            }
            let Some(claim) = self.select_warm(want)? else {
                return Ok(WarmClaimOutcome::NoMatch);
            };
            let gate = self.vm_gates.of(claim.id).read().await;
            // Until this claim held the VM's gate, a stop or an exit could
            // still retire the VM.
            let parked = self
                .warm
                .lock()
                .map_err(|_| OrchError::Internal("warm lock poisoned".into()))?
                .iter()
                .any(|warm_vm| warm_vm.id == claim.id && !warm_vm.retiring);
            if parked {
                break (claim, gate);
            }
        };
        let candidate_id = claim.id;
        self.bind_owned_task(candidate_id, task)?;
        if let Err(error) = register_lifecycle(candidate_id).await {
            return Ok(WarmClaimOutcome::PreRuntimeFailure(error));
        }
        if task.is_cancelled() {
            return Ok(WarmClaimOutcome::PreRuntimeFailure(self.shutdown_error()));
        }
        let taken = {
            let mut warm = self
                .warm
                .lock()
                .map_err(|_| OrchError::Internal("warm lock poisoned".into()))?;
            let Some(pos) = warm.iter().position(|warm_vm| warm_vm.id == candidate_id) else {
                return Err(OrchError::Internal(format!(
                    "registered warm VM {candidate_id} disappeared before transfer"
                )));
            };
            warm.remove(pos).ok_or_else(|| {
                OrchError::Internal(format!(
                    "selected warm VM {candidate_id} vanished during transfer"
                ))
            })?
        };
        let pid = taken.vm.pid;
        let socket = taken.vm.socket_path.clone();
        self.configure_leased_cgroup(candidate_id, pid);
        #[cfg(test)]
        self.wait_after_warm_dequeue_before_running_insert();
        let WarmVm {
            id, vm, handover, ..
        } = taken;
        self.running
            .lock()
            .map_err(|_| OrchError::Internal("supervisor lock poisoned".into()))
            .map(|mut running| {
                running.insert(id, vm);
            })?;
        let published = match publish_lifecycle(id, pid, socket).await {
            Ok(published) => published,
            Err(PublicationFailure(error)) => {
                return Ok(WarmClaimOutcome::RetainedPublicationFailure(error));
            }
        };
        if task.is_cancelled() {
            return Ok(WarmClaimOutcome::RetainedPublicationFailure(
                self.shutdown_error(),
            ));
        }
        Ok(WarmClaimOutcome::Published(published, handover))
    }

    /// Number of warm VMs currently parked for this exact boot configuration.
    pub fn warm_count(&self, want: &VmSpawnConfig) -> usize {
        self.warm
            .lock()
            .map(|w| w.iter().filter(|x| !x.retiring && &x.spec == want).count())
            .unwrap_or(0)
    }

    /// Record whether a clone of a class's golden restored. A full host or a
    /// taritd that is shutting down says nothing about the golden.
    fn note_restore(&self, spec: &VmSpawnConfig, error: Option<&OrchError>) {
        let Ok(mut failures) = self.restore_failures.lock() else {
            return;
        };
        match error {
            None => {
                failures.remove(spec);
            }
            Some(OrchError::HostCapacity { .. } | OrchError::Overloaded { .. }) => {}
            Some(_) => {
                failures.insert(spec.clone(), Instant::now());
                if let Ok(mut counts) = self.restore_failure_counts.lock() {
                    *counts.entry(spec.clone()).or_default() += 1;
                }
            }
        }
    }

    /// How many clones of this class's golden failed to restore.
    pub(crate) fn restore_failure_count(&self, spec: &VmSpawnConfig) -> u64 {
        self.restore_failure_counts
            .lock()
            .map(|counts| counts.get(spec).copied().unwrap_or(0))
            .unwrap_or(0)
    }

    /// Whether the last clone of this class's golden failed to restore, not
    /// longer ago than [`RESTORE_FAILURE_PAUSE`].
    pub(crate) fn restores_failing(&self, spec: &VmSpawnConfig) -> bool {
        self.restore_failures.lock().is_ok_and(|failures| {
            failures
                .get(spec)
                .is_some_and(|failed| failed.elapsed() < RESTORE_FAILURE_PAUSE)
        })
    }

    /// Make a warm class's golden snapshot available for on-demand restores.
    pub(crate) fn publish_golden(&self, spec: VmSpawnConfig, bundle: OperatorGolden) {
        self.note_restore(&spec, None);
        if let Ok(mut goldens) = self.goldens.lock() {
            goldens.insert(spec, bundle);
        }
    }

    /// The ready golden snapshot for a warm class's spawn configuration.
    pub(crate) fn golden(&self, spec: &VmSpawnConfig) -> Option<OperatorGolden> {
        self.goldens.lock().ok()?.get(spec).cloned()
    }

    /// Drop the golden snapshots of classes `keep` rejects and delete their
    /// files. Clones already restored from one keep their own open mappings
    /// and disk copies, so removing the files does not disturb them.
    pub(crate) fn retain_goldens(&self, keep: impl Fn(&VmSpawnConfig) -> bool) {
        if let Ok(mut failures) = self.restore_failures.lock() {
            failures.retain(|spec, _| keep(spec));
        }
        if let Ok(mut counts) = self.restore_failure_counts.lock() {
            counts.retain(|spec, _| keep(spec));
        }
        let retired = match self.goldens.lock() {
            Ok(mut goldens) => {
                let retired = goldens
                    .iter()
                    .filter(|(spec, _)| !keep(spec))
                    .map(|(spec, bundle)| (spec.clone(), bundle.clone()))
                    .collect::<Vec<_>>();
                for (spec, _) in &retired {
                    goldens.remove(spec);
                }
                retired
            }
            Err(_) => return,
        };
        if retired.is_empty() {
            return;
        }
        let paths = retired
            .iter()
            .flat_map(|(_, bundle)| {
                std::iter::once(PathBuf::from(bundle.snapshot_path()))
                    .chain(bundle.overlay_path().map(PathBuf::from))
            })
            .collect::<HashSet<_>>();
        let artifacts = {
            let mut registered = self.golden_artifacts.lock().unwrap_or_else(|poisoned| {
                tracing::error!("golden artifact lock poisoned while retiring goldens");
                poisoned.into_inner()
            });
            let (taken, kept) = registered
                .drain(..)
                .partition::<Vec<_>, _>(|artifact| paths.contains(artifact.path()));
            *registered = kept;
            taken
        };
        for (spec, _) in &retired {
            tracing::info!(
                vcpus = spec.vcpus,
                memory_mib = spec.memory_mib,
                rootfs = ?spec.rootfs_path.as_ref(),
                "retired warm golden snapshot"
            );
        }
        cleanup_golden_artifacts(artifacts);
    }

    /// Add a warm class for a shape that creates ask for and no configured
    /// class serves, or note fresh demand for one already added. At most
    /// `limit` learned classes are kept; adding one past that forgets the one
    /// asked for least recently. Returns whether `spec` is now learned.
    pub(crate) fn learn_warm_class(
        &self,
        spec: VmSpawnConfig,
        class: WarmClass,
        limit: usize,
    ) -> bool {
        let Ok(mut learned) = self.learned.lock() else {
            return false;
        };
        let now = Instant::now();
        if let Some(entry) = learned.get_mut(&spec) {
            entry.last_demand = now;
            return true;
        }
        if limit == 0 {
            return false;
        }
        while learned.len() >= limit {
            let Some(oldest) = learned
                .iter()
                .min_by_key(|(_, entry)| entry.last_demand)
                .map(|(spec, _)| spec.clone())
            else {
                break;
            };
            learned.remove(&oldest);
        }
        tracing::info!(
            vcpus = spec.vcpus,
            memory_mib = spec.memory_mib,
            rootfs = ?spec.rootfs_path.as_ref(),
            target = class.target,
            "learned a warm class for a shape in demand"
        );
        learned.insert(
            spec,
            LearnedClass {
                class,
                last_demand: now,
            },
        );
        true
    }

    /// Give a learned class a new prewarm command. Its golden snapshot is
    /// retired so the next one runs the command; warm VMs already restored
    /// stay usable. Returns whether `spec` is a learned class.
    pub(crate) fn set_learned_prewarm(
        &self,
        spec: &VmSpawnConfig,
        prewarm: Option<String>,
    ) -> bool {
        let changed = {
            let Ok(mut learned) = self.learned.lock() else {
                return false;
            };
            let Some(entry) = learned.get_mut(spec) else {
                return false;
            };
            let changed = entry.class.prewarm != prewarm;
            entry.class.prewarm = prewarm;
            changed
        };
        if changed {
            self.retain_goldens(|golden| golden != spec);
        }
        true
    }

    /// Note a create for `spec` if it is a learned class, keeping the class
    /// alive. Returns whether it is one.
    pub(crate) fn note_learned_demand(&self, spec: &VmSpawnConfig) -> bool {
        let Ok(mut learned) = self.learned.lock() else {
            return false;
        };
        let Some(entry) = learned.get_mut(spec) else {
            return false;
        };
        entry.last_demand = Instant::now();
        true
    }

    /// Forget learned classes nobody asked for in `idle`, then return the
    /// classes that remain.
    pub(crate) fn learned_warm_classes(&self, idle: Duration) -> Vec<WarmClass> {
        let Ok(mut learned) = self.learned.lock() else {
            return Vec::new();
        };
        learned.retain(|spec, entry| {
            let keep = entry.last_demand.elapsed() < idle;
            if !keep {
                tracing::info!(
                    vcpus = spec.vcpus,
                    memory_mib = spec.memory_mib,
                    rootfs = ?spec.rootfs_path.as_ref(),
                    "forgot an idle learned warm class"
                );
            }
            keep
        });
        learned.values().map(|entry| entry.class.clone()).collect()
    }

    /// The learned classes as they stand, without retiring idle ones.
    pub(crate) fn learned_classes_snapshot(&self) -> Vec<WarmClass> {
        self.learned
            .lock()
            .map(|learned| learned.values().map(|entry| entry.class.clone()).collect())
            .unwrap_or_default()
    }

    /// The learned class whose VMs `spec` describes, if any.
    pub(crate) fn learned_warm_class(&self, spec: &VmSpawnConfig) -> Option<WarmClass> {
        self.learned
            .lock()
            .ok()?
            .get(spec)
            .map(|entry| entry.class.clone())
    }

    fn remember_golden_artifacts(
        &self,
        artifacts: &mut Vec<OwnedArtifact>,
        registered_paths: &[PathBuf],
    ) {
        let mut in_progress = self
            .in_progress_artifacts
            .lock()
            .unwrap_or_else(|poisoned| {
                tracing::error!("artifact publication registry poisoned while committing golden");
                poisoned.into_inner()
            });
        let mut registered = self.golden_artifacts.lock().unwrap_or_else(|poisoned| {
            tracing::error!("golden artifact lock poisoned while committing golden");
            poisoned.into_inner()
        });
        registered.append(artifacts);
        for path in registered_paths {
            in_progress.remove(path);
        }
    }

    fn take_golden_artifacts(&self, keys: &[(PathBuf, ScratchIdentity)]) -> Vec<OwnedArtifact> {
        let mut registered = self.golden_artifacts.lock().unwrap_or_else(|poisoned| {
            tracing::error!("golden artifact lock poisoned during cancellation cleanup");
            poisoned.into_inner()
        });
        take_matching_artifacts(&mut registered, keys)
    }

    fn owns_golden_artifact(&self, path: &Path) -> Result<bool, OrchError> {
        Ok(self
            .golden_artifacts
            .lock()
            .map_err(|_| OrchError::Internal("golden artifact lock poisoned".into()))?
            .iter()
            .any(|artifact| artifact.path() == path))
    }

    fn owned_runtime_ids(&self) -> Result<HashSet<Uuid>, OrchError> {
        let mut ids = HashSet::new();
        if let Some(jails) = &self.jails {
            ids.extend(jails.ids()?);
        }
        if let Some(parent) = self.config.vm_cgroup_parent.as_ref().map(Path::new) {
            if parent.exists() {
                for entry in std::fs::read_dir(parent).map_err(|error| {
                    OrchError::Internal(format!(
                        "scan configured VM cgroup parent {}: {error}",
                        parent.display()
                    ))
                })? {
                    let entry = entry.map_err(|error| {
                        OrchError::Internal(format!(
                            "scan configured VM cgroup parent {}: {error}",
                            parent.display()
                        ))
                    })?;
                    if let Some(id) = entry
                        .file_name()
                        .to_str()
                        .and_then(|name| name.strip_prefix("tarit-"))
                        .and_then(|id| Uuid::parse_str(id).ok())
                    {
                        ids.insert(id);
                    }
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            let executable =
                ExpectedExecutable::resolve(&self.config.vmm_bin).map_err(|error| {
                    OrchError::Internal(format!(
                        "resolve configured VMM executable {} during warm VMM recovery: {error}",
                        self.config.vmm_bin.display()
                    ))
                })?;
            let mut allowed_uids = HashSet::from([unsafe { libc::geteuid() }]);
            if let Some(jails) = &self.jails {
                allowed_uids.extend(jails.uids()?);
            }
            let processes = proc_pid_entries(Path::new("/proc")).map_err(|error| {
                OrchError::Internal(format!("scan /proc for unpersisted warm VMMs: {error}"))
            })?;
            for (pid, proc_dir) in processes {
                let cmdline =
                    match verified_process_cmdline(pid, &proc_dir, &executable, &allowed_uids) {
                        Ok(cmdline) => cmdline,
                        Err(error) => {
                            tracing::debug!(
                                pid,
                                reason = %error,
                                "skip unverifiable proc entry during warm VMM discovery"
                            );
                            continue;
                        }
                    };
                for arg in cmdline.split(|byte| *byte == 0) {
                    let path = Path::new(std::ffi::OsStr::from_bytes(arg));
                    if path.parent() != Some(self.config.socket_dir.as_path()) {
                        continue;
                    }
                    if let Some(id) = path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .and_then(|name| name.strip_suffix(".sock"))
                        .and_then(|id| Uuid::parse_str(id).ok())
                    {
                        ids.insert(id);
                    }
                }
            }
        }
        Ok(ids)
    }

    #[cfg(target_os = "linux")]
    fn owned_processes_for(&self, id: Uuid) -> Result<Vec<ManagedProcess>, OrchError> {
        let socket_path = self.socket_path_for(id);
        let legacy_socket_path = self.config.socket_dir.join(format!("{id}.sock"));
        let jail_root = self.jails.as_ref().map(|jails| jails.root_for(id));
        let jail_uid = self.jail_identity(id)?.map(|(uid, _)| uid);
        let mut allowed_uids = HashSet::from([unsafe { libc::geteuid() }]);
        allowed_uids.extend(jail_uid);
        let executable =
            ExpectedExecutable::for_runtime(&self.config.vmm_bin, jail_root.as_deref()).map_err(
                |error| {
                    OrchError::Internal(format!(
                        "resolve configured VMM executable {} during VMM recovery: {error}",
                        self.config.vmm_bin.display()
                    ))
                },
            )?;
        let legacy = if executable.staged {
            Some(
                ExpectedExecutable::resolve(&self.config.vmm_bin).map_err(|error| {
                    OrchError::Internal(format!(
                        "resolve legacy VMM executable during recovery: {error}"
                    ))
                })?,
            )
        } else {
            None
        };
        let mut cgroup_pids = HashSet::new();
        if let Some(cgroup) = self.exact_vm_cgroup_path(id) {
            let procs = cgroup.join("cgroup.procs");
            match std::fs::read_to_string(&procs) {
                Ok(contents) => {
                    cgroup_pids = parse_cgroup_processes(&contents, &procs).map_err(|error| {
                        OrchError::Internal(format!(
                            "parse owned VM cgroup processes {}: {error}",
                            procs.display()
                        ))
                    })?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(OrchError::Internal(format!(
                        "read owned VM cgroup processes {}: {error}",
                        procs.display()
                    )))
                }
            }
        }

        let mut candidate_pids = cgroup_pids.clone();
        let processes = proc_pid_entries(Path::new("/proc"))
            .map_err(|error| OrchError::Internal(format!("scan /proc for owned VMMs: {error}")))?;
        for (pid, proc_dir) in processes {
            let verify = |exe| verified_process_cmdline(pid, &proc_dir, exe, &allowed_uids);
            let cmdline = match verify(&executable).or_else(|error| match legacy.as_ref() {
                Some(exe) if matches!(error, ProcessVerificationError::Rejected(_)) => verify(exe),
                _ => Err(error),
            }) {
                Ok(cmdline) => cmdline,
                Err(error) => {
                    tracing::debug!(
                        pid,
                        reason = %error,
                        vm = %id,
                        "skip unverifiable proc entry during owned VMM discovery"
                    );
                    continue;
                }
            };
            let args = cmdline.split(|byte| *byte == 0).collect::<Vec<_>>();
            let current_socket_match = args
                .iter()
                .any(|arg| *arg == socket_path.as_os_str().as_bytes());
            let legacy_socket_match = args
                .iter()
                .any(|arg| *arg == legacy_socket_path.as_os_str().as_bytes());
            let jail_match = jail_root.as_ref().is_some_and(|root| {
                args.iter().any(|arg| *arg == JAIL_SOCKET_PATH.as_bytes())
                    && args.iter().any(|arg| *arg == root.as_os_str().as_bytes())
            });
            if current_socket_match || legacy_socket_match || jail_match {
                candidate_pids.insert(pid);
            }
        }
        let mut processes = Vec::new();
        for pid in candidate_pids {
            let pidfd = match pidfd_open(pid) {
                Ok(pidfd) => pidfd,
                Err(error) if is_process_gone(&error) => continue,
                Err(error) => {
                    return Err(OrchError::Internal(format!(
                        "pin owned VMM {pid} for startup reconciliation: {error}"
                    )))
                }
            };
            let verified = verify_owned_vmm(
                pid,
                &socket_path,
                jail_root.as_deref(),
                &self.config.vmm_bin,
                jail_uid,
            )
            .or_else(|current_reason| {
                if legacy_socket_path == socket_path {
                    return Err(current_reason);
                }
                match current_reason {
                    ProcessVerificationError::Rejected(_) => verify_owned_vmm(
                        pid,
                        &legacy_socket_path,
                        None,
                        &self.config.vmm_bin,
                        None,
                    )
                    .map_err(|legacy_reason| {
                        if legacy_reason.is_gone() {
                            legacy_reason
                        } else {
                            ProcessVerificationError::Rejected(format!(
                                "current-layout verification failed: {current_reason}; legacy-layout verification failed: {legacy_reason}"
                            ))
                        }
                    }),
                    other => Err(other),
                }
            });
            match verified {
                Ok(()) => processes.push(ManagedProcess::adopted(pid, pidfd)),
                Err(error) if error.is_gone() => continue,
                Err(reason) => {
                    return Err(OrchError::Internal(format!(
                    "owned VMM candidate {pid} for VM {id} failed ownership verification: {reason}"
                )))
                }
            }
        }
        Ok(processes)
    }

    #[cfg(not(target_os = "linux"))]
    fn owned_processes_for(&self, _id: Uuid) -> Result<Vec<ManagedProcess>, OrchError> {
        Ok(Vec::new())
    }

    fn terminate_owned_processes(
        &self,
        id: Uuid,
        keep_pid: Option<u32>,
    ) -> Result<usize, OrchError> {
        let processes = self.owned_processes_for(id)?;
        let mut terminated = 0;
        for process in processes {
            if keep_pid == Some(process.pid) {
                continue;
            }
            #[cfg(target_os = "linux")]
            if self
                .config
                .vm_jail
                .as_ref()
                .is_some_and(|jail| jail.pid_namespace)
            {
                if let Some(launcher_pid) = keep_pid {
                    match process_parent_pid(process.pid) {
                        Ok(parent_pid) if parent_pid == launcher_pid => continue,
                        Ok(_) => {}
                        Err(error) if is_process_gone(&error) => continue,
                        Err(error) => {
                            return Err(OrchError::Internal(format!(
                                "inspect owned VMM {} parent process: {error}",
                                process.pid
                            )));
                        }
                    }
                }
            }
            process.kill_wait()?;
            terminated += 1;
        }
        Ok(terminated)
    }

    fn cleanup_uncommitted_runtime(&self, id: Uuid) -> Result<usize, OrchError> {
        self.protect_artifact_owner(id)?;
        let terminated = self.terminate_owned_processes(id, None)?;
        let remaining = self.owned_processes_for(id)?;
        if !remaining.is_empty() {
            return Err(OrchError::Internal(format!(
                "owned VMM processes for {id} remain alive after startup termination"
            )));
        }

        let mut failures = Vec::new();
        if let Err(error) = remove_file_if_present(&self.socket_path_for(id)) {
            failures.push(format!("remove VMM socket: {error}"));
        }
        let legacy_socket = self.config.socket_dir.join(format!("{id}.sock"));
        if legacy_socket != self.socket_path_for(id) {
            if let Err(error) = remove_file_if_present(&legacy_socket) {
                failures.push(format!("remove legacy VMM socket: {error}"));
            }
        }
        let overlay_path = PathBuf::from(self.overlay_path_for(id));
        if self.jails.is_none() {
            if let Err(error) = remove_file_if_present(&overlay_path) {
                failures.push(format!("remove VMM overlay: {error}"));
            }
        }
        let legacy_overlay = self
            .config
            .socket_dir
            .join("overlays")
            .join(format!("{id}.cow"));
        if legacy_overlay != overlay_path {
            if let Err(error) = remove_file_if_present(&legacy_overlay) {
                failures.push(format!("remove legacy VMM overlay: {error}"));
            }
        }
        if let Some(path) = self.exact_vm_cgroup_path(id) {
            if let Err(error) = remove_cgroup_dir_after_exit(&path) {
                failures.push(format!(
                    "remove exact VM cgroup {} after confirmed death: {error}",
                    path.display()
                ));
            }
        }
        if let Err(error) = self.release_jail(id) {
            failures.push(format!(
                "release VM jail identity after confirmed death: {error}"
            ));
        }
        if let Some(net) = &self.net {
            if let Err(error) = net.teardown_vm_id(id) {
                failures.push(format!("teardown recovered network allocation: {error}"));
            }
        }
        self.scheduler.release(id);
        if failures.is_empty() {
            self.release_artifact_owner(id)?;
            Ok(terminated)
        } else {
            Err(OrchError::Internal(failures.join("; ")))
        }
    }

    pub(crate) fn reconcile_legacy_creating_runtime(&self, id: Uuid) -> Result<usize, OrchError> {
        self.cleanup_uncommitted_runtime(id)
    }

    fn reconcile_unpersisted_owned_runtimes(
        &self,
        durable_active_ids: &HashSet<Uuid>,
    ) -> Result<(), OrchError> {
        for id in self
            .owned_runtime_ids()?
            .difference(durable_active_ids)
            .copied()
            .collect::<Vec<_>>()
        {
            let terminated = self.cleanup_uncommitted_runtime(id)?;
            tracing::warn!(
                vm = %id,
                terminated,
                "removed unpersisted owned VMM runtime before artifact GC"
            );
        }
        Ok(())
    }

    /// Re-adopt VMs that were left running when this taritd instance restarted
    /// (reap disabled). `NetProvisioner` recovery already reconciled their
    /// network policy; this restores the control-plane handle so exec, pause,
    /// snapshot, and delete work again. VMs whose VMM process is gone or does
    /// not match the persisted socket (PID reuse), whose control socket is
    /// missing, or whose network allocation cannot be recovered are torn down
    /// and their ids returned so the caller can mark them terminal. The API must
    /// never report an uncontrollable VM as running.
    pub async fn readopt_running_vms(
        self: &Arc<Self>,
        records: &mut [VmRecord],
        volumes: &HashMap<Uuid, Vec<VmDataVolumeConfig>>,
    ) -> Result<Vec<ReadoptWarning>, OrchError> {
        let durable_active_ids = records
            .iter()
            .filter(|record| {
                record.host_id == self.config.host_id
                    && matches!(
                        record.status,
                        VmStatus::Creating
                            | VmStatus::Running
                            | VmStatus::Paused
                            | VmStatus::Suspended
                    )
            })
            .map(|record| record.id)
            .collect::<HashSet<_>>();
        let mut failed = Vec::new();
        for record in records.iter_mut() {
            match self
                .readopt_one(
                    record,
                    volumes
                        .get(&record.id)
                        .map(Vec::as_slice)
                        .unwrap_or_default(),
                )
                .await
            {
                Ok(true) => {
                    tracing::info!(vm = %record.id, pid = record.pid.unwrap_or(0),
                        "re-adopted running VM after restart");
                }
                Ok(false) => {}
                Err(ReadoptFailure::Unadoptable(reason)) => {
                    tracing::warn!(vm = %record.id, reason = %reason,
                        "cannot re-adopt VM after restart; owned runtime was contained and the record will be marked failed");
                    failed.push(ReadoptWarning {
                        id: record.id,
                        reason,
                    });
                }
                Err(ReadoptFailure::Fatal(reason)) => {
                    return Err(OrchError::Internal(format!(
                        "startup reconciliation failed to contain owned VMM {}: {reason}",
                        record.id
                    )));
                }
            }
        }
        self.reconcile_unpersisted_owned_runtimes(&durable_active_ids)?;
        Ok(failed)
    }

    /// Attempt to re-adopt a single persisted VM. Returns `Ok(true)` on success,
    /// `Ok(false)` when the record is not a locally running VM (nothing to do),
    /// and `Err` when the VM existed here but can no longer be controlled. When a
    /// VMM is positively identified as ours but cannot be managed, it is
    /// terminated through its pinned pidfd so no unmanaged VMM is left running.
    async fn readopt_one(
        self: &Arc<Self>,
        record: &mut VmRecord,
        volumes: &[VmDataVolumeConfig],
    ) -> Result<bool, ReadoptFailure> {
        if record.host_id != self.config.host_id {
            return Ok(false);
        }
        if matches!(
            record.status,
            VmStatus::Creating | VmStatus::Running | VmStatus::Paused | VmStatus::Suspended
        ) {
            self.protect_artifact_owner(record.id)
                .map_err(|error| ReadoptFailure::Fatal(error.to_string()))?;
        }
        if matches!(
            record.status,
            VmStatus::Creating | VmStatus::Running | VmStatus::Paused | VmStatus::Suspended
        ) {
            let persisted = record.runtime_layout.as_ref().ok_or_else(|| {
                ReadoptFailure::Fatal(
                    "persisted active VM has no runtime layout after legacy migration; drain required before recovery and artifact GC"
                        .into(),
                )
            })?;
            let expected = self.expected_runtime_layout(record);
            if persisted != &expected {
                self.contain_layout_conflict(record, persisted)
                    .map_err(ReadoptFailure::Fatal)?;
                return Err(ReadoptFailure::Unadoptable(format!(
                    "persisted runtime layout conflicts with current configuration (persisted={persisted:?}, expected={expected:?}); identified VMM was terminated before artifact GC"
                )));
            }
        }
        if record.status == VmStatus::Creating {
            let terminated = self
                .cleanup_uncommitted_runtime(record.id)
                .map_err(|error| {
                    ReadoptFailure::Fatal(format!(
                        "contain interrupted Creating runtime before identity release: {error}"
                    ))
                })?;
            return Err(ReadoptFailure::Unadoptable(format!(
                "creating lifecycle was interrupted before publication; terminated {terminated} owned VMM process(es)"
            )));
        }
        if !matches!(
            record.status,
            VmStatus::Running | VmStatus::Paused | VmStatus::Suspended
        ) {
            return Ok(false);
        }
        let pid = match record.pid {
            Some(pid) => pid,
            None => {
                self.cleanup_uncommitted_runtime(record.id)
                    .map_err(|error| {
                        ReadoptFailure::Fatal(format!(
                            "persisted VM has no PID and owned runtime containment failed: {error}"
                        ))
                    })?;
                return Err(ReadoptFailure::Unadoptable(
                    "persisted VM has no PID".into(),
                ));
            }
        };
        if !valid_process_id(pid) {
            self.cleanup_uncommitted_runtime(record.id)
                .map_err(|error| {
                    ReadoptFailure::Fatal(format!(
                        "persisted VM has invalid PID {pid} and owned runtime containment failed: {error}"
                    ))
                })?;
            return Err(ReadoptFailure::Unadoptable(format!(
                "persisted VM has invalid positive PID {pid}"
            )));
        }
        let socket_path = match record.socket_path.as_deref() {
            Some(path) => PathBuf::from(path),
            None => {
                self.cleanup_uncommitted_runtime(record.id)
                    .map_err(|error| {
                        ReadoptFailure::Fatal(format!(
                            "persisted VM has no control socket and owned runtime containment failed: {error}"
                        ))
                    })?;
                return Err(ReadoptFailure::Unadoptable(
                    "persisted VM has no control socket path".into(),
                ));
            }
        };
        // Pin the process before any /proc inspection so the PID cannot be
        // recycled between verification and adoption. If the process is already
        // gone there is nothing to adopt.
        let pidfd = match pidfd_open(pid) {
            Ok(pidfd) => pidfd,
            Err(error) if is_process_gone(&error) => {
                self.cleanup_uncommitted_runtime(record.id)
                    .map_err(|cleanup| {
                        ReadoptFailure::Fatal(format!(
                            "persisted VMM {pid} is gone but owned runtime containment failed: {cleanup}"
                        ))
                    })?;
                return Err(ReadoptFailure::Unadoptable(format!(
                    "pin VMM {pid} for adoption: {error}"
                )));
            }
            Err(error) => {
                return Err(ReadoptFailure::Fatal(format!(
                    "cannot pin possibly-live VMM {pid}; preserving its identity lease: {error}"
                )))
            }
        };
        // Confirm identity while pinned. A failure here means the process is not
        // our VMM (or is already gone), so it must not be signalled.
        let jail_root = record
            .runtime_layout
            .as_ref()
            .and_then(|layout| layout.jail_path.as_deref())
            .map(Path::new);
        let jail_uid = self
            .jail_identity(record.id)
            .map_err(|error| ReadoptFailure::Fatal(error.to_string()))?
            .map(|(uid, _)| uid);
        if let Err(reason) =
            verify_owned_vmm(pid, &socket_path, jail_root, &self.config.vmm_bin, jail_uid)
        {
            self.cleanup_uncommitted_runtime(record.id)
                .map_err(|cleanup| {
                    ReadoptFailure::Fatal(format!(
                        "{reason}; containment of any separately owned runtime failed: {cleanup}"
                    ))
                })?;
            return Err(ReadoptFailure::Unadoptable(reason.to_string()));
        }
        self.terminate_owned_processes(record.id, Some(pid))
            .map_err(|error| {
                ReadoptFailure::Fatal(format!(
                    "terminate duplicate owned VMM processes while preserving PID {pid}: {error}"
                ))
            })?;
        let process = ManagedProcess::adopted(pid, pidfd);
        // Identity is confirmed. Any failure below leaves a live, taritd-owned
        // VMM that the control plane cannot manage, so terminate it through the
        // pinned pidfd before marking the VM terminal.
        let recovered: Result<Option<NetAlloc>, String> = 'recover: {
            if let Err(error) = self.reconcile_readopted_cgroup(record, pid, volumes) {
                break 'recover Err(error.to_string());
            }
            if !socket_path.exists() {
                break 'recover Err(format!(
                    "control socket {} is absent",
                    socket_path.display()
                ));
            }
            match &self.net {
                None => Ok(None),
                Some(provisioner) => match provisioner.allocation_for_vm(record.id) {
                    Err(error) => Err(error.to_string()),
                    Ok(None) => {
                        Err("network is enabled but the VM has no recovered allocation".to_string())
                    }
                    Ok(Some(alloc)) => Ok(Some(alloc)),
                },
            }
        };
        let net = match recovered {
            Ok(net) => net,
            Err(reason) => {
                let vm = RunningVm::new(pid, socket_path, process, None);
                return Err(self.fence_readopt_failure(record.id, &vm, reason));
            }
        };
        let vm = RunningVm::new(pid, socket_path, process, net);
        {
            let gate = self.boot_gate.write().await;
            if let Err(error) = self.scheduler.reserve_existing(
                record.id,
                ResourceShape::new(record.vcpus, record.memory_mib),
            ) {
                drop(gate);
                return match self.teardown_vm(record.id, &vm) {
                    Ok(()) => Err(ReadoptFailure::Unadoptable(format!(
                        "account re-adopted VM resources: {error:?}"
                    ))),
                    Err(cleanup_error) => Err(ReadoptFailure::Fatal(format!(
                        "account re-adopted VM resources: {error:?}; clean up identified VMM {}: {cleanup_error}",
                        record.id
                    ))),
                };
            }
            match self.running.lock() {
                Ok(mut running) => {
                    running.insert(record.id, vm);
                }
                Err(_) => {
                    drop(gate);
                    let cleanup = self.teardown_vm(record.id, &vm);
                    if cleanup.is_ok() {
                        self.scheduler.release(record.id);
                    }
                    return Err(ReadoptFailure::Fatal(match cleanup {
                        Ok(()) => "supervisor running lock poisoned during re-adoption".into(),
                        Err(error) => format!(
                            "supervisor running lock poisoned during re-adoption; clean up identified VMM {}: {error}",
                            record.id
                        ),
                    }));
                }
            }
        }
        self.reconcile_readopted_status(record).await?;
        Ok(true)
    }

    fn fence_readopt_failure(&self, id: Uuid, vm: &RunningVm, reason: String) -> ReadoptFailure {
        match self.teardown_vm(id, vm) {
            Ok(()) => ReadoptFailure::Unadoptable(reason),
            Err(error) => ReadoptFailure::Fatal(format!(
                "{reason}; clean up identified VMM {id} after adoption failed: {error}"
            )),
        }
    }

    fn contain_layout_conflict(
        &self,
        record: &VmRecord,
        persisted: &VmRuntimeLayout,
    ) -> Result<(), String> {
        let pid = record.pid.ok_or_else(|| {
            "runtime layout changed but the persisted active VM has no PID; startup is blocked before GC because safe containment cannot be proven".to_string()
        })?;
        let socket_path = record.socket_path.as_deref().map(Path::new).ok_or_else(|| {
            "runtime layout changed but the persisted active VM has no control socket; startup is blocked before GC because safe containment cannot be proven".to_string()
        })?;
        let jail_uid = match persisted.jail_path.as_deref().map(Path::new) {
            Some(root) => {
                let marker = read_jail_marker(root).map_err(|error| {
                    format!(
                        "read persisted jail ownership for layout-conflicting VMM {pid}: {error}"
                    )
                })?;
                if marker.vm_id != record.id {
                    return Err(format!(
                        "persisted jail {} belongs to {}, not {}",
                        root.display(),
                        marker.vm_id,
                        record.id
                    ));
                }
                Some(marker.uid)
            }
            None => None,
        };
        match pidfd_open(pid) {
            Ok(pidfd) => {
                verify_owned_vmm(
                    pid,
                    socket_path,
                    persisted.jail_path.as_deref().map(Path::new),
                    &self.config.vmm_bin,
                    jail_uid,
                )
                .map_err(|error| {
                    format!(
                        "runtime layout changed and PID {pid} could not be identified safely; startup is blocked before GC: {error}"
                    )
                })?;
                graceful_stop_vmm(socket_path);
                ManagedProcess::adopted(pid, pidfd)
                    .kill_wait()
                    .map_err(|error| {
                        format!("terminate layout-conflicting VMM {pid} before GC: {error}")
                    })?;
            }
            Err(error) if is_process_gone(&error) => {}
            Err(error) => {
                return Err(format!(
                    "pin layout-conflicting VMM {pid} before GC: {error}"
                ))
            }
        }
        if let Some(net) = &self.net {
            net.teardown_vm_id(record.id).map_err(|error| {
                format!(
                    "terminate layout-conflicting VMM {pid}, but failed to tear down its recovered network before GC: {error}"
                )
            })?;
        }
        self.release_artifact_owner(record.id)
            .map_err(|error| format!("release contained runtime ownership: {error}"))?;
        Ok(())
    }

    /// Never trust persisted lifecycle state across a coordinator crash. Pin
    /// the re-adopted runtime behind its operation gate, observe the VMM, and
    /// fence that observation at N+2 before serving traffic. N+1 may already
    /// have reached the fleet before the previous coordinator crashed while
    /// SQLite still retained N.
    async fn reconcile_readopted_status(
        self: &Arc<Self>,
        record: &mut VmRecord,
    ) -> Result<(), ReadoptFailure> {
        let gate = match self.operation_gate(record.id) {
            Ok(gate) => gate,
            Err(error) => {
                let reason = format!("gate re-adopted VM: {error}");
                self.quarantine_readopted_runtime(record.id).await?;
                return Err(ReadoptFailure::Unadoptable(reason));
            }
        };
        let operation = gate.lock_owned().await;
        let observed = self.status_vm(record.id);
        drop(operation);
        if matches!(&observed, Ok(status) if status.state == tarit_vmm_client::VmState::Stopped) {
            record.status = VmStatus::Stopped; // For the billed end; fenced below.
        }
        let observed = match observed.and_then(|status| match status.state {
            tarit_vmm_client::VmState::Running => Ok(VmStatus::Running),
            tarit_vmm_client::VmState::Paused => Ok(VmStatus::Paused),
            tarit_vmm_client::VmState::Suspended => Ok(VmStatus::Suspended),
            state => Err(OrchError::Vmm(format!(
                "re-adopted VMM reported non-live state {state:?}"
            ))),
        }) {
            Ok(status) => status,
            Err(error) => {
                self.quarantine_readopted_runtime(record.id).await?;
                return Err(ReadoptFailure::Unadoptable(format!(
                    "observe re-adopted VMM state: {error}"
                )));
            }
        };
        let revision = match record.revision.checked_add(2) {
            Some(revision) => revision,
            None => {
                self.quarantine_readopted_runtime(record.id).await?;
                return Err(ReadoptFailure::Unadoptable(
                    "persisted VM revision exhausted during re-adoption".into(),
                ));
            }
        };
        record.status = observed;
        record.revision = revision;
        record.updated_at = tarit_types::Timestamp::now();
        Ok(())
    }

    async fn quarantine_readopted_runtime(
        self: &Arc<Self>,
        id: Uuid,
    ) -> Result<(), ReadoptFailure> {
        let supervisor = Arc::clone(self);
        let stopped = tokio::task::spawn_blocking(move || {
            supervisor.stop_vm(id)?;
            supervisor.scheduler.release(id);
            Ok::<(), OrchError>(())
        })
        .await;
        stopped
            .map_err(|error| OrchError::Internal(format!("quarantine task: {error}")))
            .and_then(|result| result)
            .map_err(|error| {
                ReadoptFailure::Fatal(format!("failed to quarantine re-adopted VMM {id}: {error}"))
            })
    }

    fn client_for(&self, id: Uuid) -> Result<VmmClient, OrchError> {
        let guard = self
            .running
            .lock()
            .map_err(|_| OrchError::Internal("supervisor lock poisoned".into()))?;
        let running = guard
            .get(&id)
            .ok_or_else(|| OrchError::NotFound(format!("vm {id} not running")))?;
        let client = VmmClient::new(running.socket_path.clone());
        Ok(client)
    }

    /// Client for lifecycle transitions and snapshots, whose RAM-sized work
    /// keeps the socket silent far past the plain client's 5s read timeout.
    fn lifecycle_client_for(&self, id: Uuid) -> Result<VmmClient, OrchError> {
        Ok(self
            .client_for(id)?
            .with_request_timeout(LIFECYCLE_OP_TIMEOUT))
    }

    /// Return the operation gate owned by this exact live runtime. Gates are
    /// not kept in a separate UUID map: removing the `RunningVm` drops the
    /// supervisor's reference, so churn cannot grow an unbounded registry.
    fn checkpoint_base(&self, id: Uuid) -> Option<String> {
        let running = self.running.lock().ok()?;
        let base = running.get(&id)?.checkpoint_base.lock().ok()?;
        base.clone()
    }

    fn set_checkpoint_base(&self, id: Uuid, path: Option<String>) {
        if let Some(vm) = self
            .running
            .lock()
            .ok()
            .and_then(|running| running.get(&id).cloned())
        {
            vm.set_checkpoint_base(path);
        }
    }

    pub(crate) fn operation_gate(&self, id: Uuid) -> Result<Arc<AsyncMutex<()>>, OrchError> {
        self.running
            .lock()
            .map_err(|_| OrchError::Internal("supervisor lock poisoned".into()))?
            .get(&id)
            .map(|vm| Arc::clone(&vm.operation_gate))
            .ok_or_else(|| OrchError::NotFound(format!("vm {id} not running")))
    }

    /// Called with this runtime's operation gate held, before spawning exec.
    pub(crate) fn begin_execution(
        &self,
        id: Uuid,
        operation: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<ExecutionGuard, OrchError> {
        let control = self
            .running
            .lock()
            .map_err(|_| OrchError::Internal("supervisor lock poisoned".into()))?
            .get(&id)
            .map(|vm| Arc::clone(&vm.execution))
            .ok_or_else(|| OrchError::NotFound(format!("vm {id} not running")))?;
        let mut execution = control
            .lock()
            .map_err(|_| OrchError::Internal("execution lock poisoned".into()))?;
        if execution.deleting {
            return Err(OrchError::Conflict(format!("VM {id} is being deleted")));
        }
        let cancellation = Arc::new(tarit_vmm_client::RequestCancellation::default());
        execution.active = Some(Arc::clone(&cancellation));
        drop(execution);
        Ok(ExecutionGuard {
            _operation: operation,
            control,
            cancellation,
        })
    }

    /// Only exec may be interrupted. Lifecycle mutations retain their gate
    /// through publication/rollback and must never be cancelled here.
    pub(crate) fn cancel_execution_for_delete(&self, id: Uuid) -> Result<bool, OrchError> {
        let running = self
            .running
            .lock()
            .map_err(|_| OrchError::Internal("supervisor lock poisoned".into()))?;
        let Some(vm) = running.get(&id) else {
            return Ok(false);
        };
        let mut execution = vm
            .execution
            .lock()
            .map_err(|_| OrchError::Internal("execution lock poisoned".into()))?;
        let Some(cancellation) = execution.active.clone() else {
            return Ok(false);
        };
        execution.deleting = true;
        cancellation.cancel();
        Ok(true)
    }

    pub fn stop_vm(&self, id: Uuid) -> Result<(), OrchError> {
        let booting = {
            let _gate = self.blocking_fence_vm_lifecycle(id);
            let booting_vm = self
                .booting
                .lock()
                .map_err(|_| OrchError::Internal("supervisor booting lock poisoned".into()))?
                .get(&id)
                .cloned();
            if let Some(booting_vm) = booting_vm {
                booting_vm.control.request_cancellation();
                Some(booting_vm)
            } else {
                None
            }
        };
        if let Some(booting_vm) = booting {
            return self.finish_cancelled_boot(id, booting_vm);
        }

        // Remove from the running map under the lifecycle gate, then do slow
        // teardown without any lock held. One gate covers both lookups: a
        // claim between them would move the VM from the pool to the running
        // map, and this stop would find it in neither.
        let (running, warm) = {
            let _gate = self.blocking_fence_vm_lifecycle(id);
            let running = self
                .running
                .lock()
                .map_err(|_| OrchError::Internal("supervisor lock poisoned".into()))?
                .remove(&id);
            let warm = if running.is_some() {
                None
            } else {
                self.warm
                    .lock()
                    .map_err(|_| OrchError::Internal("warm lock poisoned".into()))?
                    .iter_mut()
                    .find(|warm_vm| warm_vm.id == id)
                    .map(|entry| {
                        entry.retiring = true;
                        entry.handover = None;
                        entry.vm.clone()
                    })
            };
            (running, warm)
        };
        let Some(running) = running else {
            if let Some(warm) = warm {
                return self.cleanup_retiring_warm(id, &warm, false).map(|_| ());
            }
            if let Some(net) = &self.net {
                net.teardown_vm_id(id)?;
            }
            self.release_jail(id)?;
            self.release_artifact_owner(id)?;
            return Ok(());
        };

        if let Err(error) = self.teardown_vm(id, &running) {
            self.running
                .lock()
                .map_err(|_| {
                    OrchError::Internal(format!(
                        "VM {id} teardown failed ({error}) and supervisor could not retain it for retry"
                    ))
                })?
                .insert(id, running);
            return Err(error);
        }
        Ok(())
    }

    fn finish_cancelled_boot(&self, id: Uuid, booting_vm: BootingVm) -> Result<(), OrchError> {
        self.settle_cancelled_boot(id, &booting_vm.control)
    }

    pub fn pause_vm(&self, id: Uuid) -> Result<(), OrchError> {
        let client = self.lifecycle_client_for(id)?;
        client
            .pause()
            .map_err(|error| vmm_call_error("pause", error))
    }

    pub fn suspend_vm(&self, id: Uuid) -> Result<(), OrchError> {
        let client = self.lifecycle_client_for(id)?;
        client
            .suspend()
            .map_err(|error| vmm_call_error("suspend", error))
    }

    pub fn resume_vm(&self, id: Uuid) -> Result<(), OrchError> {
        let client = self.lifecycle_client_for(id)?;
        let _admission = self.admission.enter()?;
        let state_before = client
            .status()
            .map_err(|error| OrchError::Vmm(format!("status before resume: {error}")))?
            .state;
        client
            .resume()
            .map_err(|error| OrchError::Vmm(error.to_string()))?;
        let socket = self
            .running
            .lock()
            .map_err(|_| OrchError::Internal("supervisor lock poisoned".into()))?
            .get(&id)
            .map(|vm| vm.socket_path.clone())
            .ok_or_else(|| OrchError::NotFound(format!("vm {id} not running")))?;
        if let Err(error) = self.await_resumed_ready(&socket) {
            let rollback = match state_before {
                tarit_vmm_client::VmState::Suspended => client.suspend(),
                tarit_vmm_client::VmState::Paused => client.pause(),
                _ => Ok(()),
            };
            return Err(match rollback {
                Ok(()) => error,
                Err(rollback) => OrchError::Vmm(format!(
                    "{error}; failed to restore pre-resume state: {rollback}"
                )),
            });
        }
        Ok(())
    }

    fn await_resumed_ready(&self, socket: &Path) -> Result<(), OrchError> {
        wait_for_guest_ready(
            readiness_timeout(ReadinessCheck::Resume),
            || {
                if self.is_shutting_down() {
                    Err(self.shutdown_error())
                } else {
                    Ok(())
                }
            },
            |remaining| {
                let request_timeout = readiness_request_timeout(remaining);
                let exec_timeout_ms = readiness_exec_timeout_ms(request_timeout);
                let client = VmmClient::new(socket)
                    .with_connect_timeout(request_timeout)
                    .with_request_timeout(request_timeout);
                match client.exec("", exec_timeout_ms) {
                    Ok((0, _, _, _)) => Ok(true),
                    Ok((code, _, _, _)) => {
                        Err(format!("resume agent probe exited with status {code}"))
                    }
                    Err(error) => Err(error.to_string()),
                }
            },
        )
        .map_err(|error| match error {
            ReadinessWaitError::Cancelled(error) => error,
            ReadinessWaitError::Incompatible(error) => OrchError::Vmm(error),
            ReadinessWaitError::TimedOut(last) => {
                OrchError::Vmm(format!("guest did not become ready after resume: {last}"))
            }
        })
    }

    #[allow(dead_code)]
    pub fn network_allocation(&self, id: Uuid) -> Result<NetAlloc, OrchError> {
        self.running
            .lock()
            .map_err(|_| OrchError::Internal("supervisor lock poisoned".into()))?
            .get(&id)
            .and_then(|vm| vm.net.clone())
            .ok_or_else(|| OrchError::Conflict(format!("vm {id} has no active network")))
    }

    /// Whether traffic is being proxied to the VM right now: every share
    /// request and tunnel holds a network lease for as long as it lasts.
    pub(crate) fn network_lease_active(&self, id: Uuid) -> bool {
        self.network_leases
            .lock()
            .map(|leases| leases.get(&id).is_some_and(|lease| lease.active > 0))
            .unwrap_or(true)
    }

    pub(crate) fn acquire_network_lease(
        self: &Arc<Self>,
        id: Uuid,
    ) -> Result<NetworkLease, OrchError> {
        let mut leases = self
            .network_leases
            .lock()
            .map_err(|_| OrchError::Internal("supervisor network lease lock poisoned".into()))?;
        let allocation = self
            .running
            .lock()
            .map_err(|_| OrchError::Internal("supervisor lock poisoned".into()))?
            .get(&id)
            .and_then(|vm| vm.net.clone())
            .ok_or_else(|| OrchError::Conflict(format!("vm {id} has no active network")))?;
        leases.entry(id).or_default().acquire();
        Ok(NetworkLease {
            supervisor: Arc::clone(self),
            id,
            allocation,
        })
    }

    #[cfg(test)]
    pub(crate) fn install_test_network_allocation(&self, id: Uuid, allocation: NetAlloc) {
        let process = ManagedProcess::new(Command::new("true").spawn().unwrap());
        self.running.lock().unwrap().insert(
            id,
            RunningVm::new(process.pid, PathBuf::new(), process, Some(allocation)),
        );
    }

    #[cfg(test)]
    pub(crate) fn install_test_control_runtime(&self, id: Uuid, socket_path: PathBuf) {
        let process = ManagedProcess::new(
            Command::new("sleep")
                .arg("30")
                .spawn()
                .expect("spawn test VMM process"),
        );
        self.running
            .lock()
            .unwrap()
            .insert(id, RunningVm::new(process.pid, socket_path, process, None));
    }

    #[cfg(test)]
    pub(crate) fn test_runtime_pid(&self, id: Uuid) -> Option<u32> {
        let running = self.running.lock().unwrap();
        running.get(&id).map(|vm| vm.process.pid)
    }

    /// Live VMM status (state/uptime/vcpus/mem/config/vcpu_alive) for a running VM.
    pub fn status_vm(&self, id: Uuid) -> Result<tarit_vmm_client::VmStatus, OrchError> {
        let client = self.client_for(id)?.with_request_timeout(STATUS_OP_TIMEOUT);
        client.status().map_err(|e| OrchError::Vmm(e.to_string()))
    }

    pub fn set_balloon_vm(
        &self,
        id: Uuid,
        target_mib: u64,
    ) -> Result<(u64, u64, u32, u32), OrchError> {
        self.client_for(id)?
            .set_balloon(target_mib)
            .map_err(|error| OrchError::Vmm(format!("set balloon: {error}")))
    }

    pub fn balloon_vm(&self, id: Uuid) -> Result<(u64, u64, u32, u32), OrchError> {
        self.client_for(id)?
            .balloon()
            .map_err(|error| OrchError::Vmm(format!("get balloon: {error}")))
    }

    pub(crate) fn exec_vm(
        &self,
        id: Uuid,
        command: &str,
        timeout_ms: u64,
        execution: &ExecutionGuard,
    ) -> Result<(i32, String, String, u64), OrchError> {
        // The guest is allowed to run for the full `timeout_ms`; the transport
        // deadline must outlive it or long commands fail with a spurious
        // socket timeout (EAGAIN) while the guest is still working.
        let client = self
            .client_for(id)?
            .with_request_timeout(Duration::from_millis(timeout_ms) + EXEC_OP_MARGIN)
            .with_cancellation(Arc::clone(&execution.cancellation));
        // An exec request is not replay-safe: a lost response may mean the
        // guest accepted and ran the command. Send it exactly once and surface
        // an ambiguous transport failure to the caller. Readiness retries use
        // the harmless `true` probe before a VM enters the warm pool.
        client
            .exec(command, timeout_ms)
            .map_err(|error| OrchError::Vmm(format!("exec: {error}")))
    }

    pub(crate) fn snapshot_bundle_vm(
        &self,
        id: Uuid,
        resume_after: bool,
        overlay_path: Option<PathBuf>,
        memory_mib: u64,
    ) -> Result<SnapshotBundle, OrchError> {
        let started = Instant::now();
        let has_overlay = overlay_path.is_some();
        let _reservation = self.reserve_snapshot_space(id, memory_mib, overlay_path.as_deref())?;
        let client = self.lifecycle_client_for(id)?;
        let expected_uid = self
            .jail_identity(id)?
            .map(|(uid, _)| uid)
            .unwrap_or_else(|| unsafe { libc::geteuid() });
        if resume_after {
            // Pause is synchronous: it returns only after every vCPU has left
            // KVM_RUN and completed its current MMIO handler. The pause window
            // covers the disk upper copy and the RAM capture; the VMM resumes
            // the guest as soon as RAM is captured, and moving immutable RAM
            // into taritd's durable namespace happens after that.
            client
                .pause()
                .map_err(|error| vmm_call_error("pause for snapshot", error))?;
        }

        // Capture the disk upper first: the VMM resumes the guest once RAM is
        // captured, so RAM must be the last member of the bundle taken.
        let overlay_artifact = if has_overlay {
            let source = overlay_path.expect("has_overlay is derived from overlay_path");
            let staging = self.snapshot_overlay_staging_path();
            let destination = self.snapshot_overlay_path();
            match copy_private_artifact_owned(&source, &staging, expected_uid) {
                Ok(artifact) => Some((artifact, destination)),
                Err(error) => {
                    return Err(compensate_snapshot_pause(
                        &client,
                        resume_after,
                        OrchError::Internal(format!("capture snapshot disk upper: {error}")),
                    ));
                }
            }
        } else {
            None
        };
        let disk_captured = started.elapsed();
        let discard_overlay = |overlay_artifact: Option<(OwnedArtifact, PathBuf)>| {
            if let Some((artifact, _)) = overlay_artifact {
                let _ = artifact.remove();
            }
        };

        // Always a full snapshot. With the runtime's last checkpoint as its
        // base the VMM pauses only for pages changed since and copies the rest
        // from the base after the guest resumes.
        let base = self.checkpoint_base(id);
        let scratch_snapshot_path =
            match client.snapshot_unreleased_with(false, base.as_deref(), resume_after) {
                Ok(path) => path,
                Err(error) => {
                    discard_overlay(overlay_artifact);
                    return Err(compensate_snapshot_pause(
                        &client,
                        resume_after,
                        vmm_call_error("snapshot RAM", error),
                    ));
                }
            };
        let ram_written = started.elapsed();
        let scratch_snapshot_host_path = self.host_path_for_vmm(id, &scratch_snapshot_path);
        // Keep the VMM's cleanup token armed until every member of the bundle
        // has been captured. A failed claim therefore cannot publish a
        // RAM-only snapshot.
        let scratch_ram_artifact = match OwnedArtifact::capture(&scratch_snapshot_host_path) {
            Ok(artifact) => artifact,
            Err(error) => {
                discard_overlay(overlay_artifact);
                return Err(compensate_snapshot_pause(
                    &client,
                    resume_after,
                    OrchError::Internal(format!("capture RAM snapshot ownership: {error}")),
                ));
            }
        };

        if resume_after {
            // A no-op unless the VMM could not resume the guest itself.
            if let Err(error) = client.resume() {
                discard_overlay(overlay_artifact);
                return Err(OrchError::Vmm(format!(
                    "resume after disk-consistent snapshot: {error}; disk artifact was discarded and RAM scratch remains VMM-owned"
                )));
            }
        }

        let resumed = started.elapsed();
        let ram_staging = self.snapshot_ram_staging_path();
        let ram_destination = self.snapshot_ram_path();
        let ram_artifact = match copy_private_artifact_owned(
            &scratch_snapshot_host_path,
            &ram_staging,
            expected_uid,
        ) {
            Ok(artifact) => artifact,
            Err(error) => {
                if let Some((artifact, _)) = overlay_artifact {
                    let _ = artifact.remove();
                }
                return Err(OrchError::Internal(format!(
                    "claim durable RAM snapshot after consistency pause: {error}"
                )));
            }
        };
        if let Err(error) =
            client.release_scratch(&scratch_snapshot_path, scratch_ram_artifact.identity())
        {
            let _ = ram_artifact.remove();
            if let Some((artifact, _)) = overlay_artifact {
                let _ = artifact.remove();
            }
            return Err(OrchError::Vmm(format!("claim RAM snapshot: {error}")));
        }
        match scratch_ram_artifact.remove() {
            Ok(true) => {}
            Ok(false) => tracing::warn!(
                path = %scratch_snapshot_host_path.display(),
                "released VMM RAM scratch path no longer names the captured inode"
            ),
            Err(error) => tracing::warn!(
                path = %scratch_snapshot_host_path.display(),
                "released VMM RAM scratch cleanup deferred to VMM GC: {error}"
            ),
        }

        let ram_claimed = started.elapsed();
        let overlay_path = overlay_artifact
            .as_ref()
            .map(|(_, destination)| destination.display().to_string());
        let mut publications = vec![(ram_artifact, ram_destination.clone())];
        publications.extend(overlay_artifact);
        let registered_paths = match self.publish_artifacts(&mut publications) {
            Ok(paths) => paths,
            Err(error) => {
                for (artifact, _) in publications {
                    let _ = artifact.remove();
                }
                return Err(error);
            }
        };
        // The VMM's dirty log now counts from this snapshot. An unjailed VMM
        // can read it from the durable store for the next checkpoint; a jailed
        // one sees only its jail, where its old base no longer matches.
        self.set_checkpoint_base(
            id,
            self.jails
                .is_none()
                .then(|| ram_destination.display().to_string()),
        );
        tracing::debug!(
            vm = %id,
            ?ram_written,
            ?disk_captured,
            ?resumed,
            ?ram_claimed,
            published = ?started.elapsed(),
            "snapshot bundle phases"
        );
        let bundle = SnapshotBundle {
            snapshot_path: ram_destination.display().to_string(),
            overlay_path,
            live_stats: None,
            artifacts: publications
                .into_iter()
                .map(|(artifact, _)| artifact)
                .collect(),
            precomputed_integrity: None,
            in_progress_artifacts: Arc::clone(&self.in_progress_artifacts),
            registered_paths,
        };
        Ok(bundle)
    }

    /// Capture RAM, device state, and the optional writable disk upper from one
    /// atomic live-snapshot boundary, then move the immutable pair into the
    /// orchestrator's durable namespace after the source VM has resumed.
    pub(crate) fn live_snapshot_bundle_vm(
        &self,
        id: Uuid,
        memory_mib: u64,
        overlay: Option<&Path>,
    ) -> Result<SnapshotBundle, OrchError> {
        let expects_overlay = overlay.is_some();
        let _reservation = self.reserve_snapshot_space(id, memory_mib, overlay)?;
        let client = self.lifecycle_client_for(id)?;
        let (
            scratch_ram_vmm_path,
            scratch_overlay_vmm_path,
            scratch_integrity_vmm_path,
            live_stats,
        ) = client
            .live_snapshot_unreleased()
            .map_err(|error| vmm_call_error("atomic live snapshot", error))?;
        if scratch_overlay_vmm_path.is_some() != expects_overlay {
            return Err(OrchError::Vmm(format!(
                "atomic live snapshot disk mismatch: expected overlay={expects_overlay}, VMM returned overlay={}",
                scratch_overlay_vmm_path.is_some()
            )));
        }

        let scratch_ram_host_path = self.host_path_for_vmm(id, &scratch_ram_vmm_path);
        let scratch_ram = OwnedArtifact::capture(&scratch_ram_host_path).map_err(|error| {
            OrchError::Internal(format!("capture live RAM scratch ownership: {error}"))
        })?;
        let scratch_overlay = match scratch_overlay_vmm_path.as_deref() {
            Some(path) => {
                let host_path = self.host_path_for_vmm(id, path);
                Some((
                    path.to_string(),
                    host_path.clone(),
                    OwnedArtifact::capture(&host_path).map_err(|error| {
                        OrchError::Internal(format!("capture live disk scratch ownership: {error}"))
                    })?,
                ))
            }
            None => None,
        };
        let expected_uid = self
            .jail_identity(id)?
            .map(|(uid, _)| uid)
            .unwrap_or_else(|| unsafe { libc::geteuid() });
        let scratch_integrity_host_path = self.host_path_for_vmm(id, &scratch_integrity_vmm_path);
        let scratch_integrity = capture_private_artifact_owned(
            &scratch_integrity_host_path,
            expected_uid,
        )
        .map_err(|error| {
            OrchError::Internal(format!("capture live integrity scratch ownership: {error}"))
        })?;

        let ram_staging = self.snapshot_ram_staging_path();
        let ram_destination = self.snapshot_ram_path();
        let ram_artifact =
            copy_private_artifact_owned(&scratch_ram_host_path, &ram_staging, expected_uid)
                .map_err(|error| {
                    OrchError::Internal(format!("claim durable live RAM snapshot: {error}"))
                })?;
        let overlay_artifact = match scratch_overlay.as_ref() {
            Some((_, host_path, _)) => {
                let staging = self.snapshot_overlay_staging_path();
                let destination = self.snapshot_overlay_path();
                match copy_private_artifact_owned(host_path, &staging, expected_uid) {
                    Ok(artifact) => Some((artifact, destination)),
                    Err(error) => {
                        let _ = ram_artifact.remove();
                        return Err(OrchError::Internal(format!(
                            "claim durable live disk snapshot: {error}"
                        )));
                    }
                }
            }
            None => None,
        };

        let cleanup_durable = |ram: OwnedArtifact, overlay: Option<(OwnedArtifact, PathBuf)>| {
            let _ = ram.remove();
            if let Some((overlay, _)) = overlay {
                let _ = overlay.remove();
            }
        };
        if let Err(error) = client.release_scratch(&scratch_ram_vmm_path, scratch_ram.identity()) {
            cleanup_durable(ram_artifact, overlay_artifact);
            return Err(OrchError::Vmm(format!("claim live RAM scratch: {error}")));
        }
        if let Err(error) = scratch_ram.remove() {
            tracing::warn!(
                path = %scratch_ram_host_path.display(),
                "released live RAM scratch cleanup deferred to VMM GC: {error}"
            );
        }
        if let Some((vmm_path, host_path, scratch)) = scratch_overlay {
            if let Err(error) = client.release_scratch(&vmm_path, scratch.identity()) {
                cleanup_durable(ram_artifact, overlay_artifact);
                return Err(OrchError::Vmm(format!("claim live disk scratch: {error}")));
            }
            if let Err(error) = scratch.remove() {
                tracing::warn!(
                    path = %host_path.display(),
                    "released live disk scratch cleanup deferred to VMM GC: {error}"
                );
            }
        }
        if let Err(error) =
            client.release_scratch(&scratch_integrity_vmm_path, scratch_integrity.identity())
        {
            cleanup_durable(ram_artifact, overlay_artifact);
            return Err(OrchError::Vmm(format!(
                "claim live integrity scratch: {error}"
            )));
        }

        let overlay_path = overlay_artifact
            .as_ref()
            .map(|(_, destination)| destination.display().to_string());
        let mut publications = vec![(ram_artifact, ram_destination.clone())];
        publications.extend(overlay_artifact);
        let registered_paths = match self.publish_artifacts(&mut publications) {
            Ok(paths) => paths,
            Err(error) => {
                for (artifact, _) in publications {
                    let _ = artifact.remove();
                }
                let _ = scratch_integrity.remove();
                return Err(error);
            }
        };
        Ok(SnapshotBundle {
            snapshot_path: ram_destination.display().to_string(),
            overlay_path,
            live_stats: Some(live_stats),
            artifacts: publications
                .into_iter()
                .map(|(artifact, _)| artifact)
                .collect(),
            precomputed_integrity: Some(scratch_integrity),
            in_progress_artifacts: Arc::clone(&self.in_progress_artifacts),
            registered_paths,
        })
    }

    /// The address rules currently installed for a running VM, as the
    /// network layer recorded them. `None` without provisioned networking.
    /// The provisioned network of a running VM, if it has one.
    pub(crate) fn net_alloc(&self, id: Uuid) -> Option<crate::net::NetAlloc> {
        self.running.lock().ok()?.get(&id)?.net.clone()
    }

    /// Whether the TAP of this allocation accepts egress-proxy connections.
    /// A TAP provisioned by an older taritd does not.
    pub(crate) fn has_egress_proxy_rule(
        &self,
        alloc: &crate::net::NetAlloc,
    ) -> Result<bool, OrchError> {
        match self.net.as_ref() {
            Some(provisioner) => provisioner.has_egress_proxy_rule(alloc),
            None => Ok(false),
        }
    }

    /// Record the exit a VM that does not run here yet will have when its
    /// network is set up: an address, or `None` for an exit this node lacks,
    /// which leaves it no network. Refused for a running VM, whose network
    /// only [`Self::set_exit`] changes.
    pub(crate) fn prepare_exit(
        &self,
        id: Uuid,
        exit: Option<std::net::Ipv4Addr>,
    ) -> Result<(), OrchError> {
        if self
            .running
            .lock()
            .map_err(|_| OrchError::Internal("supervisor lock poisoned".into()))?
            .contains_key(&id)
        {
            return Err(OrchError::Conflict(format!("VM {id} already runs here")));
        }
        let Some(provisioner) = self.net.as_ref() else {
            return Ok(());
        };
        match exit {
            Some(address) => {
                provisioner.set_desired_exit(id, Some(address));
            }
            None => provisioner.block_exit(id),
        }
        Ok(())
    }

    /// A supervisor whose network layer only keeps the exit cache.
    #[cfg(test)]
    pub(crate) fn with_exit_cache_for_tests(config: Config) -> Self {
        let mut supervisor = Self::new(config);
        supervisor.net = Some(NetProvisioner::for_exit_tests());
        supervisor
    }

    /// The cached exit entry for a VM, for tests.
    #[cfg(test)]
    pub(crate) fn desired_exit_entry(&self, id: Uuid) -> Option<Option<std::net::Ipv4Addr>> {
        self.net.as_ref()?.desired_exit_entry(id)
    }

    /// A running VM's exit could not be put back after a failed change: take
    /// its network down, so its traffic does not leave from an address the
    /// store does not name. Returns what happened, for the caller's error.
    pub(crate) fn contain_network(&self, id: Uuid, cause: OrchError) -> OrchError {
        let alloc = self
            .running
            .lock()
            .ok()
            .and_then(|running| running.get(&id).and_then(|vm| vm.net.clone()));
        match (self.net.as_ref(), alloc) {
            (Some(provisioner), Some(alloc)) => provisioner.contain(&alloc, cause),
            _ => cause,
        }
    }

    /// Forget a VM's exit for good: it stopped, and its id may be reused.
    pub(crate) fn forget_exit(&self, id: Uuid) {
        if let Some(provisioner) = self.net.as_ref() {
            provisioner.set_desired_exit(id, None);
        }
    }

    /// The VM names an exit this node does not have: it gets no network.
    pub(crate) fn block_exit(&self, id: Uuid) {
        if let Some(provisioner) = self.net.as_ref() {
            provisioner.block_exit(id);
        }
    }

    /// The exit address a running VM's traffic leaves from, if not the
    /// node's default.
    pub(crate) fn applied_exit(&self, id: Uuid) -> Option<std::net::Ipv4Addr> {
        let alloc = self.running.lock().ok()?.get(&id)?.net.clone()?;
        self.net.as_ref()?.applied_exit(&alloc)
    }

    /// Record the exit a VM uses, and move a running VM's traffic to it.
    pub(crate) fn set_exit(
        &self,
        id: Uuid,
        exit: Option<std::net::Ipv4Addr>,
    ) -> Result<(), OrchError> {
        let Some(provisioner) = self.net.as_ref() else {
            return match exit {
                Some(_) => Err(OrchError::BadRequest(
                    "egress exits need orchestrator networking (TARIT_ENABLE_NET=1)".into(),
                )),
                None => Ok(()),
            };
        };
        let previous = provisioner.set_desired_exit(id, exit);
        let alloc = match self.running.lock() {
            Ok(running) => running.get(&id).and_then(|vm| vm.net.clone()),
            Err(_) => {
                provisioner.restore_desired_exit(id, previous);
                return Err(OrchError::Internal("supervisor lock poisoned".into()));
            }
        };
        let applied = match alloc {
            Some(alloc) => provisioner.apply_exit(&alloc, exit),
            None => Ok(()),
        };
        // A change that did not apply must not reach the VM's next network.
        if applied.is_err() {
            provisioner.restore_desired_exit(id, previous);
        }
        applied
    }

    pub(crate) fn applied_egress(&self, id: Uuid) -> Option<Vec<String>> {
        let alloc = self.running.lock().ok()?.get(&id)?.net.clone()?;
        self.net.as_ref()?.applied_egress(&alloc)
    }

    pub fn update_egress(
        &self,
        id: Uuid,
        declared: &[String],
        allowlist: Vec<String>,
        allow_existing: bool,
    ) -> Result<usize, OrchError> {
        // R-005: enforce the allowlist on the orchestrator-owned host networking
        // path. Without provisioned networking there is no tap/guest IP to
        // filter, so we refuse rather than report a policy we did not apply.
        let Some(provisioner) = self.net.as_ref() else {
            return Err(OrchError::BadRequest(
                "egress enforcement requires orchestrator-provisioned networking (TARIT_ENABLE_NET=1)"
                    .into(),
            ));
        };
        let alloc = {
            let running = self
                .running
                .lock()
                .map_err(|_| OrchError::Internal("supervisor lock poisoned".into()))?;
            running.get(&id).and_then(|vm| vm.net.clone())
        };
        let Some(alloc) = alloc else {
            return Err(OrchError::BadRequest(
                "VM has no orchestrator-provisioned network to enforce egress on".into(),
            ));
        };
        provisioner.apply_egress(&alloc, declared, &allowlist, allow_existing)
    }

    /// `still_authorised` runs after the live runtime is looked up and again
    /// once its socket is connected, before the attach request is sent. The
    /// socket path is derived from the VM id, so a runtime started for another
    /// record in between would answer the connect; that record is registered
    /// before its socket exists, so the second check sees it and the
    /// connection is closed with nothing sent on it.
    pub fn attach_pty(
        &self,
        id: Uuid,
        cols: u16,
        rows: u16,
        shell: Option<String>,
        still_authorised: impl Fn() -> Result<(), OrchError>,
    ) -> Result<UnixStream, OrchError> {
        let stream = self.connect_authorised_attach(id, still_authorised)?;
        VmmClient::attach_pty_on(stream, cols, rows, shell)
            .map_err(|e| OrchError::Vmm(e.to_string()))
    }

    /// Open a guest agent session on a running VM. The returned stream is a
    /// relay to the agent; see `tarit_proto::agent` for what to send on it.
    /// `still_authorised` is checked as for `attach_pty`.
    pub fn attach_agent(
        &self,
        id: Uuid,
        still_authorised: impl Fn() -> Result<(), OrchError>,
    ) -> Result<UnixStream, OrchError> {
        let stream = self.connect_authorised_attach(id, still_authorised)?;
        VmmClient::attach_agent_on(stream).map_err(|e| OrchError::Vmm(e.to_string()))
    }

    fn connect_authorised_attach(
        &self,
        id: Uuid,
        still_authorised: impl Fn() -> Result<(), OrchError>,
    ) -> Result<UnixStream, OrchError> {
        let client = self.client_for(id)?;
        still_authorised()?;
        let stream = client
            .connect_attach()
            .map_err(|e| OrchError::Vmm(e.to_string()))?;
        still_authorised()?;
        Ok(stream)
    }

    pub fn is_running(&self, id: Uuid) -> bool {
        self.running
            .lock()
            .map(|g| g.contains_key(&id))
            .unwrap_or(false)
    }

    /// How the VMM `pid` of VM `id` ended, if it has, or does within `grace`.
    /// Blocks for up to that long.
    pub(crate) fn runtime_end_within(
        &self,
        id: Uuid,
        pid: Option<u32>,
        grace: Duration,
    ) -> Option<RuntimeEnd> {
        let deadline = Instant::now() + grace;
        loop {
            let process = self
                .running
                .lock()
                .ok()?
                .get(&id)
                .filter(|vm| pid.is_none_or(|pid| pid == vm.pid))
                .map(|vm| vm.process.clone());
            let Some(process) = process else {
                return Some(RuntimeEnd::Withdrawn);
            };
            if !matches!(process.try_exit(), Ok(None)) {
                return Some(RuntimeEnd::Died);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    pub(crate) fn has_retained_boot(&self, id: Uuid) -> bool {
        self.booting
            .lock()
            .map(|booting| booting.contains_key(&id))
            .unwrap_or(true)
    }

    /// Notify synchronous shutdown paths that an async request abandoned its
    /// lifecycle. This deliberately does not tear anything down: a DELETE or
    /// stop-all owns the later, durable terminal transition.
    pub(crate) fn abandon_lifecycle(&self, id: Uuid) {
        if let Ok(booting) = self.booting.lock() {
            if let Some(booting_vm) = booting.get(&id) {
                booting_vm.control.request_cancellation();
                booting_vm.control.complete(Err(OrchError::Internal(
                    "request abandoned lifecycle publication".into(),
                )));
            }
        }

        // A warm claim can be abandoned while its Creating record is awaiting
        // durable publication. Move that exact VM into the normal live registry
        // so DELETE/stop-all sees and tears it down rather than losing it in warm.
        let warm = self.warm.lock().ok().and_then(|mut warm| {
            warm.iter()
                .position(|warm_vm| warm_vm.id == id)
                .and_then(|index| warm.remove(index))
        });
        if let Some(warm) = warm {
            match self.running.lock() {
                Ok(mut running) if !running.contains_key(&id) => {
                    running.insert(id, warm.vm);
                }
                Ok(_) | Err(_) => {
                    if let Ok(mut warm_queue) = self.warm.lock() {
                        warm_queue.push_back(warm);
                    } else {
                        tracing::error!(
                            %id,
                            "abandoned warm lifecycle could not retain its warm registry entry"
                        );
                    }
                }
            }
        }
    }

    pub(crate) fn stop_all(&self) -> Result<ShutdownSummary, Box<ShutdownFailure>> {
        let (booting, owned_tasks) = {
            let _gate = self.boot_gate.blocking_write();
            // This is the linearization point with user lifecycle publication:
            // after it, no boot can enter its durable Running publication.
            self.shutting_down.store(true, Ordering::SeqCst);
            let booting = self
                .signal_booting_tasks()
                .map_err(|error| Box::new(ShutdownFailure::from(error)))?;
            let owned_tasks = self
                .signal_owned_tasks()
                .map_err(|error| Box::new(ShutdownFailure::from(error)))?;
            (booting, owned_tasks)
        };
        // A caller may have been dropped, but its worker remains in
        // `owned_tasks`. Wait until it has finished publication or compensation
        // before draining `running`/`booting` below.
        let owned_outcomes = Self::wait_for_owned_tasks(owned_tasks);
        let booting = self.complete_cancelled_booting_tasks(booting);
        let (running, warm, golden_artifacts) = {
            let mut running = self.running.lock().map_err(|_| {
                Box::new(ShutdownFailure::from(OrchError::Internal(
                    "supervisor lock poisoned".into(),
                )))
            })?;
            let mut warm = self.warm.lock().map_err(|_| {
                Box::new(ShutdownFailure::from(OrchError::Internal(
                    "warm lock poisoned".into(),
                )))
            })?;
            let mut golden_artifacts = self.golden_artifacts.lock().map_err(|_| {
                Box::new(ShutdownFailure::from(OrchError::Internal(
                    "golden artifact lock poisoned".into(),
                )))
            })?;
            (
                running.drain().collect::<Vec<_>>(),
                warm.drain(..).collect::<Vec<_>>(),
                golden_artifacts.drain(..).collect::<Vec<_>>(),
            )
        };
        let mut transitions = ShutdownTransitions::default();
        for outcome in owned_outcomes {
            if let Err(error) = outcome {
                transitions.record_internal_failure(OrchError::Internal(format!(
                    "supervisor-owned lifecycle worker retained work for retry: {error}"
                )));
            }
        }
        let mut retained_running = Vec::new();
        let stopped = self.teardown_all(running.iter().map(|(id, vm)| (*id, vm)));
        for ((id, vm), result) in running.into_iter().zip(stopped) {
            if !transitions.running(id, result) {
                retained_running.push((id, vm));
            }
        }
        let mut retained_warm = Vec::new();
        let stopped = self.teardown_all(warm.iter().map(|warm_vm| (warm_vm.id, &warm_vm.vm)));
        for (warm_vm, result) in warm.into_iter().zip(stopped) {
            if !transitions.warm(warm_vm.id, result) {
                retained_warm.push(warm_vm);
            }
        }
        for (id, purpose, result) in booting {
            transitions.booting(id, purpose, result);
        }
        cleanup_golden_artifacts(golden_artifacts);

        if !retained_running.is_empty() {
            match self.running.lock() {
                Ok(mut running) => running.extend(retained_running),
                Err(_) => transitions.record_internal_failure(OrchError::Internal(
                    "supervisor lock poisoned while retaining failed teardown".into(),
                )),
            }
        }
        if !retained_warm.is_empty() {
            match self.warm.lock() {
                Ok(mut warm) => warm.extend(retained_warm),
                Err(_) => transitions.record_internal_failure(OrchError::Internal(
                    "warm lock poisoned while retaining failed teardown".into(),
                )),
            }
        }
        transitions.finish()
    }

    /// Tear VMs down several at a time. Returns their results in order.
    fn teardown_all<'a>(
        &self,
        vms: impl Iterator<Item = (Uuid, &'a RunningVm)>,
    ) -> Vec<Result<(), OrchError>> {
        let vms = vms.collect::<Vec<_>>();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let results = vms.iter().map(|_| Mutex::new(None)).collect::<Vec<_>>();
        std::thread::scope(|scope| {
            for _ in 0..vms.len().min(SHUTDOWN_TEARDOWNS) {
                scope.spawn(|| {
                    while let Some((index, (id, vm))) = {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        vms.get(index).map(|vm| (index, vm))
                    } {
                        let result = self.teardown_vm(*id, vm);
                        if let Ok(mut slot) = results[index].lock() {
                            *slot = Some(result);
                        }
                    }
                });
            }
        });
        results
            .into_iter()
            .map(|slot| {
                slot.into_inner().ok().flatten().unwrap_or_else(|| {
                    Err(OrchError::Internal("VM teardown did not finish".into()))
                })
            })
            .collect()
    }

    fn teardown_vm(&self, id: Uuid, vm: &RunningVm) -> Result<(), OrchError> {
        let mut failures = Vec::new();
        let mut timer = PhaseTimer::start();
        // The VMM RPC loop is synchronous: while guest exec runs it cannot
        // answer Stop, even after its client socket closes. DELETE has already
        // fenced exec and awaited the host worker; kill/reap directly here.
        if !vm.execution_cancelled_for_delete() && !vm.process.death_confirmed() {
            graceful_stop_vmm(&vm.socket_path);
        }
        timer.mark("stop");
        let process_exited = match vm.process.kill_wait() {
            Ok(()) => true,
            Err(error) => {
                failures.push(error.to_string());
                false
            }
        };
        timer.mark("exit");
        if process_exited {
            let observation = vm
                .process
                .stopped_at
                .lock()
                .map_err(|_| OrchError::Internal("process death boundary poisoned".into()))?
                .expect("successful kill_wait records process death");
            if let Err(error) = self.record_runtime_stopped_at(id, observation) {
                failures.push(error.to_string());
            }
        }
        if let Err(error) = remove_file_if_present(&vm.socket_path) {
            failures.push(format!("remove VMM socket: {error}"));
        }
        // The golden registry owns a golden source VM's overlay: warm restores
        // seed every clone from it, so tearing down that VM must not delete it.
        match self.owns_golden_artifact(Path::new(&self.overlay_path_for(id))) {
            Ok(true) => {}
            Ok(false) => {
                if let Err(error) = remove_file_if_present(Path::new(&self.overlay_path_for(id))) {
                    failures.push(format!("remove VMM overlay: {error}"));
                }
            }
            Err(error) => failures.push(error.to_string()),
        }
        // The exact child can only be empty after the process is confirmed
        // dead. Removing only this UUID-derived child preserves the
        // operator-owned parent cgroup.
        if process_exited {
            if let Some(path) = self.exact_vm_cgroup_path(id) {
                if let Err(error) = remove_cgroup_dir_after_exit(&path) {
                    failures.push(format!(
                        "remove exact VM cgroup {}: {error}",
                        path.display()
                    ));
                }
            }
            if let Err(error) = self.release_jail(id) {
                failures.push(format!("remove VM jail: {error}"));
            }
        }
        timer.mark("files");
        if let (Some(p), Some(a)) = (&self.net, &vm.net) {
            match self.defer_network_teardown(id, a.clone()) {
                Ok(Some(allocation)) => {
                    if let Err(error) = p.teardown_or_defer(&allocation) {
                        failures.push(format!("teardown network allocation: {error}"));
                    }
                }
                Ok(None) => {}
                Err(error) => failures.push(format!("defer network teardown: {error}")),
            }
        }
        timer.mark("network");
        timer.log("teardown", id);
        if failures.is_empty() {
            self.release_artifact_owner(id)?;
            Ok(())
        } else {
            Err(OrchError::Internal(failures.join("; ")))
        }
    }

    fn defer_network_teardown(
        &self,
        id: Uuid,
        allocation: NetAlloc,
    ) -> Result<Option<NetAlloc>, OrchError> {
        let mut leases = self
            .network_leases
            .lock()
            .map_err(|_| OrchError::Internal("supervisor network lease lock poisoned".into()))?;
        let Some(lease) = leases.get_mut(&id) else {
            return Ok(Some(allocation));
        };
        let teardown = lease.defer_teardown(allocation);
        if lease.active == 0 && !lease.teardown_in_progress() {
            leases.remove(&id);
        }
        Ok(teardown)
    }

    fn release_network_lease(&self, id: Uuid) {
        let teardown = {
            let Ok(mut leases) = self.network_leases.lock() else {
                tracing::error!(%id, "network lease lock poisoned while releasing lease");
                return;
            };
            let Some(lease) = leases.get_mut(&id) else {
                return;
            };
            let teardown = lease.release();
            if lease.active == 0 && !lease.teardown_in_progress() {
                leases.remove(&id);
            }
            teardown
        };
        if let Some(allocation) = teardown {
            if let Some(provisioner) = &self.net {
                if let Err(error) = provisioner.teardown_or_defer(&allocation) {
                    tracing::error!(%id, %error, "failed deferred network teardown");
                    return;
                }
            }
            self.complete_network_teardown(id);
        }
    }

    fn complete_network_teardown(&self, id: Uuid) {
        let Ok(mut leases) = self.network_leases.lock() else {
            return;
        };
        let Some(lease) = leases.get_mut(&id) else {
            return;
        };
        lease.complete_teardown();
        if lease.active == 0 {
            leases.remove(&id);
        }
    }
}

fn boot_can_publish(control: &BootControl, shutting_down: bool) -> bool {
    !shutting_down && !control.is_cancelled()
}

fn sync_directory(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

fn remove_file_if_present(path: &Path) -> Result<(), std::io::Error> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn jail_guest_path(jail_root: &Path, host_path: &Path) -> Result<String, OrchError> {
    let relative = host_path.strip_prefix(jail_root).map_err(|_| {
        OrchError::Internal(format!(
            "jail asset {} escaped VM jail root {}",
            host_path.display(),
            jail_root.display()
        ))
    })?;
    Ok(Path::new("/").join(relative).to_string_lossy().into_owned())
}

fn prepare_jail_layout(lease: &JailLease) -> Result<(), OrchError> {
    for (relative, mode) in [
        ("run", 0o700),
        ("assets", 0o700),
        ("tmp", 0o700),
        ("dev", 0o500),
        ("dev/net", 0o500),
    ] {
        let path = lease.root.join(relative);
        std::fs::create_dir(&path).map_err(|error| {
            OrchError::Internal(format!(
                "create VM jail directory {}: {error}",
                path.display()
            ))
        })?;
        set_jail_owner_mode(&path, lease.uid, lease.gid, mode)?;
    }
    // KVM is deliberately not present in the jail. The privileged launcher
    // passes a verified, already-open descriptor to the confined VMM instead.
    stage_jail_device(
        Path::new("/dev/net/tun"),
        &lease.root.join("dev/net/tun"),
        lease,
    )?;
    Ok(())
}

fn stage_jail_vmm(
    configured: &Path,
    root: &Path,
    assets: &crate::jail_assets::JailAssets,
) -> Result<File, OrchError> {
    let source = configured_vmm_path(configured)
        .map_err(|e| OrchError::Internal(format!("resolve VMM executable: {e}")))?;
    let digest = |path: &Path| {
        crate::image::sha256_regular_file(path).map_err(|e| {
            OrchError::Internal(format!("hash VMM executable {}: {e}", path.display()))
        })
    };
    let stat = |path: &Path| {
        std::fs::symlink_metadata(path).map_err(|e| {
            OrchError::Internal(format!("stat VMM executable {}: {e}", path.display()))
        })
    };
    // A link such as /usr/local/bin/vmm -> a versioned release is staged from
    // its target when root (or taritd's user) owns the link and the target and
    // no one else can write the target.
    let link = stat(&source)?;
    let source = if link.file_type().is_symlink() {
        let trusted = |uid: u32| uid == 0 || uid == unsafe { libc::geteuid() };
        let target = std::fs::canonicalize(&source).map_err(|e| {
            OrchError::Internal(format!("resolve VMM link {}: {e}", source.display()))
        })?;
        let meta = stat(&target)?;
        if !trusted(link.uid()) || !trusted(meta.uid()) || meta.mode() & 0o022 != 0 {
            return Err(OrchError::Internal(format!(
                "configured VMM link {} and its target must be owned by root and not writable by others",
                source.display()
            )));
        }
        target
    } else {
        source
    };
    if std::fs::symlink_metadata(&source)
        .map_err(|e| OrchError::Internal(format!("stat VMM executable {}: {e}", source.display())))?
        .mode()
        & 0o111
        == 0
    {
        return Err(OrchError::Internal(format!(
            "configured VMM {} is not executable",
            source.display()
        )));
    }
    let destination = root.join(JAIL_VMM_BINARY);
    // The jail identity must never be able to modify the image executed before privilege drop.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let shared = assets
        .open_copy(&source, |from, to, length| {
            copy_artifact_data(from, to, length).map_err(JailLinkError::from)
        })
        .map_err(|error| error.describe(&source))?;
    // Only taritd can write the shared copy, which was read while its source
    // did not change. A copy of a VMM installed a moment ago is checked.
    let expected = match shared {
        Some(shared) => {
            write_jail_asset(&shared, &source, &destination, euid, egid, &|| Ok(()))?;
            None
        }
        None => {
            let expected = digest(&source)?;
            copy_jail_asset(&source, &destination, euid, egid, &|| Ok(()))?;
            Some(expected)
        }
    };
    std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o555))
        .map_err(|e| OrchError::Internal(format!("chmod staged VMM executable: {e}")))?;
    // Verify the copy through descriptors and return its directory. The launch
    // executes `vmm` through this descriptor, so a later change to the path
    // above the jail cannot substitute another file.
    let invalid = |what: &str| OrchError::Internal(format!("staged VMM {what} is not private"));
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root)
        .map_err(|e| OrchError::Internal(format!("open VM jail {}: {e}", root.display())))?;
    let meta = directory
        .metadata()
        .map_err(|e| OrchError::Internal(format!("inspect VM jail: {e}")))?;
    if meta.uid() != euid || meta.mode() & 0o022 != 0 {
        return Err(invalid("directory"));
    }
    let name = std::ffi::CString::new(JAIL_VMM_BINARY).expect("constant has no NUL");
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(OrchError::Internal(format!(
            "open staged VMM executable: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: openat returned a new descriptor owned only here.
    let staged = unsafe { File::from_raw_fd(fd) };
    let meta = staged
        .metadata()
        .map_err(|e| OrchError::Internal(format!("inspect staged VMM executable: {e}")))?;
    if !meta.is_file() || meta.uid() != euid || meta.mode() & 0o022 != 0 || meta.nlink() != 1 {
        return Err(invalid("executable"));
    }
    if let Some(expected) = expected {
        let mut hasher = Sha256::new();
        std::io::copy(&mut &staged, &mut hasher)
            .map_err(|e| OrchError::Internal(format!("hash staged VMM executable: {e}")))?;
        if format!("sha256:{:x}", hasher.finalize()) != expected {
            return Err(OrchError::Internal(
                "staged VMM executable SHA-256 mismatch".into(),
            ));
        }
    }
    Ok(directory)
}

/// Program path that executes the staged `vmm` through its verified jail
/// directory descriptor. Path resolution happens at exec in the child, which
/// shares the parent's descriptors; the name keeps the process name `vmm`.
fn staged_vmm_program(directory: &File) -> PathBuf {
    PathBuf::from(format!(
        "/proc/self/fd/{}/{JAIL_VMM_BINARY}",
        directory.as_raw_fd()
    ))
}

/// Why a file could not be shared with a jail: refused by taritd, such as for
/// lack of disk space, or by the system.
enum JailLinkError {
    Refused(OrchError),
    Io(std::io::Error),
}

impl From<OrchError> for JailLinkError {
    fn from(error: OrchError) -> Self {
        Self::Refused(error)
    }
}

impl From<std::io::Error> for JailLinkError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl JailLinkError {
    fn describe(self, source: &Path) -> OrchError {
        match self {
            Self::Refused(error) => error,
            Self::Io(error) => OrchError::Internal(format!(
                "share jail asset source {}: {error}",
                source.display()
            )),
        }
    }
}

/// Copy a file into a jail. A jail does not outlive a crash of the host, so
/// nothing waits for the copy to reach the disk.
fn copy_jail_asset(
    source_path: &Path,
    destination_path: &Path,
    uid: u32,
    gid: u32,
    check: &dyn Fn() -> std::io::Result<()>,
) -> Result<(), OrchError> {
    let mut source_options = OpenOptions::new();
    source_options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let source = source_options.open(source_path).map_err(|error| {
        OrchError::Internal(format!(
            "open jail asset source {}: {error}",
            source_path.display()
        ))
    })?;
    write_jail_asset(&source, source_path, destination_path, uid, gid, check)
}

/// Write the contents of `source`, which was opened for `source_path`, to a new
/// file in a jail.
fn write_jail_asset(
    source: &File,
    source_path: &Path,
    destination_path: &Path,
    uid: u32,
    gid: u32,
    check: &dyn Fn() -> std::io::Result<()>,
) -> Result<(), OrchError> {
    let metadata = source.metadata().map_err(|error| {
        OrchError::Internal(format!(
            "inspect jail asset source {}: {error}",
            source_path.display()
        ))
    })?;
    if !metadata.file_type().is_file() {
        return Err(OrchError::BadRequest(format!(
            "jail asset {} must be a regular file",
            source_path.display()
        )));
    }
    let destination = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(destination_path)
        .map_err(|error| {
            OrchError::Internal(format!(
                "create jail asset {}: {error}",
                destination_path.display()
            ))
        })?;
    if let Err(error) = copy_artifact_data_checked(source, &destination, metadata.len(), check) {
        let _ = std::fs::remove_file(destination_path);
        return Err(OrchError::Internal(format!(
            "copy jail asset {} to {}: {error}",
            source_path.display(),
            destination_path.display()
        )));
    }
    set_jail_owner_mode(destination_path, uid, gid, 0o400)?;
    Ok(())
}

fn set_jail_owner_mode(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<(), OrchError> {
    let path_c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| OrchError::Internal(format!("jail path contains NUL: {}", path.display())))?;
    if unsafe { libc::chown(path_c.as_ptr(), uid, gid) } != 0 {
        return Err(OrchError::Internal(format!(
            "chown jail path {} to {uid}:{gid}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|error| {
        OrchError::Internal(format!("chmod jail path {}: {error}", path.display()))
    })
}

#[cfg(target_os = "linux")]
fn stage_jail_device(
    source: &Path,
    destination: &Path,
    lease: &JailLease,
) -> Result<(), OrchError> {
    let metadata = std::fs::metadata(source).map_err(|error| {
        OrchError::Internal(format!(
            "inspect required jail device {}: {error}",
            source.display()
        ))
    })?;
    let file_type = if metadata.file_type().is_char_device() {
        libc::S_IFCHR
    } else if metadata.file_type().is_block_device() {
        libc::S_IFBLK
    } else {
        return Err(OrchError::Internal(format!(
            "required jail device {} is not a device node",
            source.display()
        )));
    };
    let destination_c =
        std::ffi::CString::new(destination.as_os_str().as_bytes()).map_err(|_| {
            OrchError::Internal(format!(
                "jail device path contains NUL: {}",
                destination.display()
            ))
        })?;
    if unsafe {
        libc::mknod(
            destination_c.as_ptr(),
            file_type | 0o600,
            metadata.rdev() as libc::dev_t,
        )
    } != 0
    {
        return Err(OrchError::Internal(format!(
            "create jail device {}: {}",
            destination.display(),
            std::io::Error::last_os_error()
        )));
    }
    set_jail_owner_mode(destination, lease.uid, lease.gid, 0o600)
}

#[cfg(not(target_os = "linux"))]
fn stage_jail_device(
    _source: &Path,
    _destination: &Path,
    _lease: &JailLease,
) -> Result<(), OrchError> {
    Err(OrchError::Internal(
        "VM jail asset staging is supported only on Linux".into(),
    ))
}

/// Copy an orchestrator-owned artifact without following either leaf path.
/// The destination is created exclusively at mode 0600, then both it and its
/// parent directory are synced before the path can be persisted.
#[cfg(test)]
fn copy_private_artifact(
    source_path: &Path,
    destination_path: &Path,
) -> std::io::Result<OwnedArtifact> {
    copy_private_artifact_owned(source_path, destination_path, unsafe { libc::geteuid() })
}

fn capture_private_artifact_owned(
    source_path: &Path,
    expected_uid: u32,
) -> std::io::Result<OwnedArtifact> {
    let artifact = OwnedArtifact::capture(source_path)?;
    let metadata = artifact._file.metadata()?;
    if metadata.uid() != expected_uid || metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "{} must be owned by uid {expected_uid}, mode 0600, with one link",
                source_path.display()
            ),
        ));
    }
    Ok(artifact)
}

fn copy_private_artifact_owned(
    source_path: &Path,
    destination_path: &Path,
    expected_uid: u32,
) -> std::io::Result<OwnedArtifact> {
    let (copy, _) = copy_private_artifact_owned_checked(
        source_path,
        destination_path,
        expected_uid,
        ArtifactDurability::Synced,
        &|| Ok(()),
    )?;
    Ok(copy)
}

/// Whether a copied artifact must survive a host crash once the copy returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArtifactDurability {
    Synced,
    Ephemeral,
}

/// Also returns the identity of the source if the copy is a reflink of it and
/// the source stayed exactly as it was.
fn copy_private_artifact_owned_checked(
    source_path: &Path,
    destination_path: &Path,
    expected_uid: u32,
    durability: ArtifactDurability,
    check: &dyn Fn() -> std::io::Result<()>,
) -> std::io::Result<(OwnedArtifact, Option<FileIdentity>)> {
    check()?;
    let mut source_options = OpenOptions::new();
    source_options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let source = source_options.open(source_path)?;
    let before = source.metadata()?;
    if !before.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", source_path.display()),
        ));
    }
    // Snapshot material is private to the taritd identity. Refuse hard-linked
    // or broadly accessible sources because either permits out-of-band
    // mutation while a bundle is captured.
    if before.uid() != expected_uid || before.nlink() != 1 || before.mode() & 0o077 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "{} must be owned by uid {expected_uid}, mode 0600, with one link",
                source_path.display()
            ),
        ));
    }
    // All block requests are handled synchronously on a vCPU's MMIO exit.
    // Once pause() acknowledges every vCPU, no request remains in flight; this
    // fsync pushes the completed overlay writes before we copy its upper.
    if durability == ArtifactDurability::Synced {
        source.sync_all()?;
    }

    let destination = OwnedArtifact::create_private(destination_path)?;
    let result = (|| {
        let how = copy_artifact_data_checked(&source, &destination._file, before.len(), check)?;
        check()?;
        if durability == ArtifactDurability::Synced {
            destination._file.sync_all()?;
        }

        let after = source.metadata()?;
        let path_metadata = std::fs::symlink_metadata(source_path)?;
        let unchanged = before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.len() == after.len()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && after.dev() == path_metadata.dev()
            && after.ino() == path_metadata.ino();
        if !unchanged {
            return Err(std::io::Error::other(format!(
                "{} changed while it was copied",
                source_path.display()
            )));
        }

        let identity = FileIdentity::of(&before);
        let cloned_from =
            (how == CopiedBy::Reflink && FileIdentity::of(&after) == identity).then_some(identity);

        if durability == ArtifactDurability::Ephemeral {
            return Ok(cloned_from);
        }
        let parent = destination_path.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} has no parent directory", destination_path.display()),
            )
        })?;
        let mut parent_options = OpenOptions::new();
        parent_options
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        parent_options.open(parent)?.sync_all()?;
        Ok(cloned_from)
    })();
    match result {
        Ok(cloned_from) => Ok((destination, cloned_from)),
        Err(error) => {
            let _ = destination.remove();
            Err(error)
        }
    }
}

/// How the bytes of an artifact got into its copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopiedBy {
    /// The kernel gave the copy the blocks of its source, all at once.
    Reflink,
    /// They were read and written.
    Reading,
}

/// Whether files in `dir` can be reflinked (FICLONE). The atomic live snapshot
/// clones the disk upper inside its final stop, so on a filesystem without
/// reflink (ext4, tmpfs) it copies all of guest memory and then fails; callers
/// use this to go straight to the paused snapshot instead. Probed once per
/// filesystem with two scratch files. `None` means the probe itself could not
/// run, and the caller should keep its previous behaviour.
#[cfg(target_os = "linux")]
pub(crate) fn directory_supports_reflink(dir: &Path) -> Option<bool> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;

    type ReflinkCache = std::sync::Mutex<HashMap<u64, bool>>;
    static CACHE: std::sync::OnceLock<ReflinkCache> = std::sync::OnceLock::new();
    let device = std::fs::metadata(dir).ok()?.dev();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(known) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(&device) {
        return Some(*known);
    }

    const FICLONE: libc::Ioctl = 0x4004_9409;
    let probe = |name: &str| dir.join(format!(".reflink-probe-{}-{name}", Uuid::new_v4()));
    let (source_path, clone_path) = (probe("source"), probe("clone"));
    let create = |path: &Path| {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    };
    let result = (|| {
        let source = create(&source_path).ok()?;
        source.write_all_at(&[0u8; 4096], 0).ok()?;
        let clone = create(&clone_path).ok()?;
        // SAFETY: both descriptors are open regular files owned by this
        // function; the kernel does not retain them after the call.
        let rc = unsafe { libc::ioctl(clone.as_raw_fd(), FICLONE, source.as_raw_fd()) };
        if rc == 0 {
            return Some(true);
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::EOPNOTSUPP)
            | Some(libc::ENOTTY)
            | Some(libc::EXDEV)
            | Some(libc::EINVAL) => Some(false),
            _ => None,
        }
    })();
    let _ = std::fs::remove_file(&source_path);
    let _ = std::fs::remove_file(&clone_path);
    if let Some(supported) = result {
        cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(device, supported);
    }
    result
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn directory_supports_reflink(_dir: &Path) -> Option<bool> {
    None
}

fn copy_artifact_data(source: &File, destination: &File, source_len: u64) -> std::io::Result<()> {
    copy_artifact_data_checked(source, destination, source_len, &|| Ok(())).map(|_| ())
}

fn copy_artifact_data_checked(
    source: &File,
    destination: &File,
    source_len: u64,
    check: &dyn Fn() -> std::io::Result<()>,
) -> std::io::Result<CopiedBy> {
    check()?;
    match reflink_file(source, destination) {
        Ok(()) => {
            // Linux before 6.13, and stable releases without that fix, report
            // success for a reflink on XFS that an error, such as a full disk,
            // ended halfway. The copy, a new file, is then shorter.
            let cloned = destination.metadata()?.len();
            if cloned != source_len {
                return Err(std::io::Error::other(format!(
                    "the reflink ended after {cloned} of {source_len} bytes"
                )));
            }
            return Ok(CopiedBy::Reflink);
        }
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::EOPNOTSUPP | libc::ENOTTY | libc::EXDEV | libc::EINVAL)
            ) => {}
        Err(error) => return Err(error),
    }

    copy_artifact_data_fallback_checked(source, destination, source_len, check)?;
    Ok(CopiedBy::Reading)
}

/// FICLONE is the fastest safe path on XFS/btrfs and compatible filesystems:
/// the new inode gets private CoW mappings without copying the sparse upper.
fn reflink_file(source: &File, destination: &File) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(bytes) = TEST_REFLINK_ENDS_AFTER.with(std::cell::Cell::get) {
        let mut begin = vec![0u8; bytes];
        source.read_exact_at(&mut begin, 0)?;
        return destination.write_all_at(&begin, 0);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        // `libc::Ioctl` is c_ulong on glibc and c_int on musl, so spell the constant
        // with that alias to keep the musl release build compiling.
        const FICLONE: libc::Ioctl = 0x4004_9409;
        // SAFETY: both descriptors are open files this function borrows.
        if unsafe { libc::ioctl(destination.as_raw_fd(), FICLONE, source.as_raw_fd()) } == 0 {
            return Ok(());
        }
        Err(std::io::Error::last_os_error())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (source, destination);
        Err(std::io::Error::from_raw_os_error(libc::EOPNOTSUPP))
    }
}

#[cfg(target_os = "linux")]
fn copy_artifact_data_fallback_checked(
    source: &File,
    destination: &File,
    source_len: u64,
    check: &dyn Fn() -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    // Reflink is optional. The fallback copies only allocated extents, keeping
    // a large CoW file sparse instead of reading and allocating its virtual
    // data region. SEEK_DATA/SEEK_HOLE failure is fatal: silently using a dense
    // copy would make snapshot latency scale with virtual disk size.
    // The buffer is small because a pool refill runs many of these at once,
    // and every page taritd holds makes each fork that launches a VMM slower.
    const COPY_CHUNK: usize = 128 * 1024;
    let mut cursor = 0u64;
    let mut buffer = vec![0u8; COPY_CHUNK];
    while cursor < source_len {
        check()?;
        let data = unsafe {
            libc::lseek(
                source.as_raw_fd(),
                i64::try_from(cursor).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "artifact is too large")
                })?,
                libc::SEEK_DATA,
            )
        };
        if data < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            return Err(std::io::Error::new(
                error.kind(),
                format!("SEEK_DATA is required for sparse artifact capture: {error}"),
            ));
        }
        let data = u64::try_from(data).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "negative data extent")
        })?;
        let hole = unsafe { libc::lseek(source.as_raw_fd(), data as i64, libc::SEEK_HOLE) };
        if hole < 0 {
            let error = std::io::Error::last_os_error();
            return Err(std::io::Error::new(
                error.kind(),
                format!("SEEK_HOLE is required for sparse artifact capture: {error}"),
            ));
        }
        let extent_end = u64::try_from(hole)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "negative hole"))?
            .min(source_len);
        if extent_end <= data {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "filesystem returned an invalid sparse extent",
            ));
        }
        let mut offset = data;
        while offset < extent_end {
            check()?;
            let amount = usize::try_from((extent_end - offset).min(COPY_CHUNK as u64))
                .expect("bounded copy length fits usize");
            source.read_exact_at(&mut buffer[..amount], offset)?;
            destination.write_all_at(&buffer[..amount], offset)?;
            offset += amount as u64;
        }
        cursor = extent_end;
    }
    destination.set_len(source_len)
}

#[cfg(not(target_os = "linux"))]
fn copy_artifact_data_fallback_checked(
    source: &File,
    destination: &File,
    source_len: u64,
    check: &dyn Fn() -> std::io::Result<()>,
) -> std::io::Result<()> {
    const COPY_CHUNK: usize = 1024 * 1024;
    let mut buffer = vec![0u8; COPY_CHUNK];
    let mut offset = 0u64;
    while offset < source_len {
        check()?;
        let amount = usize::try_from((source_len - offset).min(COPY_CHUNK as u64))
            .expect("bounded copy length fits usize");
        source.read_exact_at(&mut buffer[..amount], offset)?;
        destination.write_all_at(&buffer[..amount], offset)?;
        offset += amount as u64;
    }
    destination.set_len(source_len)
}

/// Seconds a caller is asked to wait after the VMM reported it was too busy.
const VMM_BUSY_RETRY_AFTER_SECS: u64 = 2;

/// Map a failed VMM call. A refusal that left the VM unchanged (block I/O
/// that did not settle within the pause budget on a loaded host) becomes a
/// retryable overload rather than an internal error.
fn vmm_call_error(operation: &str, error: tarit_vmm_client::VmmError) -> OrchError {
    match error {
        tarit_vmm_client::VmmError::Busy(reason) => {
            tracing::warn!(operation, %reason, "VMM refused a busy request; caller may retry");
            OrchError::Overloaded {
                message: format!("{operation}: the VM's storage is busy, retry later"),
                retry_after_secs: VMM_BUSY_RETRY_AFTER_SECS,
            }
        }
        error @ tarit_vmm_client::VmmError::ReflinkRequired(_) => {
            OrchError::ReflinkRequired(format!("{operation}: {error}"))
        }
        other => OrchError::Vmm(format!("{operation}: {other}")),
    }
}

fn compensate_snapshot_pause(
    client: &VmmClient,
    resume_after: bool,
    primary: OrchError,
) -> OrchError {
    if !resume_after {
        return primary;
    }
    match client.resume() {
        Ok(()) => primary,
        Err(resume) => OrchError::Vmm(format!(
            "{primary}; failed to resume VM after snapshot failure: {resume}"
        )),
    }
}

fn remove_dir_if_present(path: &Path) -> Result<(), std::io::Error> {
    match std::fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn remove_cgroup_dir_after_exit(path: &Path) -> Result<(), std::io::Error> {
    let deadline = Instant::now() + TEARDOWN_STOP_TIMEOUT;
    loop {
        match remove_dir_if_present(path) {
            Ok(()) => return Ok(()),
            Err(error)
                if error.raw_os_error() == Some(libc::EBUSY) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

impl Drop for VmmSupervisor {
    fn drop(&mut self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let running = self.running.lock().map(|vms| vms.len()).unwrap_or_default();
        let warm = self.warm.lock().map(|vms| vms.len()).unwrap_or_default();
        let booting = self.booting.lock().map(|vms| vms.len()).unwrap_or_default();
        if running + warm + booting > 0 {
            tracing::error!(
                running,
                warm,
                booting,
                "supervisor dropped with retained VMs; no teardown retry is safe without durable lifecycle persistence"
            );
        }
    }
}

fn cleanup_golden_artifacts(artifacts: impl IntoIterator<Item = OwnedArtifact>) {
    for artifact in artifacts {
        match artifact.remove() {
            Ok(true) => {
                tracing::info!(path = %artifact.path().display(), "removed golden artifact")
            }
            Ok(false) => {}
            Err(error) => tracing::warn!(
                path = %artifact.path().display(),
                "remove golden artifact failed: {error}"
            ),
        }
    }
}

fn take_matching_artifacts(
    artifacts: &mut Vec<OwnedArtifact>,
    keys: &[(PathBuf, ScratchIdentity)],
) -> Vec<OwnedArtifact> {
    let mut removed = Vec::new();
    let mut retained = Vec::with_capacity(artifacts.len());
    for artifact in artifacts.drain(..) {
        if keys
            .iter()
            .any(|(path, identity)| artifact.matches(path, identity))
        {
            removed.push(artifact);
        } else {
            retained.push(artifact);
        }
    }
    *artifacts = retained;
    removed
}

fn readiness_timeout(check: ReadinessCheck) -> Duration {
    match check {
        ReadinessCheck::Boot => GUEST_READY_TIMEOUT,
        ReadinessCheck::Resume => RESUME_READY_TIMEOUT,
    }
}

fn next_socket_wait_delay(current: Duration) -> Duration {
    current.saturating_mul(2).min(SOCKET_WAIT_MAX)
}

fn readiness_exec_timeout_ms(remaining: Duration) -> u64 {
    let timeout = remaining.min(GUEST_READY_EXEC_TIMEOUT);
    u64::try_from(timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1)
}

fn readiness_request_timeout(remaining: Duration) -> Duration {
    remaining.min(GUEST_READY_EXEC_TIMEOUT)
}

fn readiness_poll_sleep(remaining: Duration) -> Duration {
    remaining.min(GUEST_READY_POLL_INTERVAL)
}

#[derive(Debug)]
enum ReadinessWaitError {
    Cancelled(OrchError),
    Incompatible(String),
    TimedOut(String),
}

fn wait_for_guest_ready<C, F>(
    timeout: Duration,
    mut ensure_active: C,
    mut probe: F,
) -> Result<(), ReadinessWaitError>
where
    C: FnMut() -> Result<(), OrchError>,
    F: FnMut(Duration) -> Result<bool, String>,
{
    let deadline = Instant::now() + timeout;
    let mut last = "guest agent returned no successful readiness response".to_string();

    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        ensure_active().map_err(ReadinessWaitError::Cancelled)?;
        match probe(remaining) {
            Ok(true) => return Ok(()),
            Ok(false) => {
                last = "guest agent readiness probe did not succeed".to_string();
            }
            Err(error) if error.contains("AGENT_TRANSPORT_INCOMPATIBLE:") => {
                return Err(ReadinessWaitError::Incompatible(error));
            }
            Err(error) => last = error,
        }
        ensure_active().map_err(ReadinessWaitError::Cancelled)?;
        let sleep = readiness_poll_sleep(deadline.saturating_duration_since(Instant::now()));
        if !sleep.is_zero() {
            std::thread::sleep(sleep);
        }
    }

    Err(ReadinessWaitError::TimedOut(format!(
        "guest agent never became ready: {last}"
    )))
}

#[cfg(any(target_os = "linux", test))]
fn cgroup_device_number(metadata: &std::fs::Metadata) -> Result<String, OrchError> {
    let raw_device = if metadata.file_type().is_block_device() {
        metadata.rdev()
    } else {
        metadata.dev()
    };
    let device = libc::dev_t::try_from(raw_device)
        .map_err(|_| OrchError::Internal("filesystem device number does not fit dev_t".into()))?;
    let device = format!("{}:{}", libc::major(device), libc::minor(device));
    #[cfg(target_os = "linux")]
    {
        resolve_cgroup_block_device(&device, Path::new("/sys/dev/block"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(device)
    }
}

#[cfg(target_os = "linux")]
fn resolve_cgroup_block_device(device: &str, sys_block: &Path) -> Result<String, OrchError> {
    let sys_device = std::fs::canonicalize(sys_block.join(device)).map_err(|error| {
        OrchError::Internal(format!(
            "resolve filesystem block device {device} for cgroup io.max: {error}"
        ))
    })?;
    if !sys_device.join("partition").exists() {
        return Ok(device.to_string());
    }

    let parent = sys_device.parent().ok_or_else(|| {
        OrchError::Internal(format!(
            "partition block device {device} has no parent device in sysfs"
        ))
    })?;
    let parent_device = std::fs::read_to_string(parent.join("dev"))
        .map_err(|error| {
            OrchError::Internal(format!(
                "read parent block device for partition {device}: {error}"
            ))
        })?
        .trim()
        .to_string();
    let valid = parent_device
        .split_once(':')
        .and_then(|(major, minor)| Some((major.parse::<u32>().ok()?, minor.parse::<u32>().ok()?)))
        .is_some();
    if !valid {
        return Err(OrchError::Internal(format!(
            "invalid parent block device {parent_device:?} for partition {device}"
        )));
    }
    Ok(parent_device)
}

#[cfg(any(target_os = "linux", test))]
fn validate_owned_vm_cgroup(parent: &Path, path: &Path, id: Uuid, pid: u32) -> std::io::Result<()> {
    let expected = parent.join(format!("tarit-{id}"));
    if path != expected {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "derived cgroup {} does not equal expected child {}",
                path.display(),
                expected.display()
            ),
        ));
    }
    #[cfg(not(test))]
    {
        if !parent.is_absolute()
            || !parent.starts_with("/sys/fs/cgroup/")
            || parent == Path::new("/sys/fs/cgroup")
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "configured VM cgroup parent {} is not a dedicated cgroup v2 subtree",
                    parent.display()
                ),
            ));
        }
    }
    let parent_metadata = std::fs::symlink_metadata(parent)?;
    let child_metadata = std::fs::symlink_metadata(path)?;
    let owner = unsafe { libc::geteuid() };
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != owner
        || !child_metadata.is_dir()
        || child_metadata.file_type().is_symlink()
        || child_metadata.uid() != owner
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "cgroup parent {} and child {} must be real directories owned by uid {owner}",
                parent.display(),
                path.display()
            ),
        ));
    }
    let canonical_parent = std::fs::canonicalize(parent)?;
    let canonical_child = std::fs::canonicalize(path)?;
    if canonical_child.parent() != Some(canonical_parent.as_path())
        || canonical_child.file_name() != expected.file_name()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "cgroup child {} escapes configured parent {}",
                path.display(),
                parent.display()
            ),
        ));
    }
    #[cfg(not(test))]
    {
        if canonical_parent != parent {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "configured cgroup parent {} contains a symlink or non-canonical component",
                    parent.display()
                ),
            ));
        }
        let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "cgroup path contains NUL")
        })?;
        if unsafe { libc::statfs(path.as_ptr(), stats.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let stats = unsafe { stats.assume_init() };
        if stats.f_type as libc::c_long != libc::CGROUP2_SUPER_MAGIC as libc::c_long {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "configured VM cgroup path is not on cgroup v2",
            ));
        }
    }

    let procs = path.join("cgroup.procs");
    validate_owned_cgroup_control(&procs)?;
    if !valid_process_id(pid) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid adopted VMM PID {pid}"),
        ));
    }
    let owns_pid =
        parse_cgroup_processes(&std::fs::read_to_string(&procs)?, &procs)?.contains(&pid);
    if !owns_pid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "adopted VMM PID {pid} is not a member of exact cgroup {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(all(not(target_os = "linux"), not(test)))]
fn validate_owned_vm_cgroup(
    _parent: &Path,
    _path: &Path,
    _id: Uuid,
    _pid: u32,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "cgroup v2 is only available on Linux",
    ))
}

#[cfg(any(target_os = "linux", test))]
fn validate_owned_cgroup_control(path: &Path) -> std::io::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "cgroup control {} must be a real file owned by taritd",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn apply_and_verify_cgroup_limits(cgroup: &Path, plan: &CgroupLimitPlan) -> std::io::Result<()> {
    for (key, expected) in plan.entries() {
        if key == "io.max" {
            continue;
        }
        let path = cgroup.join(key);
        validate_owned_cgroup_control(&path).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("validate cgroup control {}: {error}", path.display()),
            )
        })?;
        write_single_file(&path, &expected).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("write cgroup control {}: {error}", path.display()),
            )
        })?;
        let actual = std::fs::read_to_string(&path).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("read cgroup control {}: {error}", path.display()),
            )
        })?;
        if !cgroup_value_matches(key, &expected, &actual) {
            return Err(std::io::Error::other(format!(
                "verification failed for {key}: expected {expected:?}, read {actual:?}"
            )));
        }
    }
    let io_max = cgroup.join("io.max");
    if plan.io_max.is_some() || io_max.exists() {
        validate_owned_cgroup_control(&io_max).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("validate cgroup control {}: {error}", io_max.display()),
            )
        })?;
        apply_and_verify_io_limits(&io_max, plan.io_max.as_deref().unwrap_or(""))?;
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn apply_and_verify_io_limits(path: &Path, expected: &str) -> std::io::Result<()> {
    let current = std::fs::read_to_string(path)?;
    let current_limits = parse_io_limits(&current);
    let expected_limits = parse_io_limits(expected);
    for (device, limits) in &current_limits {
        let resets = limits
            .keys()
            .filter(|key| {
                expected_limits
                    .get(device)
                    .and_then(|expected| expected.get(*key))
                    .is_none()
            })
            .map(|key| format!("{key}=max"))
            .collect::<Vec<_>>();
        if !resets.is_empty() {
            write_single_file(path, &format!("{device} {}", resets.join(" ")))?;
        }
    }
    for command in expected
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        write_single_file(path, command)?;
    }

    let actual = std::fs::read_to_string(path)?;
    if !io_limits_match_exact(expected, &actual) {
        return Err(std::io::Error::other(format!(
            "verification failed for io.max: expected {expected:?}, read {actual:?}"
        )));
    }
    Ok(())
}

#[cfg(all(not(target_os = "linux"), not(test)))]
fn apply_and_verify_cgroup_limits(_cgroup: &Path, _plan: &CgroupLimitPlan) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "cgroup v2 is only available on Linux",
    ))
}

#[cfg(any(target_os = "linux", test))]
fn cgroup_value_matches(key: &str, expected: &str, actual: &str) -> bool {
    if key == "io.max" {
        return io_limits_match_exact(expected, actual);
    }
    if key == "io.weight" {
        return actual
            .split_whitespace()
            .next_back()
            .is_some_and(|value| value == expected.trim());
    }
    expected.split_whitespace().eq(actual.split_whitespace())
}

#[cfg(any(target_os = "linux", test))]
fn io_limits_match_exact(expected: &str, actual: &str) -> bool {
    let expected = parse_io_limits(expected);
    let actual = parse_io_limits(actual);
    let expected_present = expected.iter().all(|(device, limits)| {
        actual.get(device).is_some_and(|actual_limits| {
            limits
                .iter()
                .all(|(limit, value)| actual_limits.get(limit) == Some(value))
        })
    });
    expected_present
        && actual.iter().all(|(device, limits)| {
            limits.iter().all(|(limit, value)| {
                value == "max"
                    || expected
                        .get(device)
                        .and_then(|expected_limits| expected_limits.get(limit))
                        == Some(value)
            })
        })
}

#[cfg(any(target_os = "linux", test))]
fn parse_io_limits(contents: &str) -> HashMap<String, HashMap<String, String>> {
    contents
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let device = fields.next()?.to_string();
            let limits = fields
                .filter_map(|field| {
                    field
                        .split_once('=')
                        .map(|(key, value)| (key.to_string(), value.to_string()))
                })
                .collect::<HashMap<_, _>>();
            Some((device, limits))
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn move_pid_to_configured_refill_cgroup(
    pid: u32,
    cgroup_dir: &Path,
    cpu_weight: u64,
) -> std::io::Result<()> {
    std::fs::create_dir_all(cgroup_dir)?;
    write_single_file(&cgroup_dir.join("cpu.weight"), &cpu_weight.to_string())?;
    write_pid_to_cgroup(cgroup_dir, pid)
}

#[cfg(target_os = "linux")]
fn write_cgroup_cpu_weight(cgroup_dir: &Path, cpu_weight: u64) -> std::io::Result<()> {
    write_single_file(&cgroup_dir.join("cpu.weight"), &cpu_weight.to_string())
}

#[cfg(not(target_os = "linux"))]
fn write_cgroup_cpu_weight(_cgroup_dir: &Path, _cpu_weight: u64) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "cgroup v2 is only available on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
fn move_pid_to_configured_refill_cgroup(
    _pid: u32,
    _cgroup_dir: &Path,
    _cpu_weight: u64,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "cgroup v2 is only available on Linux",
    ))
}

#[cfg(target_os = "linux")]
fn write_pid_to_cgroup(cgroup_dir: &Path, pid: u32) -> std::io::Result<()> {
    write_single_file(&cgroup_dir.join("cgroup.procs"), &pid.to_string())
}

#[cfg(not(target_os = "linux"))]
fn write_pid_to_cgroup(_cgroup_dir: &Path, _pid: u32) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "cgroup v2 is only available on Linux",
    ))
}

#[cfg(any(target_os = "linux", test))]
fn write_single_file(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write as _;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)?;
    let bytes = contents.as_bytes();
    let written = file.write(bytes)?;
    if written == bytes.len() {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            format!("short cgroup write to {}", path.display()),
        ))
    }
}

#[cfg(target_os = "linux")]
fn default_cgroup_path() -> Option<PathBuf> {
    parse_self_cgroup(&std::fs::read_to_string("/proc/self/cgroup").ok()?)
}

#[cfg(not(target_os = "linux"))]
fn default_cgroup_path() -> Option<PathBuf> {
    None
}

#[cfg(target_os = "linux")]
fn parse_self_cgroup(contents: &str) -> Option<PathBuf> {
    let relative = contents
        .lines()
        .find_map(|line| line.strip_prefix("0::"))?
        .trim();
    let root = PathBuf::from("/sys/fs/cgroup");
    if relative == "/" {
        Some(root)
    } else {
        Some(root.join(relative.trim_start_matches('/')))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RestoredGuestNetwork {
    guest_ip: Ipv4Addr,
    gateway: Ipv4Addr,
    prefix: u8,
}

impl TryFrom<&NetAlloc> for RestoredGuestNetwork {
    type Error = OrchError;

    fn try_from(allocation: &NetAlloc) -> Result<Self, Self::Error> {
        let guest_ip = allocation.guest_ip.parse::<Ipv4Addr>().map_err(|error| {
            OrchError::Internal(format!(
                "parse restored guest IPv4 address {:?}: {error}",
                allocation.guest_ip
            ))
        })?;
        let gateway = allocation.host_ip.parse::<Ipv4Addr>().map_err(|error| {
            OrchError::Internal(format!(
                "parse restored guest gateway IPv4 address {:?}: {error}",
                allocation.host_ip
            ))
        })?;
        if allocation.prefix != 30 {
            return Err(OrchError::Internal(format!(
                "restored guest IPv4 prefix {} does not match the allocated /30",
                allocation.prefix
            )));
        }
        if guest_ip == gateway {
            return Err(OrchError::Internal(
                "restored guest IPv4 address equals its gateway".into(),
            ));
        }
        let mask = u32::MAX << (32 - allocation.prefix);
        if u32::from(guest_ip) & mask != u32::from(gateway) & mask {
            return Err(OrchError::Internal(format!(
                "restored guest IPv4 address {guest_ip} and gateway {gateway} are not in the same /{}",
                allocation.prefix
            )));
        }
        Ok(Self {
            guest_ip,
            gateway,
            prefix: allocation.prefix,
        })
    }
}

fn rebind_restored_guest_network(
    socket_path: &Path,
    allocation: &NetAlloc,
    guest_dns: &[String],
) -> Result<(), OrchError> {
    let network = RestoredGuestNetwork::try_from(allocation)?;
    let client = VmmClient::new(socket_path)
        .with_connect_timeout(RESTORE_NETWORK_EXEC_TIMEOUT)
        .with_request_timeout(RESTORE_NETWORK_EXEC_TIMEOUT + EXEC_OP_MARGIN);
    client
        .repair_guest_network(tarit_vmm_client::GuestNetworkRepair {
            addr: network.guest_ip.to_string(),
            prefix: network.prefix,
            gateway: network.gateway.to_string(),
            dns_servers: guest_dns.to_vec(),
        })
        .map_err(|error| OrchError::Vmm(format!("restore guest network rebind: {error}")))?;

    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn restored_guest_connectivity_command(allocation: &NetAlloc) -> Result<Command, OrchError> {
    let network = RestoredGuestNetwork::try_from(allocation)?;
    let mut command = Command::new("ping");
    command
        .args(["-4", "-n", "-c", "1", "-W", "2", "-I"])
        .arg(&allocation.tap)
        .arg(network.guest_ip.to_string());
    Ok(command)
}

#[cfg(target_os = "linux")]
fn verify_restored_guest_connectivity(allocation: &NetAlloc) -> Result<(), OrchError> {
    let network = RestoredGuestNetwork::try_from(allocation)?;
    let output = restored_guest_connectivity_command(allocation)?
        .output()
        .map_err(|error| {
            OrchError::Internal(format!(
                "probe restored guest {} through {}: {error}",
                network.guest_ip, allocation.tap
            ))
        })?;
    if output.status.success() {
        Ok(())
    } else {
        Err(OrchError::Vmm(format!(
            "restored guest {} is unreachable through {}: {}",
            network.guest_ip,
            allocation.tap,
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

#[cfg(not(target_os = "linux"))]
fn verify_restored_guest_connectivity(_allocation: &NetAlloc) -> Result<(), OrchError> {
    Err(OrchError::Internal(
        "restored guest connectivity verification requires Linux".into(),
    ))
}

/// Keep the guest from zeroing the inode tables that mkfs left for later.
///
/// ext4 does that from a kernel thread after a mount. A root disk is a private
/// overlay on an image that never changes, so every VM would do it again, and
/// so would every clone and fork of a VM that was captured before it finished:
/// 10 MiB in 2600 writes for an image of 768 MiB, and a flush that holds up
/// the host's own writes. Nothing needs it: ext4 initializes the tables that
/// it starts to use by itself.
fn skip_inode_table_init(cmdline: &mut String, rootfs: &Path) {
    const ROOT: &str = "root=/dev/vda";
    let kernel_end = cmdline.find(" -- ").unwrap_or(cmdline.len());
    let kernel_args = &cmdline[..kernel_end];
    if kernel_args.contains("rootflags=") || !ext4_defers_inode_tables(rootfs) {
        return;
    }
    let root_end = kernel_args.match_indices(ROOT).find_map(|(start, _)| {
        let end = start + ROOT.len();
        let separate = |c: Option<char>| c.is_none_or(char::is_whitespace);
        (separate(kernel_args[..start].chars().next_back())
            && separate(kernel_args[end..].chars().next()))
        .then_some(end)
    });
    if let Some(end) = root_end {
        cmdline.insert_str(end, " rootflags=noinit_itable");
    }
}

/// Whether a disk holds an ext4 file system of the kind whose inode tables
/// can be left uninitialized, which is what its group checksums are for.
fn ext4_defers_inode_tables(disk: &Path) -> bool {
    const SUPERBLOCK: u64 = 1024;
    const GDT_CSUM: u32 = 0x10;
    const METADATA_CSUM: u32 = 0x400;
    let mut superblock = [0u8; 0x68];
    if !std::fs::File::open(disk)
        .and_then(|file| file.read_exact_at(&mut superblock, SUPERBLOCK))
        .is_ok_and(|()| superblock[0x38..0x3a] == [0x53, 0xef])
    {
        return false;
    }
    let features = u32::from_le_bytes([
        superblock[0x64],
        superblock[0x65],
        superblock[0x66],
        superblock[0x67],
    ]);
    features & (GDT_CSUM | METADATA_CSUM) != 0
}

fn build_vmm_config(
    cfg: &VmSpawnConfig,
    net: Option<&NetAlloc>,
    guest_dns: &[String],
    overlay: Option<String>,
    data_volumes: &[PreparedBlockAttachment],
) -> VmConfig {
    let mut volumes = Vec::new();
    // An image root uses a private overlay. A persistent root instead occupies
    // the first inherited volume slot and has no image path. Never
    // attach a shared base read-write: one unsafe default or request must not let
    // two guests corrupt or observe each other's filesystem writes.
    if let Some(rootfs) = &cfg.rootfs_path {
        volumes.push(VolumeConfig {
            path: rootfs.display().to_string(),
            read_only: false,
            overlay: overlay.clone(),
            inherited_fd: None,
        });
    }
    volumes.extend(runtime_volume_configs(data_volumes));

    // Host isolation always uses a CoW overlay. This independent flag controls
    // whether the guest itself mounts the root filesystem read-only.
    let base_cmdline = if cfg.read_only {
        cfg.cmdline.replace("root=/dev/vda rw", "root=/dev/vda ro")
    } else {
        cfg.cmdline.clone()
    };

    // With per-VM networking, attach a virtio-net device on the provisioned tap
    // and append the kernel `ip=` fragment so the guest configures eth0 at boot.
    // The guest agent writes /etc/resolv.conf from `tarit.dns=` at boot.
    let (nets, cmdline) = match net {
        Some(a) => {
            let mut cmdline = format!("{} {}", base_cmdline.trim(), a.ip_cmdline());
            if !guest_dns.is_empty() {
                cmdline.push_str(&format!(" tarit.dns={}", guest_dns.join(",")));
            }
            (vec![net_config_for_allocation(a)], cmdline)
        }
        None => (vec![], base_cmdline),
    };

    VmConfig {
        kernel: KernelConfig {
            path: cfg.kernel_path.display().to_string(),
            cmdline,
            initramfs: None,
        },
        memory: MemoryConfig {
            size_mib: cfg.memory_mib,
            boot_size_mib: cfg.boot_memory_mib,
        },
        vcpus: VcpuConfig { count: cfg.vcpus },
        volumes,
        net: nets,
    }
}

fn runtime_volume_configs(volumes: &[PreparedBlockAttachment]) -> Vec<VolumeConfig> {
    volumes
        .iter()
        .map(|volume| VolumeConfig {
            path: format!("volume:{}", volume.volume_id),
            read_only: volume.read_only,
            overlay: None,
            inherited_fd: Some(volume.file.as_raw_fd()),
        })
        .collect()
}

/// The saved egress a restore installs once repair is acknowledged, or `None`
/// for the deny-all policy every restore starts in. Forks, snapshot and branch
/// restores and warm clones carry no policy here, so they stay deny-all.
fn egress_after_repair(vm_config: &VmSpawnConfig) -> Option<(&[String], bool)> {
    (!vm_config.egress_allowlist.is_empty() || vm_config.egress_allow_existing).then_some((
        vm_config.egress_allowlist.as_slice(),
        vm_config.egress_allow_existing,
    ))
}

fn net_config_for_allocation(allocation: &NetAlloc) -> NetConfig {
    NetConfig {
        tap: allocation.tap.clone(),
        guest_mac: None,
        guest_ip: Some(allocation.guest_ip.clone()),
        port_forwards: vec![],
    }
}

fn validate_network_startup_mode(
    enable_net: bool,
    preflight_taps: &[String],
) -> Result<(), OrchError> {
    if !enable_net && !preflight_taps.is_empty() {
        return Err(OrchError::Internal(
            "network-disabled startup refused: contained Tarit TAPs require TARIT_ENABLE_NET=1"
                .into(),
        ));
    }
    Ok(())
}

#[allow(dead_code)]
fn path_exists(p: &Path) -> bool {
    p.exists()
}

/// Stand-ins for `vmm serve`.
#[cfg(test)]
pub(crate) mod fake_vmm {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use tarit_proto::CloneRepairPolicy;
    use tarit_vmm_client::{ApiRequest, ApiResponse};

    /// What the agent of one restored guest answers.
    #[derive(Default)]
    pub(crate) struct FakeGuest {
        /// What the VMM reports, as only a VMM that knows the field does.
        pub(crate) clone_id: Option<String>,
        /// The mode with file type, the owner and the contents, by path.
        pub(crate) files: HashMap<String, (u32, u32, Vec<u8>)>,
        /// The answer to this operation is an error with this text, or none.
        pub(crate) fault: Option<(tarit_proto::agent::SessionOp, Option<String>)>,
        /// Sessions left without an answer.
        pub(crate) silent: Vec<std::os::unix::net::UnixStream>,
        /// Its control socket, which is named after the VM.
        pub(crate) socket: PathBuf,
    }

    pub(crate) struct FakeVmms {
        /// Each guest, in the order of the restores.
        pub(crate) guests: Arc<Mutex<Vec<FakeGuest>>>,
        dir: PathBuf,
        stop: Arc<AtomicBool>,
        server: Option<std::thread::JoinHandle<()>>,
        restores: Arc<Mutex<Vec<Option<CloneRepairPolicy>>>>,
    }

    /// Answers a restore as a VMM does whose guest has a post-fork hook that
    /// succeeds, or none that does.
    pub(crate) fn guest(
        hook_succeeds: bool,
    ) -> impl Fn(Option<CloneRepairPolicy>) -> ApiResponse + Send + 'static {
        move |repair| match repair {
            Some(CloneRepairPolicy::RequireHook) if !hook_succeeds => ApiResponse::Err {
                msg: "guest clone repair failed with status 1 at stage userspace".into(),
                code: None,
            },
            Some(policy) => ApiResponse::CloneRepaired {
                policy,
                clone_id: None,
            },
            None => ApiResponse::Restored,
        }
    }

    impl FakeVmms {
        /// Point `config` at the stand-ins and serve their sockets. `restore`
        /// answers a restore that asks for this repair.
        pub(crate) fn start(
            config: &mut Config,
            restore: impl Fn(Option<CloneRepairPolicy>) -> ApiResponse + Send + 'static,
        ) -> Self {
            let dir = PathBuf::from(format!("target/fake-vmm-{}", Uuid::new_v4().simple()));
            let sockets = dir.join("s");
            std::fs::create_dir_all(&sockets).unwrap();
            config.vmm_bin = std::env::current_dir().unwrap().join(&dir).join("vmm");
            config.socket_dir = sockets.clone();
            // The process says it runs, and the thread below then binds the
            // socket it was given: `vmm serve --socket PATH`.
            // A child writes the script: a descriptor open for writing here could
            // leak into another test's fork, and the script would be "busy".
            let written = Command::new("sh")
                .args([
                    "-c",
                    "printf '%s\\n' \"$2\" > \"$1\" && chmod 755 \"$1\"",
                    "sh",
                ])
                .arg(&config.vmm_bin)
                .arg("#!/bin/sh\n: > \"$3.started\"\nexec sleep 60")
                .status()
                .unwrap();
            assert!(written.success());
            let stop = Arc::new(AtomicBool::new(false));
            let restores = Arc::new(Mutex::new(Vec::new()));
            let (stopped, seen) = (Arc::clone(&stop), Arc::clone(&restores));
            let guests = Arc::new(Mutex::new(Vec::new()));
            let guest_files = Arc::clone(&guests);
            let server = std::thread::spawn(move || {
                let mut listeners = Vec::new();
                while !stopped.load(Ordering::Acquire) {
                    for entry in std::fs::read_dir(&sockets).unwrap().flatten() {
                        let started = entry.path();
                        if started.extension().is_some_and(|end| end == "started") {
                            let binding = started.with_extension("new");
                            let listener = UnixListener::bind(&binding).unwrap();
                            listener.set_nonblocking(true).unwrap();
                            listeners.push((listener, None));
                            std::fs::rename(&binding, started.with_extension("")).unwrap();
                            std::fs::remove_file(&started).unwrap();
                        }
                    }
                    for (listener, guest) in &mut listeners {
                        while let Ok((stream, _)) = listener.accept() {
                            stream.set_nonblocking(false).unwrap();
                            // A client that gave up is not this test's concern.
                            let _ = answer(stream, &restore, &seen, guest, &guest_files);
                        }
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            });
            Self {
                guests,
                dir,
                stop,
                server: Some(server),
                restores,
            }
        }

        /// The repair each restore asked for, in order.
        pub(crate) fn restores(&self) -> Vec<Option<CloneRepairPolicy>> {
            self.restores.lock().unwrap().clone()
        }
    }

    impl Drop for FakeVmms {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = self.server.take().unwrap().join();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn answer(
        mut stream: std::os::unix::net::UnixStream,
        restore: &dyn Fn(Option<CloneRepairPolicy>) -> ApiResponse,
        restores: &Mutex<Vec<Option<CloneRepairPolicy>>>,
        guest: &mut Option<usize>,
        guests: &Mutex<Vec<FakeGuest>>,
    ) -> std::io::Result<()> {
        let mut length = [0_u8; 4];
        stream.read_exact(&mut length)?;
        let mut body = vec![0; u32::from_be_bytes(length) as usize];
        stream.read_exact(&mut body)?;
        let response = match serde_json::from_slice(&body)? {
            ApiRequest::Restore { repair, .. } => {
                let mut restores = restores.lock().unwrap();
                let mut answer = restore(repair);
                if let Some(guest) = guests.lock().unwrap().get_mut(restores.len()) {
                    let address = stream.local_addr()?;
                    guest.socket = address.as_pathname().unwrap().into();
                    if let ApiResponse::CloneRepaired { clone_id, .. } = &mut answer {
                        clone_id.clone_from(&guest.clone_id);
                    }
                }
                *guest = Some(restores.len());
                restores.push(repair);
                answer
            }
            ApiRequest::AttachAgent => {
                let mut guests = guests.lock().unwrap();
                return file_session(stream, &mut guests[guest.unwrap()]);
            }
            ApiRequest::Exec { .. } => ApiResponse::Exec {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                duration_ms: 0,
            },
            _ => ApiResponse::Ok,
        };
        let response = serde_json::to_vec(&response)?;
        stream.write_all(&(response.len() as u32).to_be_bytes())?;
        stream.write_all(&response)
    }

    /// One file operation with the agent of `guest`.
    fn file_session(
        mut stream: std::os::unix::net::UnixStream,
        guest: &mut FakeGuest,
    ) -> std::io::Result<()> {
        use tarit_proto::agent::{
            decode_u64, read_session_frame, write_session_frame, SessionError, SessionOp,
            FIELD_LENGTH, FIELD_PATH, FRAME_ERROR, FRAME_OK, FRAME_OUT,
        };
        let (_, open) = read_session_frame(&mut stream)?;
        // An operation, then its fields: a tag, a length and the value.
        let (op, mut rest) = open.split_first().unwrap();
        let mut fields = HashMap::new();
        while let [tag, a, b, c, d, more @ ..] = rest {
            let (value, after) = more.split_at(u32::from_be_bytes([*a, *b, *c, *d]) as usize);
            fields.insert(*tag, value);
            rest = after;
        }
        let path = std::str::from_utf8(fields[&FIELD_PATH]).unwrap();
        match &guest.fault {
            Some((failing, Some(text))) if *failing as u8 == *op => {
                let error = SessionError::encode(5, text);
                return write_session_frame(&mut stream, FRAME_ERROR, &error);
            }
            Some((failing, None)) if *failing as u8 == *op => {
                guest.silent.push(stream);
                return Ok(());
            }
            _ => {}
        }
        let Some((mode, uid, contents)) = guest.files.get(path).cloned() else {
            let error = SessionError::encode(2, "No such file or directory");
            return write_session_frame(&mut stream, FRAME_ERROR, &error);
        };
        let out = if *op == SessionOp::Stat as u8 {
            let regular = mode & 0o170_000 == 0o100_000;
            let mut record = vec![if regular { b'f' } else { b'l' }];
            record.extend(mode.to_be_bytes());
            record.extend(uid.to_be_bytes());
            record.extend([0; 4 + 8 + 8 + 2]);
            record
        } else if *op == SessionOp::ReadFile as u8 {
            let limit = decode_u64(fields[&FIELD_LENGTH]).unwrap();
            assert_eq!(limit, 4097, "one byte more than allowed");
            contents.into_iter().take(limit as usize).collect()
        } else {
            assert_eq!(*op, SessionOp::Remove as u8);
            guest.files.remove(path);
            Vec::new()
        };
        write_session_frame(&mut stream, FRAME_OUT, &out)?;
        write_session_frame(&mut stream, FRAME_OK, &0_u64.to_be_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ApiKeyRegistry, ApiRole, AutoscaleConfig, Config, WarmPoolConfig};
    use std::io::{Read, Write};
    use std::sync::mpsc;
    use std::thread;
    use tarit_volume::BlockVolumeProvider;

    #[test]
    fn reflink_classification_survives_supervisor_mapping_without_matching_text() {
        let error = vmm_call_error(
            "atomic live snapshot",
            tarit_vmm_client::VmmError::ReflinkRequired("new wording".into()),
        );
        assert!(matches!(error, OrchError::ReflinkRequired(_)));
        assert_eq!(error.http_status(), 500);
        assert_eq!(
            error.to_string(),
            "vmm error: atomic live snapshot: vmm: new wording"
        );
    }

    #[test]
    fn incompatible_guest_transport_is_not_retried_until_boot_timeout() {
        let mut probes = 0;
        let result = wait_for_guest_ready(
            Duration::from_secs(60),
            || Ok(()),
            |_| {
                probes += 1;
                Err("AGENT_TRANSPORT_INCOMPATIBLE: rebuild guest agent".into())
            },
        );
        assert!(matches!(result, Err(ReadinessWaitError::Incompatible(_))));
        assert_eq!(probes, 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_busy_vmm_becomes_a_retryable_overload_not_an_internal_error() {
        let busy = vmm_call_error(
            "pause for snapshot",
            tarit_vmm_client::VmmError::Busy("block I/O worker quiescence timed out".into()),
        );
        assert_eq!(busy.http_status(), 429);
        assert_eq!(busy.retry_after_secs(), Some(VMM_BUSY_RETRY_AFTER_SECS));
        assert!(!busy.to_string().contains("quiescence"), "{busy}");

        let failed = vmm_call_error(
            "pause for snapshot",
            tarit_vmm_client::VmmError::Api("vsock worker quiescence timed out".into()),
        );
        assert_eq!(failed.http_status(), 500);
    }

    #[test]
    fn vmms_leave_taritds_process_group_only_when_they_outlive_it() {
        let own_group = unsafe { libc::getpgrp() };
        for outlives_taritd in [true, false] {
            let mut child = vmm_command(Path::new("/bin/sleep"), false, outlives_taritd)
                .arg("5")
                .spawn()
                .unwrap();
            let pid = child.id() as libc::pid_t;
            let group = unsafe { libc::getpgid(pid) };
            child.kill().unwrap();
            child.wait().unwrap();
            if outlives_taritd {
                assert_eq!(group, pid, "a VMM that outlives taritd leads its own group");
            } else {
                assert_eq!(group, own_group, "a reaped VMM stays in taritd's group");
            }
        }
    }

    #[test]
    fn vmm_child_environment_is_allowlisted() {
        const SECRET: &str = "TARIT_TEST_SENTINEL_SECRET";
        if std::env::var_os(SECRET).is_none() {
            // Isolate the simulated daemon environment from parallel tests.
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "supervisor::tests::vmm_child_environment_is_allowlisted",
                ])
                .env_clear()
                .env(SECRET, "sentinel")
                .env("RUST_LOG", "warn")
                .env("TMPDIR", "/daemon/tmp")
                .env("VMM_KVM_FD", "999")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        for (jailed, tmp) in [(true, "/tmp"), (false, "/daemon/tmp")] {
            let output = vmm_command(Path::new("/usr/bin/env"), jailed, false)
                .output()
                .unwrap();
            assert!(output.status.success());
            let env = std::str::from_utf8(&output.stdout)
                .unwrap()
                .lines()
                .collect::<Vec<_>>();
            assert!(env.contains(&"RUST_LOG=warn"));
            assert!(env.contains(&format!("TMPDIR={tmp}").as_str()));
            assert_eq!(env.len(), 2, "unexpected environment names in VMM child");
        }
    }

    #[test]
    fn staged_vmm_has_verified_contents_and_a_private_inode() {
        let root = std::env::temp_dir().join(format!("vmm-copy-{}", Uuid::new_v4()));
        let a = root.join("a");
        let b = root.join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        for jail in [&a, &b] {
            std::fs::set_permissions(jail, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let source = root.join("configured");
        std::fs::write(&source, b"configured VMM").unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o755)).unwrap();
        let assets = crate::jail_assets::JailAssets::open(&root).unwrap();
        let mut inodes = HashSet::from([std::fs::metadata(&source).unwrap().ino()]);
        for jail in [&a, &b] {
            stage_jail_vmm(&source, jail, &assets).unwrap();
            let staged = jail.join(JAIL_VMM_BINARY);
            let meta = std::fs::metadata(&staged).unwrap();
            assert!(inodes.insert(meta.ino()));
            assert_eq!(meta.mode() & 0o777, 0o555);
            assert_eq!(std::fs::read(&staged).unwrap(), b"configured VMM");
            assert_eq!(
                ExpectedExecutable::for_runtime(&source, Some(jail))
                    .unwrap()
                    .inode,
                meta.ino()
            );
            assert!(stage_jail_vmm(&source, jail, &assets).is_err());
        }
        // An installed link to a release is staged from its target.
        let link = root.join("symlink");
        std::os::unix::fs::symlink(&source, &link).unwrap();
        let c = root.join("c");
        std::fs::create_dir(&c).unwrap();
        std::fs::set_permissions(&c, std::fs::Permissions::from_mode(0o755)).unwrap();
        stage_jail_vmm(&link, &c, &assets).unwrap();
        assert_eq!(
            std::fs::read(c.join(JAIL_VMM_BINARY)).unwrap(),
            b"configured VMM"
        );
        // A link whose target others can write is refused.
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(stage_jail_vmm(&link, &root, &assets).is_err());
        assert!(!root.join(JAIL_VMM_BINARY).exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn jails_get_their_own_vmm_from_one_checked_copy_of_each_version() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/vmm-shared-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let assets = crate::jail_assets::JailAssets::open(&root).unwrap();
        let source = root.join("configured");
        let install = |contents: &[u8]| {
            std::fs::write(&source, contents).unwrap();
            std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o755)).unwrap();
            let identity = || crate::image::FileIdentity::of(&std::fs::metadata(&source).unwrap());
            while !identity().settled() {
                thread::sleep(Duration::from_millis(50));
            }
        };
        let mut inodes = HashSet::new();
        let mut stage = |name: &str, contents: &[u8]| {
            let jail = root.join(name);
            std::fs::create_dir(&jail).unwrap();
            std::fs::set_permissions(&jail, std::fs::Permissions::from_mode(0o755)).unwrap();
            stage_jail_vmm(&source, &jail, &assets).unwrap();
            // What an older taritd requires of a VMM that it takes over.
            let staged = ExpectedExecutable::for_runtime(&source, Some(&jail)).unwrap();
            assert!(staged.staged && inodes.insert(staged.inode));
            let path = jail.join(JAIL_VMM_BINARY);
            assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o7777, 0o555);
            assert_eq!(std::fs::read(&path).unwrap(), contents);
        };
        let shared = || {
            std::fs::read_dir(root.join(".tarit-shared"))
                .unwrap()
                .count()
        };
        install(b"version 1");
        stage("a", b"version 1");
        stage("b", b"version 1");
        assert_eq!(shared(), 1);
        install(b"version 2");
        stage("c", b"version 2");
        assert_eq!(shared(), 2);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_memory_copy_of_a_jail_is_private_and_ends_with_its_boot() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/jail-memory-{}", Uuid::new_v4()));
        std::fs::create_dir_all(root.join("jail/assets")).unwrap();
        let image = root.join("snapshot.ram");
        std::fs::write(&image, vec![5u8; 512 * 1024]).unwrap();
        std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o600)).unwrap();
        let supervisor = test_supervisor();
        // SAFETY: neither call has preconditions.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let jail = JailLease {
            root: root.join("jail"),
            uid,
            gid,
        };
        let copy = jail.root.join(JAIL_RESTORE_PATH.trim_start_matches('/'));
        let boot = Arc::new(BootControl::new(SpawnPurpose::Refill));
        supervisor
            .seed_jail_memory(&jail, &image, Arc::clone(&boot))
            .unwrap()
            .finish()
            .unwrap();
        let metadata = std::fs::metadata(&copy).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o400);
        assert_ne!(metadata.ino(), std::fs::metadata(&image).unwrap().ino());
        assert_eq!(std::fs::read(&copy).unwrap(), vec![5u8; 512 * 1024]);

        std::fs::remove_file(&copy).unwrap();
        boot.request_cancellation();
        let error = supervisor
            .seed_jail_memory(&jail, &image, boot)
            .unwrap()
            .finish()
            .unwrap_err();
        assert!(error.to_string().contains("cancelled"), "{error}");
        assert!(!copy.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn staged_vmm_executes_through_its_verified_directory() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/vmm-exec-{}", Uuid::new_v4()));
        let jail = root.join("jail");
        std::fs::create_dir_all(&jail).unwrap();
        std::fs::set_permissions(&jail, std::fs::Permissions::from_mode(0o755)).unwrap();
        let shell = std::fs::canonicalize(configured_vmm_path(Path::new("sh")).unwrap()).unwrap();
        let assets = crate::jail_assets::JailAssets::open(&root).unwrap();
        let directory = stage_jail_vmm(&shell, &jail, &assets).unwrap();
        // Another file at the jail path after verification must not be run.
        std::fs::rename(&jail, root.join("moved")).unwrap();
        std::fs::create_dir(&jail).unwrap();
        let other = jail.join(JAIL_VMM_BINARY);
        std::fs::write(&other, b"#!/bin/sh\nexit 9\n").unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o755)).unwrap();
        let status = Command::new(staged_vmm_program(&directory))
            .arg0("sh")
            .args(["-c", "exit 7"])
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(7));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn close_range_probe_changes_no_descriptor() {
        let file = File::open("/dev/null").unwrap();
        let fd = file.as_raw_fd();
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
        // Hosts running these tests are 5.11+, as the descriptor sweep requires.
        close_range_cloexec_supported().unwrap();
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_allowlisted_descriptors_survive_vmm_exec() {
        let allowed = File::open("/dev/null").unwrap();
        let unexpected = File::open("/dev/null").unwrap();
        let keep = allowed.as_raw_fd();
        let deny = unexpected.as_raw_fd();
        let mut command = Command::new("/bin/sh");
        command.arg("-c").arg(format!(
            "test -e /proc/self/fd/{keep} && test ! -e /proc/self/fd/{deny}"
        ));
        // Simulate an accidental inheritable fd without exposing it to parallel tests.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(deny, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        inherit_vmm_fds(&mut command, vec![keep]);
        assert!(command.status().unwrap().success());
        assert_ne!(
            unsafe { libc::fcntl(keep, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verify_live_vmm_accepts_process_owning_the_socket() {
        let socket = std::env::temp_dir().join(format!("tarit-adopt-{}.sock", Uuid::new_v4()));
        let allowed_uids = HashSet::from([unsafe { libc::geteuid() }]);
        // A shell that stays alive and carries the socket path in its argv, the
        // way taritd launches `vmm serve --socket <path>`. `read` is a builtin,
        // so the shell does not exec-optimize into another program (which would
        // drop the socket from argv), and it blocks on the piped stdin we keep
        // open, so the process stays alive until we kill it.
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("read _line")
            .arg("tarit-vmm")
            .arg(&socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn stand-in VMM");
        // /proc/<pid>/cmdline can read empty for a brief window right after exec
        // under parallel-test load, so retry until the argv is published.
        let mut result = None;
        for _ in 0..200 {
            result = Some(verify_live_vmm(
                child.id(),
                &socket,
                None,
                Path::new("sh"),
                &allowed_uids,
            ));
            if result.as_ref().is_some_and(Result::is_ok) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
        let result = result.expect("verification must be attempted");
        assert!(
            result.is_ok(),
            "owner process must be adoptable: {result:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verify_live_vmm_rejects_pid_that_does_not_own_the_socket() {
        let socket = std::env::temp_dir().join(format!("tarit-adopt-{}.sock", Uuid::new_v4()));
        let allowed_uids = HashSet::from([unsafe { libc::geteuid() }]);
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn unrelated process");
        // Until the child execs it is still a copy of this test binary, which
        // fails the check for a different reason on a loaded host.
        let exe = PathBuf::from(format!("/proc/{}/exe", child.id()));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !std::fs::read_link(&exe).is_ok_and(|path| path.ends_with("sleep"))
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        let result = verify_live_vmm(child.id(), &socket, None, Path::new("sleep"), &allowed_uids);
        let _ = child.kill();
        let _ = child.wait();
        let error = result.expect_err("a reused PID must not be adopted");
        assert!(
            error.to_string().contains("does not own"),
            "unexpected error: {error}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verify_live_vmm_rejects_unexpected_executable() {
        let socket = std::env::temp_dir().join(format!("tarit-adopt-{}.sock", Uuid::new_v4()));
        let allowed_uids = HashSet::from([unsafe { libc::geteuid() }]);
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("read _line")
            .arg("tarit-vmm")
            .arg(&socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn executable-mismatch stand-in");

        let error = verify_live_vmm(child.id(), &socket, None, Path::new("sleep"), &allowed_uids)
            .expect_err("a different executable must never be adopted");

        let _ = child.kill();
        let _ = child.wait();
        assert!(
            error
                .to_string()
                .contains("is not running configured executable"),
            "unexpected error: {error}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verify_live_vmm_rejects_dead_pid() {
        let mut child = Command::new("true")
            .spawn()
            .expect("spawn short-lived process");
        let pid = child.id();
        child.wait().expect("reap short-lived process");
        let socket = std::env::temp_dir().join("tarit-adopt-dead.sock");
        let allowed_uids = HashSet::from([unsafe { libc::geteuid() }]);
        let error = verify_live_vmm(pid, &socket, None, Path::new("true"), &allowed_uids)
            .expect_err("dead PID must not be adopted");
        assert!(error.is_gone(), "unexpected error: {error}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kill_wait_adopted_treats_absent_pid_as_terminated() {
        let mut child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn short-lived process");
        let pid = child.id();
        let pidfd = pidfd_open(pid).expect("pin child with pidfd");
        child.kill().expect("kill child");
        child.wait().expect("reap short-lived process");
        // The process is gone, so signalling the pinned pidfd reports ESRCH and
        // terminating the adopted handle is a no-op.
        ManagedProcess::adopted(pid, pidfd)
            .kill_wait()
            .expect("terminating an already-exited adopted VMM must succeed");
    }

    #[test]
    fn proc_pid_enumeration_skips_nonnumeric_entries_and_zero() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/proc-pid-enumeration-{}", Uuid::new_v4()));
        std::fs::create_dir_all(root.join("123")).unwrap();
        std::fs::create_dir(root.join("0")).unwrap();
        std::fs::create_dir(root.join("12x")).unwrap();
        std::fs::write(root.join("456"), b"not a process directory").unwrap();
        std::fs::write(root.join("fb"), b"framebuffer metadata").unwrap();

        let entries = proc_pid_entries(&root).unwrap();

        assert_eq!(entries, vec![(123, root.join("123"))]);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn transient_process_disappearance_errors_are_tolerated() {
        for errno in [libc::ENOENT, libc::ESRCH, libc::ENOTDIR] {
            let result =
                tolerate_process_disappearance::<()>(Err(std::io::Error::from_raw_os_error(errno)))
                    .unwrap();
            assert!(result.is_none(), "errno {errno} must be treated as gone");
            assert!(ProcessVerificationError::from_io(
                "inspect transient process",
                std::io::Error::from_raw_os_error(errno),
            )
            .is_gone());
        }

        let denied = tolerate_process_disappearance::<()>(Err(std::io::Error::from_raw_os_error(
            libc::EACCES,
        )));
        assert!(denied.is_err(), "non-transient errors must remain visible");
        assert!(ProcessVerificationError::from_io(
            "inspect protected process",
            std::io::Error::from_raw_os_error(libc::EACCES),
        )
        .is_permission_denied());
    }

    #[test]
    fn cgroup_pid_parsing_rejects_nonnumeric_and_nonpositive_values() {
        let source = Path::new("cgroup.procs");
        assert_eq!(
            parse_cgroup_processes("12\n34\n", source).unwrap(),
            HashSet::from([12, 34])
        );
        assert!(parse_cgroup_processes("12\nfb\n", source).is_err());
        assert!(parse_cgroup_processes("0\n", source).is_err());
        assert!(parse_cgroup_processes(&format!("{}\n", u32::MAX), source).is_err());
    }

    #[test]
    fn process_parent_parsing_reads_proc_status_ppid() {
        let source = Path::new("/proc/42/status");
        assert_eq!(
            parse_process_parent("Name:\tvmm\nPPid:\t17\nUid:\t1000\n", source).unwrap(),
            17
        );
        assert!(parse_process_parent("Name:\tvmm\n", source).is_err());
        assert!(parse_process_parent("PPid:\tnot-a-pid\n", source).is_err());
    }

    fn supervisor_config(root: &Path) -> Config {
        Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            api_keys: ApiKeyRegistry::from_plaintext_entries(vec![(
                "test-key".into(),
                "tenant-a".into(),
                ApiRole::Admin,
                0,
            )])
            .unwrap(),
            host_id: "test-host".into(),
            host_session_id: Uuid::nil(),
            vmm_bin: root.join("vmm-must-not-run"),
            kernel: root.join("kernel"),
            rootfs: root.join("rootfs"),
            socket_dir: root.join("sockets"),
            db_path: root.join("fleet.db"),
            net_state_path: root.join("net-state.json"),
            images_dir: root.join("images"),
            shared_block: None,
            image_admission_policy: crate::image::ImageAdmissionPolicy::default(),
            max_vms: 4,
            max_vcpus: 4,
            max_memory_mib: 1024,
            peer_secret: "peer-secret".into(),
            peer_listen: None,
            peer_tls: None,
            database_url: None,
            rpc_addr: "http://127.0.0.1:0".into(),
            allow_insecure_peer_http: true,
            enable_net: false,
            guest_dns: Vec::new(),
            deny_egress_cidrs: Vec::new(),
            egress_exits: Default::default(),
            require_post_fork_hook: false,
            rootfs_read_only: false,
            metrics_expose_tenant_labels: false,
            api_max_in_flight: 128,
            async_execution_limits: Default::default(),
            execution_retention_hours: 24,
            max_concurrent_snapshots: 2,
            api_requests_per_second: 10_000,
            api_request_timeout_ms: 5_000,
            api_max_body_bytes: 1024 * 1024,
            vm_cgroup_parent: None,
            vm_jail: None,
            vm_cgroup_pids_max: 1024,
            vm_io_quota: crate::config::VmIoQuotaConfig::default(),
            vm_net_quota: crate::config::VmNetQuotaConfig::default(),
            disk_pressure: crate::config::DiskPressureConfig::default(),
            warm_pool: WarmPoolConfig::default(),
            admission_timeout_ms: 1,
            reap_on_shutdown: true,
            readopt_max_wait: None,
            verified_files: Default::default(),
            region: "local".into(),
            zone: "local".into(),
            cloud: "onprem".into(),
            autoscale: AutoscaleConfig::default(),
            ssh_gateway_enabled: false,
            ssh_gateway_addr: "127.0.0.1:0".parse().unwrap(),
            ssh_gateway_host_key_path: root.join("ssh_host"),
            share_listen: None,
            share_domain: None,
            share_token_key: None,
            share_token_ttl_secs: 300,
            share_connect_timeout_ms: 1_000,
            share_idle_timeout_secs: 1,
            share_private_forward_headers: None,
        }
    }

    fn spawn_config(read_only: bool, rootfs_path: Option<PathBuf>) -> VmSpawnConfig {
        VmSpawnConfig {
            boot_memory_mib: None,
            target_memory_mib: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: PathBuf::from("/kernel"),
            rootfs_path,
            cmdline: DEFAULT_CMDLINE.to_string(),
            read_only,
            egress_declared: Vec::new(),
            egress_allowlist: Vec::new(),
            egress_allow_existing: false,
            data_volumes: Vec::new(),
        }
    }

    #[test]
    fn a_waking_guest_gets_its_saved_egress_only_after_repair() {
        let mut wake = spawn_config(false, None);
        wake.egress_allowlist = vec!["1.1.1.1:443/tcp".into()];
        assert_eq!(
            egress_after_repair(&wake),
            Some((wake.egress_allowlist.as_slice(), false))
        );
        let mut established_only = spawn_config(false, None);
        established_only.egress_allow_existing = true;
        assert_eq!(
            egress_after_repair(&established_only),
            Some((&[][..], true))
        );
        // Fork, snapshot and branch restores and warm clones carry no saved
        // policy, so they keep the deny-all state they repair in.
        assert_eq!(egress_after_repair(&spawn_config(false, None)), None);
        let warm = WarmClass::learned(1, 256, None, 1, None);
        assert_eq!(
            egress_after_repair(&VmSpawnConfig::from_warm_class(
                &test_supervisor().config,
                &warm
            )),
            None
        );
    }

    #[test]
    fn hotplug_reserves_maximum_and_cannot_claim_an_ordinary_warm_vm() {
        let ordinary = spawn_config(true, None);
        let mut hotplug = ordinary.clone();
        hotplug.memory_mib = 4096;
        hotplug.boot_memory_mib = Some(2048);
        assert_eq!(hotplug.resource_shape(), ResourceShape::new(1, 4096));
        let mut same_max_ordinary = hotplug.clone();
        same_max_ordinary.boot_memory_mib = None;
        assert_ne!(same_max_ordinary, hotplug);
        hotplug.target_memory_mib = Some(4096);
        assert_eq!(hotplug.resource_shape(), ResourceShape::new(1, 4096));
    }

    #[test]
    fn jailed_hotplug_config_preserves_boot_target_and_maximum() {
        let mut requested = spawn_config(false, Some(PathBuf::from("/host/rootfs")));
        requested.kernel_path = PathBuf::from("/host/kernel");
        requested.memory_mib = 4096;
        requested.boot_memory_mib = Some(2048);
        requested.target_memory_mib = Some(4096);
        let jailed = requested.with_jail_paths(Some(PathBuf::from(JAIL_ROOTFS_PATH)));
        let vmm = build_vmm_config(&jailed, None, &[], None, &[]);
        assert_eq!(vmm.memory.boot_size_mib, Some(2048));
        assert_eq!(vmm.memory.size_mib, 4096);
        assert_eq!(jailed.target_memory_mib, Some(4096));
        assert_eq!(jailed.resource_shape(), requested.resource_shape());
        assert_eq!(vmm.kernel.path, JAIL_KERNEL_PATH);
        assert_eq!(jailed.rootfs_path, Some(PathBuf::from(JAIL_ROOTFS_PATH)));
        assert_eq!(requested.kernel_path, PathBuf::from("/host/kernel"));
    }

    #[test]
    fn jail_identity_leases_are_unique_durable_and_cleaned() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/jail-leases-{}", Uuid::new_v4()));
        let config = crate::config::VmJailConfig {
            base_dir: root.clone(),
            uid_base: 20_000,
            gid_base: 30_000,
            id_count: 4,
            profile: crate::config::SUPPORTED_VM_JAIL_PROFILE.into(),
            seccomp: true,
            pid_namespace: false,
            network_namespace: false,
        };
        let first_id = Uuid::new_v4();
        let second_id = Uuid::new_v4();
        let first;
        {
            let manager = JailManager::new(config.clone()).unwrap();
            first = manager.lease(first_id).unwrap();
            let second = manager.lease(second_id).unwrap();
            assert_ne!((first.uid, first.gid), (second.uid, second.gid));
            assert!(first.root.join(".tarit-jail.json").is_file());
        }

        let recovered = JailManager::new(config).unwrap();
        assert_eq!(
            recovered.identity(first_id).unwrap(),
            Some((first.uid, first.gid))
        );
        recovered.release(first_id).unwrap();
        assert!(!first.root.exists());
        recovered.release(second_id).unwrap();
        assert!(!root.join(format!("tarit-{second_id}")).exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn jail_startup_removes_interrupted_staging_directories() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/jail-stage-recovery-{}", Uuid::new_v4()));
        let config = crate::config::VmJailConfig {
            base_dir: root.clone(),
            uid_base: 20_000,
            gid_base: 30_000,
            id_count: 4,
            profile: crate::config::SUPPORTED_VM_JAIL_PROFILE.into(),
            seccomp: true,
            pid_namespace: false,
            network_namespace: false,
        };
        JailManager::new(config.clone()).unwrap();
        let staging = root.join(format!(".tarit-stage-{}", Uuid::new_v4()));
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(staging.join("partial"), b"incomplete").unwrap();

        JailManager::new(config).unwrap();
        assert!(!staging.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn jail_base_rejects_protected_broad_paths() {
        for path in ["/", "/tmp", "/var", "/srv"] {
            let error =
                validate_jail_base_path(Path::new(path)).expect_err("broad path must be rejected");
            assert!(error.to_string().contains("protected broad host path"));
        }
    }

    #[test]
    fn mountinfo_paths_are_decoded_before_mount_root_checks() {
        assert_eq!(
            decode_mountinfo_field(br"/srv/tarit\040jails\134private"),
            b"/srv/tarit jails\\private"
        );
    }

    #[test]
    fn jail_base_rejects_symlinks_and_does_not_chmod_targets() {
        use std::os::unix::fs::symlink;

        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/jail-base-symlink-{}", Uuid::new_v4()));
        let target = root.join("target");
        let link = root.join("jails");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&target, &link).unwrap();

        assert!(ensure_private_jail_base(&link).is_err());
        assert_eq!(
            std::fs::symlink_metadata(&target).unwrap().mode() & 0o777,
            0o755
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn jail_base_requires_ancestors_other_users_cannot_rename() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/jail-base-ancestor-{}", Uuid::new_v4()));
        let loose = root.join("loose");
        let sticky = root.join("sticky");
        std::fs::create_dir_all(&loose).unwrap();
        std::fs::create_dir(&sticky).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o777)).unwrap();
        std::fs::set_permissions(&sticky, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let error = ensure_private_jail_base(&loose.join("jails")).unwrap_err();
        assert!(
            error.to_string().contains(&*loose.to_string_lossy()),
            "{error}"
        );
        assert!(!loose.join("jails").exists());
        ensure_private_jail_base(&sticky.join("jails")).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn jail_base_rejects_existing_non_private_or_unclaimed_directories() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/jail-base-existing-{}", Uuid::new_v4()));
        let public = root.join("public");
        std::fs::create_dir_all(&public).unwrap();
        std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ensure_private_jail_base(&public).is_err());
        assert_eq!(
            std::fs::symlink_metadata(&public).unwrap().mode() & 0o777,
            0o755
        );

        let occupied = root.join("occupied");
        std::fs::create_dir(&occupied).unwrap();
        std::fs::set_permissions(&occupied, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(occupied.join("host-data"), b"keep").unwrap();
        let error = ensure_private_jail_base(&occupied)
            .expect_err("non-empty unclaimed directory must be rejected");
        assert!(error.to_string().contains("refuse to claim non-empty"));
        assert_eq!(std::fs::read(occupied.join("host-data")).unwrap(), b"keep");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn jail_base_creates_and_reopens_private_owned_directory() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/jail-base-private-{}", Uuid::new_v4()));
        let base = root.join("owned/jails");
        ensure_private_jail_base(&base).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&base).unwrap().mode() & 0o777,
            0o700
        );
        assert!(base.join(".tarit-jail-base.json").is_file());
        ensure_private_jail_base(&base).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    fn spawn_jailed_vmm_standin(jail_root: &Path) -> Child {
        let allowed_uids = HashSet::from([unsafe { libc::geteuid() }]);
        let program = ExpectedExecutable::for_runtime(Path::new("sh"), Some(jail_root))
            .unwrap()
            .path;
        let mut child = Command::new(program)
            .arg("-c")
            .arg("read _line")
            .arg("tarit-vmm")
            .arg("serve")
            .arg("--socket")
            .arg(JAIL_SOCKET_PATH)
            .arg("--jail-root")
            .arg(jail_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn jailed VMM stand-in");
        for _ in 0..200 {
            if verify_live_vmm(
                child.id(),
                &jail_root.join(JAIL_SOCKET_PATH.trim_start_matches('/')),
                Some(jail_root),
                Path::new("sh"),
                &allowed_uids,
            )
            .is_ok()
            {
                return child;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("jailed VMM stand-in did not publish its argv");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn startup_reconciliation_terminates_unpersisted_jailed_vmm() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/startup-orphan-jail-{}", Uuid::new_v4()));
        let mut config = supervisor_config(&root);
        config.vmm_bin = PathBuf::from("sh");
        config.vm_jail = Some(crate::config::VmJailConfig {
            base_dir: root.join("jails"),
            uid_base: 20_000,
            gid_base: 30_000,
            id_count: 4,
            profile: crate::config::SUPPORTED_VM_JAIL_PROFILE.into(),
            seccomp: true,
            pid_namespace: false,
            network_namespace: false,
        });
        let supervisor = Arc::new(VmmSupervisor::new(config));
        let id = Uuid::new_v4();
        let jails = supervisor.jails.as_ref().unwrap();
        let lease = jails.lease(id).unwrap();
        let shell = std::fs::canonicalize(configured_vmm_path(Path::new("sh")).unwrap()).unwrap();
        stage_jail_vmm(&shell, &lease.root, &jails.assets).unwrap();
        let mut child = spawn_jailed_vmm_standin(&lease.root);
        let wrong_jail = root.join("other-jail");
        std::fs::create_dir(&wrong_jail).unwrap();
        std::fs::set_permissions(&wrong_jail, std::fs::Permissions::from_mode(0o755)).unwrap();
        stage_jail_vmm(&shell, &wrong_jail, &jails.assets).unwrap();
        let expected = ExpectedExecutable::for_runtime(&shell, Some(&wrong_jail)).unwrap();
        assert!(matches!(
            verified_process_cmdline(
                child.id(),
                &PathBuf::from(format!("/proc/{}", child.id())),
                &expected,
                &HashSet::from([unsafe { libc::geteuid() }])
            ),
            Err(ProcessVerificationError::Rejected(_))
        ));

        let warnings = test_runtime()
            .block_on(supervisor.readopt_running_vms(&mut [], &HashMap::new()))
            .unwrap();
        assert!(warnings.is_empty());
        child.wait().expect("reap terminated stand-in");
        assert!(!lease.root.exists());
        assert_eq!(supervisor.jail_identity(id).unwrap(), None);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn startup_reconciliation_contains_durable_creating_runtime() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/startup-creating-jail-{}", Uuid::new_v4()));
        let mut config = supervisor_config(&root);
        config.vmm_bin = PathBuf::from("sh");
        config.vm_jail = Some(crate::config::VmJailConfig {
            base_dir: root.join("jails"),
            uid_base: 20_000,
            gid_base: 30_000,
            id_count: 4,
            profile: crate::config::SUPPORTED_VM_JAIL_PROFILE.into(),
            seccomp: true,
            pid_namespace: false,
            network_namespace: false,
        });
        let supervisor = Arc::new(VmmSupervisor::new(config));
        let id = Uuid::new_v4();
        let lease = supervisor.jails.as_ref().unwrap().lease(id).unwrap();
        let mut child = spawn_jailed_vmm_standin(&lease.root);
        let mut record = restart_record(&supervisor, id, &supervisor.socket_path_for(id));
        record.status = VmStatus::Creating;
        record.pid = None;
        record.socket_path = None;

        let warnings = test_runtime()
            .block_on(
                supervisor.readopt_running_vms(std::slice::from_mut(&mut record), &HashMap::new()),
            )
            .unwrap();
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].id, id);
        child.wait().expect("reap terminated stand-in");
        assert!(!lease.root.exists());
        assert_eq!(supervisor.jail_identity(id).unwrap(), None);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restart_layout_change_terminates_persisted_runtime_before_gc() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/restart-layout-change-{}", Uuid::new_v4()));
        let id = Uuid::new_v4();
        let old_jail = root.join("old-jails").join(format!("tarit-{id}"));
        std::fs::create_dir_all(old_jail.join("run")).unwrap();
        write_jail_marker(
            &old_jail,
            &JailMarker {
                version: JAIL_MARKER_VERSION,
                vm_id: id,
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
            },
        )
        .unwrap();
        let mut child = spawn_jailed_vmm_standin(&old_jail);

        let mut config = supervisor_config(&root);
        config.vmm_bin = PathBuf::from("sh");
        config.vm_jail = Some(crate::config::VmJailConfig {
            base_dir: root.join("new-jails"),
            uid_base: 20_000,
            gid_base: 30_000,
            id_count: 4,
            profile: crate::config::SUPPORTED_VM_JAIL_PROFILE.into(),
            seccomp: true,
            pid_namespace: false,
            network_namespace: false,
        });
        let supervisor = Arc::new(VmmSupervisor::new(config));
        let socket = old_jail.join(JAIL_SOCKET_PATH.trim_start_matches('/'));
        let mut record = restart_record(&supervisor, id, &socket);
        record.pid = Some(child.id());
        record.runtime_layout = Some(VmRuntimeLayout {
            overlay_path: Some(old_jail.join("assets/rootfs.cow").display().to_string()),
            jail_path: Some(old_jail.display().to_string()),
            artifact_paths: vec![
                socket.display().to_string(),
                old_jail.display().to_string(),
                old_jail.join("assets/rootfs.cow").display().to_string(),
            ],
        });

        let warnings = test_runtime()
            .block_on(
                supervisor.readopt_running_vms(std::slice::from_mut(&mut record), &HashMap::new()),
            )
            .unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].reason.contains("runtime layout conflicts"));
        child.wait().expect("reap layout-conflicting stand-in");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restart_missing_runtime_layout_blocks_before_gc() {
        let root = PathBuf::from(format!("target/restart-layout-missing-{}", Uuid::new_v4()));
        let supervisor = Arc::new(VmmSupervisor::new(supervisor_config(&root)));
        let id = Uuid::new_v4();
        let socket = supervisor.socket_path_for(id);
        let mut record = restart_record(&supervisor, id, &socket);
        record.runtime_layout = None;
        let error = test_runtime()
            .block_on(
                supervisor.readopt_running_vms(std::slice::from_mut(&mut record), &HashMap::new()),
            )
            .expect_err("missing active runtime layout must block startup");
        assert!(error.to_string().contains("drain required"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unverified_cgroup_process_retains_jail_identity() {
        let root = std::env::current_dir().unwrap().join(format!(
            "target/startup-unverified-cgroup-{}",
            Uuid::new_v4()
        ));
        let cgroup_parent = root.join("cgroups");
        std::fs::create_dir_all(&cgroup_parent).unwrap();
        let mut config = supervisor_config(&root);
        config.vmm_bin = PathBuf::from("sh");
        config.vm_cgroup_parent = Some(cgroup_parent.display().to_string());
        config.vm_jail = Some(crate::config::VmJailConfig {
            base_dir: root.join("jails"),
            uid_base: 20_000,
            gid_base: 30_000,
            id_count: 4,
            profile: crate::config::SUPPORTED_VM_JAIL_PROFILE.into(),
            seccomp: true,
            pid_namespace: false,
            network_namespace: false,
        });
        let supervisor = VmmSupervisor::new(config);
        let id = Uuid::new_v4();
        let lease = supervisor.jails.as_ref().unwrap().lease(id).unwrap();
        let mut unrelated = Command::new("sleep").arg("30").spawn().unwrap();
        let cgroup = cgroup_parent.join(format!("tarit-{id}"));
        std::fs::create_dir(&cgroup).unwrap();
        std::fs::write(cgroup.join("cgroup.procs"), unrelated.id().to_string()).unwrap();

        let error = supervisor
            .cleanup_uncommitted_runtime(id)
            .expect_err("unverified process must fail closed");
        assert!(error.to_string().contains("failed ownership verification"));
        assert!(unrelated.try_wait().unwrap().is_none());
        assert!(lease.root.exists());
        assert!(supervisor.jail_identity(id).unwrap().is_some());

        unrelated.kill().unwrap();
        unrelated.wait().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    fn test_supervisor() -> Arc<VmmSupervisor> {
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            api_keys: ApiKeyRegistry::from_plaintext_entries(vec![(
                "test-key".into(),
                "test".into(),
                ApiRole::Admin,
                0,
            )])
            .unwrap(),
            host_id: "test-host".into(),
            host_session_id: Uuid::nil(),
            vmm_bin: PathBuf::from("true"),
            kernel: PathBuf::from("kernel"),
            rootfs: PathBuf::from("rootfs"),
            socket_dir: PathBuf::from("target/taritd-supervisor-test/sockets"),
            db_path: PathBuf::from("target/taritd-supervisor-test/fleet.db"),
            net_state_path: PathBuf::from("target/taritd-supervisor-test/net-state.json"),
            images_dir: PathBuf::from("target/taritd-supervisor-test/images"),
            shared_block: None,
            image_admission_policy: crate::image::ImageAdmissionPolicy::default(),
            max_vms: 4,
            max_vcpus: 4,
            max_memory_mib: 1024,
            peer_secret: "peer-secret".into(),
            peer_listen: None,
            peer_tls: None,
            database_url: None,
            rpc_addr: "http://127.0.0.1:0".into(),
            allow_insecure_peer_http: true,
            enable_net: false,
            guest_dns: Vec::new(),
            deny_egress_cidrs: Vec::new(),
            egress_exits: Default::default(),
            require_post_fork_hook: false,
            rootfs_read_only: false,
            metrics_expose_tenant_labels: false,
            api_max_in_flight: 128,
            async_execution_limits: Default::default(),
            execution_retention_hours: 24,
            max_concurrent_snapshots: 2,
            api_requests_per_second: 10_000,
            api_request_timeout_ms: 5_000,
            api_max_body_bytes: 1024 * 1024,
            vm_cgroup_parent: None,
            vm_jail: None,
            vm_cgroup_pids_max: 1024,
            vm_io_quota: crate::config::VmIoQuotaConfig::default(),
            vm_net_quota: crate::config::VmNetQuotaConfig::default(),
            disk_pressure: crate::config::DiskPressureConfig::default(),
            warm_pool: WarmPoolConfig::default(),
            admission_timeout_ms: 1,
            reap_on_shutdown: true,
            readopt_max_wait: None,
            verified_files: Default::default(),
            region: "local".into(),
            zone: "local".into(),
            cloud: "onprem".into(),
            autoscale: AutoscaleConfig::default(),
            ssh_gateway_enabled: false,
            ssh_gateway_addr: "127.0.0.1:0".parse().unwrap(),
            ssh_gateway_host_key_path: PathBuf::from("target/taritd-supervisor-test/ssh_host"),
            share_listen: None,
            share_domain: None,
            share_token_key: None,
            share_token_ttl_secs: 300,
            share_connect_timeout_ms: 1_000,
            share_idle_timeout_secs: 1,
            share_private_forward_headers: None,
        };
        Arc::new(VmmSupervisor::new(config))
    }

    fn restart_record(supervisor: &VmmSupervisor, id: Uuid, socket_path: &Path) -> VmRecord {
        let now = tarit_types::Timestamp::now();
        let runtime_layout =
            supervisor.runtime_layout_for_config(id, &spawn_config(true, Some("/rootfs".into())));
        VmRecord {
            id,
            host_id: "test-host".into(),
            owner_key: Some("tenant-a".into()),
            api_key_id: Some("test-key".into()),
            status: VmStatus::Running,
            revision: 7,
            startup_path: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "kernel".into(),
            rootfs_path: Some("rootfs".into()),
            rootfs_read_only: true,
            cmdline: DEFAULT_CMDLINE.into(),
            runtime_layout: Some(runtime_layout),
            socket_path: Some(socket_path.display().to_string()),
            pid: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn failed_cleanup_preserves_confirmed_death_across_restart_and_retry() {
        let root = PathBuf::from(format!("target/death-journal-{}", Uuid::new_v4()));
        let config = supervisor_config(&root);
        let supervisor = VmmSupervisor::new(config.clone());
        let id = Uuid::new_v4();
        supervisor.register_artifact_owner(id).unwrap();
        let socket = root.join("not-a-socket");
        std::fs::create_dir_all(&socket).unwrap(); // Inject cleanup failure after kill.
        let process = ManagedProcess::new(Command::new("sleep").arg("30").spawn().unwrap());
        supervisor.running.lock().unwrap().insert(
            id,
            RunningVm::new(process.pid, socket.clone(), process.clone(), None),
        );
        let db_path = root.join("billing.sqlite");
        let store = tarit_store::Store::open(&db_path).unwrap();
        let mut record = restart_record(&supervisor, id, &socket);
        record.updated_at = tarit_types::Timestamp::now() - time::SignedDuration::hours(1);
        store.insert_vm(&record).unwrap();
        drop(store);
        assert!(supervisor.stop_vm(id).is_err());
        assert!(process.try_exit().unwrap().is_some());
        assert!(supervisor.is_running(id)); // Retained strictly for cleanup retry.
        let end = supervisor.runtime_stopped_at(id).unwrap().unwrap();
        let restarted = VmmSupervisor::new(config);
        assert_eq!(restarted.runtime_stopped_at(id).unwrap(), Some(end));
        // Startup imports the journal before changing the durable live status.
        // The store's inactive transition settles the tail at death, not restart.
        let reopened = tarit_store::Store::open(&db_path).unwrap();
        reopened
            .freeze_billing_end(id, restarted.runtime_stopped_at(id).unwrap().unwrap())
            .unwrap();
        let mut hibernated = record.clone();
        hibernated.status = VmStatus::Hibernated;
        hibernated.revision += 1;
        hibernated.updated_at = tarit_types::Timestamp::now();
        reopened.update_vm(&hibernated).unwrap();
        let events = reopened.list_unsent_usage(10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].window_end, end);
        assert_eq!(reopened.get_billing_watermark(id).unwrap(), None);
        drop(reopened);
        std::fs::remove_dir(socket).unwrap();
        supervisor.stop_vm(id).unwrap();
        assert_eq!(supervisor.runtime_stopped_at(id).unwrap(), Some(end));
        let old_observation = process.stopped_at.lock().unwrap().unwrap();
        supervisor.register_artifact_owner(id).unwrap();
        supervisor
            .record_runtime_stopped_at(id, old_observation)
            .unwrap();
        assert_eq!(supervisor.runtime_stopped_at(id).unwrap(), None);
        assert_eq!(restarted.runtime_stopped_at(id).unwrap(), None);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn death_journal_write_failure_keeps_first_boundary_in_memory_for_retry() {
        let root = PathBuf::from(format!("target/death-journal-failure-{}", Uuid::new_v4()));
        let supervisor = VmmSupervisor::new(supervisor_config(&root));
        let id = Uuid::new_v4();
        let dir = supervisor.config.socket_dir.join("runtime-deaths");
        std::fs::remove_dir(&dir).unwrap();
        // ENOENT on the atomic temp write simulates an unavailable journal.
        assert!(supervisor.record_runtime_stopped(id).is_err());
        let end = supervisor.runtime_stopped_at(id).unwrap().unwrap();
        std::fs::create_dir(&dir).unwrap();
        supervisor.record_runtime_stopped(id).unwrap();
        assert_eq!(supervisor.runtime_stopped_at(id).unwrap(), Some(end));
        let restarted = VmmSupervisor::new(supervisor.config.clone());
        assert_eq!(restarted.runtime_stopped_at(id).unwrap(), Some(end));
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Only once its cleanup is confirmed, and never for a VM that has a record.
    #[test]
    fn a_failed_boot_for_the_pool_leaves_no_death_boundary() {
        for (purpose, cleared) in [(SpawnPurpose::Refill, true), (SpawnPurpose::Live, false)] {
            let supervisor = test_supervisor();
            let id = Uuid::new_v4();
            let process = ManagedProcess::new(Command::new("sleep").arg("30").spawn().unwrap());
            let socket = supervisor.socket_path_for(id);
            let control = supervisor
                .track_booting(id, socket.clone(), process.clone(), purpose)
                .unwrap();
            let vm = RunningVm::new(process.pid, socket, process, None);
            let file = supervisor
                .config
                .socket_dir
                .join("runtime-deaths")
                .join(id.to_string());

            // A directory in the place of the overlay cannot be unlinked.
            let overlay = PathBuf::from(supervisor.overlay_path_for(id));
            std::fs::create_dir_all(&overlay).unwrap();
            let cause = || OrchError::Vmm("restore failed".into());
            supervisor.cleanup_boot_failure(id, &control, &vm, cause());
            assert!(file.exists(), "cleanup is still owed");

            std::fs::remove_dir(&overlay).unwrap();
            let boot = BootIdentity { id, control };
            supervisor.cleanup_registered_boot_failure(&boot, cause());
            assert!(supervisor.booting.lock().unwrap().is_empty());
            assert_eq!(file.exists(), !cleared);
            assert_eq!(
                supervisor.runtime_deaths.lock().unwrap().contains_key(&id),
                !cleared
            );
            supervisor.clear_runtime_stopped(id).unwrap();

            // The usual case: the first cleanup succeeds.
            let process = ManagedProcess::new(Command::new("sleep").arg("30").spawn().unwrap());
            let socket = supervisor.socket_path_for(id);
            let control = supervisor
                .track_booting(id, socket.clone(), process.clone(), purpose)
                .unwrap();
            let vm = RunningVm::new(process.pid, socket, process, None);
            supervisor.cleanup_boot_failure(id, &control, &vm, cause());
            assert_eq!(file.exists(), !cleared);
            supervisor.clear_runtime_stopped(id).unwrap();
        }
    }

    #[test]
    fn clearing_an_absent_death_boundary_does_not_sync_the_journal() {
        let root = PathBuf::from(format!("target/death-journal-clear-{}", Uuid::new_v4()));
        let supervisor = VmmSupervisor::new(supervisor_config(&root));
        let syncs = || supervisor.death_journal_clears.load(Ordering::SeqCst);
        let id = Uuid::new_v4();
        // Every boot of a new VM: nothing to remove, nothing to sync.
        supervisor.register_artifact_owner(id).unwrap();
        assert_eq!(syncs(), 0);
        supervisor.record_runtime_stopped(id).unwrap();
        // A reused id removes the old boundary, durably.
        supervisor.clear_runtime_stopped(id).unwrap();
        assert_eq!(syncs(), 1);
        assert_eq!(supervisor.runtime_stopped_at(id).unwrap(), None);
        supervisor.clear_runtime_stopped(id).unwrap();
        assert_eq!(syncs(), 1);
        // A removal whose sync failed is synced by the next clear, whoever
        // that is for, and until one succeeds.
        supervisor
            .death_journal_unsynced
            .store(true, Ordering::SeqCst);
        supervisor.clear_runtime_stopped(Uuid::new_v4()).unwrap();
        assert_eq!(syncs(), 2);
        supervisor.clear_runtime_stopped(Uuid::new_v4()).unwrap();
        assert_eq!(syncs(), 2);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_failed_death_boundary_sync_is_retried_by_the_next_clear() {
        let root = PathBuf::from(format!("target/death-journal-retry-{}", Uuid::new_v4()));
        let supervisor = VmmSupervisor::new(supervisor_config(&root));
        let dir = supervisor.config.socket_dir.join("runtime-deaths");
        supervisor
            .death_journal_unsynced
            .store(true, Ordering::SeqCst);
        std::fs::remove_dir(&dir).unwrap(); // The sync cannot open its directory.
        assert!(supervisor.clear_runtime_stopped(Uuid::new_v4()).is_err());
        assert!(supervisor.death_journal_unsynced.load(Ordering::SeqCst));
        std::fs::create_dir(&dir).unwrap();
        supervisor.clear_runtime_stopped(Uuid::new_v4()).unwrap();
        assert!(!supervisor.death_journal_unsynced.load(Ordering::SeqCst));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_runtime_started_while_its_ids_last_death_is_written_is_not_frozen() {
        let root = PathBuf::from(format!("target/death-journal-reuse-{}", Uuid::new_v4()));
        let supervisor = VmmSupervisor::new(supervisor_config(&root));
        let id = Uuid::new_v4();
        supervisor.register_artifact_owner(id).unwrap();
        // Runs between the synced write and the rename. It would deadlock if
        // the ownership lock were held across the write, and boots with it.
        *supervisor.before_death_publish.lock().unwrap() = Some(Box::new(move |supervisor| {
            supervisor.release_artifact_owner(id).unwrap();
            supervisor.register_artifact_owner(id).unwrap();
        }));
        supervisor.record_runtime_stopped(id).unwrap();
        assert_eq!(supervisor.runtime_stopped_at(id).unwrap(), None);
        let restarted = VmmSupervisor::new(supervisor.config.clone());
        assert_eq!(restarted.runtime_stopped_at(id).unwrap(), None);
        let journal = supervisor.config.socket_dir.join("runtime-deaths");
        assert_eq!(std::fs::read_dir(journal).unwrap().count(), 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restart_reconciliation_fences_observed_paused_state() {
        let root = PathBuf::from(format!("target/taritd-restart-paused-{}", Uuid::new_v4()));
        let socket_path = root.join("vmm.sock");
        std::fs::create_dir_all(&root).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).unwrap();
            let mut body = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut body).unwrap();
            let request: tarit_vmm_client::ApiRequest = serde_json::from_slice(&body).unwrap();
            assert!(matches!(request, tarit_vmm_client::ApiRequest::Status));
            let response = tarit_vmm_client::ApiResponse::Status(tarit_vmm_client::VmStatus {
                state: tarit_vmm_client::VmState::Paused,
                uptime_ms: 1,
                vcpus: 1,
                mem_mib: 256,
                volumes: 0,
                nets: 0,
                kernel: "kernel".into(),
                vcpu_alive: true,
                migration_outcome_unknown: false,
                migration_id: None,
            });
            let encoded = serde_json::to_vec(&response).unwrap();
            stream
                .write_all(&(encoded.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&encoded).unwrap();
            stream.flush().unwrap();
        });
        let supervisor = Arc::new(VmmSupervisor::new(supervisor_config(&root)));
        let id = Uuid::new_v4();
        let process = ManagedProcess::new(Command::new("sleep").arg("30").spawn().unwrap());
        supervisor
            .scheduler
            .reserve_existing(id, ResourceShape::new(1, 256))
            .unwrap();
        supervisor.running.lock().unwrap().insert(
            id,
            RunningVm::new(process.pid, socket_path.clone(), process, None),
        );
        let mut record = restart_record(&supervisor, id, &socket_path);
        let previous_updated_at = record.updated_at;

        test_runtime()
            .block_on(supervisor.reconcile_readopted_status(&mut record))
            .unwrap();

        server.join().unwrap();
        assert_eq!(record.status, VmStatus::Paused);
        assert_eq!(record.revision, 9);
        assert!(
            record.rootfs_read_only,
            "restart reconciliation must preserve the VM's effective mount mode instead of the current host default"
        );
        assert!(record.updated_at >= previous_updated_at);
        supervisor.stop_vm(id).unwrap();
        assert!(supervisor.scheduler.release(id));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restart_reconciliation_quarantines_unobservable_runtime() {
        let root = PathBuf::from(format!(
            "target/taritd-restart-unobservable-{}",
            Uuid::new_v4()
        ));
        let socket_path = root.join("missing-vmm.sock");
        let supervisor = Arc::new(VmmSupervisor::new(supervisor_config(&root)));
        let id = Uuid::new_v4();
        let process = ManagedProcess::new(Command::new("sleep").arg("30").spawn().unwrap());
        supervisor
            .scheduler
            .reserve_existing(id, ResourceShape::new(1, 256))
            .unwrap();
        supervisor.running.lock().unwrap().insert(
            id,
            RunningVm::new(process.pid, socket_path.clone(), process, None),
        );
        let mut record = restart_record(&supervisor, id, &socket_path);

        let error = test_runtime()
            .block_on(supervisor.reconcile_readopted_status(&mut record))
            .unwrap_err();

        assert!(
            error.to_string().contains("observe re-adopted VMM state"),
            "{error}"
        );
        assert_eq!(record.status, VmStatus::Running);
        assert_eq!(record.revision, 7);
        assert!(supervisor.operation_gate(id).is_err());
        assert!(!supervisor.scheduler.is_reserved(id));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restart_reconciliation_propagates_quarantine_cleanup_failure() {
        let root = PathBuf::from(format!(
            "target/taritd-restart-quarantine-failure-{}",
            Uuid::new_v4()
        ));
        let socket_path = root.join("missing-vmm.sock");
        let supervisor = Arc::new(VmmSupervisor::new(supervisor_config(&root)));
        let id = Uuid::new_v4();
        let process = ManagedProcess::new(Command::new("sleep").arg("30").spawn().unwrap());
        supervisor
            .scheduler
            .reserve_existing(id, ResourceShape::new(1, 256))
            .unwrap();
        supervisor.running.lock().unwrap().insert(
            id,
            RunningVm::new(process.pid, socket_path.clone(), process, None),
        );
        let overlay_path = PathBuf::from(supervisor.overlay_path_for(id));
        std::fs::create_dir_all(&overlay_path).unwrap();
        let mut record = restart_record(&supervisor, id, &socket_path);

        let error = test_runtime()
            .block_on(supervisor.reconcile_readopted_status(&mut record))
            .unwrap_err();

        assert!(
            matches!(error, ReadoptFailure::Fatal(_)),
            "cleanup failure must abort startup: {error}"
        );
        assert!(supervisor.operation_gate(id).is_ok());
        assert!(supervisor.scheduler.is_reserved(id));
        std::fs::remove_dir(&overlay_path).unwrap();
        supervisor.stop_vm(id).unwrap();
        assert!(supervisor.scheduler.release(id));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restart_reconciliation_continues_past_a_recoverable_bad_vm_record() {
        let root = PathBuf::from(format!(
            "target/taritd-restart-continues-{}",
            Uuid::new_v4()
        ));
        let good_socket = root.join("good-vmm.sock");
        std::fs::create_dir_all(&root).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&good_socket).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).unwrap();
            let mut body = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut body).unwrap();
            let request: tarit_vmm_client::ApiRequest = serde_json::from_slice(&body).unwrap();
            assert!(matches!(request, tarit_vmm_client::ApiRequest::Status));
            let response = tarit_vmm_client::ApiResponse::Status(tarit_vmm_client::VmStatus {
                state: tarit_vmm_client::VmState::Paused,
                uptime_ms: 1,
                vcpus: 1,
                mem_mib: 256,
                volumes: 0,
                nets: 0,
                kernel: "kernel".into(),
                vcpu_alive: true,
                migration_outcome_unknown: false,
                migration_id: None,
            });
            let encoded = serde_json::to_vec(&response).unwrap();
            stream
                .write_all(&(encoded.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&encoded).unwrap();
            stream.flush().unwrap();
        });
        let mut config = supervisor_config(&root);
        config.vmm_bin = PathBuf::from("sh");
        let supervisor = Arc::new(VmmSupervisor::new(config));

        let good_id = Uuid::new_v4();
        let good_process = ManagedProcess::new(
            Command::new("sh")
                .arg("-c")
                .arg("read _line")
                .arg("tarit-vmm")
                .arg("serve")
                .arg("--socket")
                .arg(&good_socket)
                .stdin(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut good_record = restart_record(&supervisor, good_id, &good_socket);
        good_record.pid = Some(good_process.pid);

        let bad_id = Uuid::new_v4();
        let bad_socket = root.join("missing.sock");
        let bad_process = ManagedProcess::new(
            Command::new("sh")
                .arg("-c")
                .arg("read _line")
                .arg("tarit-vmm")
                .arg("serve")
                .arg("--socket")
                .arg(&bad_socket)
                .stdin(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut bad_record = restart_record(&supervisor, bad_id, &bad_socket);
        bad_record.pid = Some(bad_process.pid);
        for (pid, socket) in [
            (good_process.pid, good_socket.as_path()),
            (bad_process.pid, bad_socket.as_path()),
        ] {
            let mut verified = false;
            for _ in 0..200 {
                if verify_live_vmm(
                    pid,
                    socket,
                    None,
                    Path::new("sh"),
                    &HashSet::from([unsafe { libc::geteuid() }]),
                )
                .is_ok()
                {
                    verified = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(verified, "stand-in VMM {pid} did not publish its argv");
        }

        let mut records = vec![good_record, bad_record];
        let failures = test_runtime()
            .block_on(supervisor.readopt_running_vms(&mut records, &HashMap::new()))
            .unwrap();

        server.join().unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].id, bad_id);
        assert_eq!(records[0].status, VmStatus::Paused);
        assert_eq!(records[0].revision, 9);
        assert!(records[1].status == VmStatus::Running);
        supervisor.stop_vm(good_id).unwrap();
        assert!(supervisor.scheduler.release(good_id));
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A VMM that answers its n-th status question with the state `answer(n)`,
    /// or with an error for "". Gives the number of questions so far.
    #[cfg(target_os = "linux")]
    fn answer_status(socket: &Path, answer: fn(usize) -> &'static str) -> Arc<AtomicUsize> {
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        let questions = Arc::new(AtomicUsize::new(0));
        let asked = Arc::clone(&questions);
        thread::spawn(move || {
            for mut stream in listener.incoming().map(Result::unwrap) {
                let mut length = [0_u8; 4];
                stream.read_exact(&mut length).unwrap();
                let mut body = vec![0; u32::from_be_bytes(length) as usize];
                stream.read_exact(&mut body).unwrap();
                let mut reply = r#"{"status":"ok"}"#.to_string();
                if body == br#"{"op":"status"}"# {
                    reply = match answer(asked.fetch_add(1, Ordering::SeqCst) + 1) {
                        "" => r#"{"status":"err","msg":"busy"}"#.into(),
                        state => format!(
                            r#"{{"status":"vm_status","state":"{state}","uptime_ms":1,"vcpus":1,"mem_mib":256,"volumes":0,"nets":0,"kernel":"","vcpu_alive":true}}"#
                        ),
                    };
                }
                // Nobody may be waiting for a late answer any more.
                let _ = stream.write_all(&(reply.len() as u32).to_be_bytes());
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        questions
    }

    /// The wait before the takeover: who did not answer, whose guest had
    /// stopped, and the seconds taken.
    #[cfg(target_os = "linux")]
    fn wait_for_answers(records: &[VmRecord], max_wait: u64) -> (HashSet<Uuid>, Vec<Uuid>, u64) {
        let (started, max_wait) = (Instant::now(), Duration::from_secs(max_wait));
        let wait = crate::readopt_wait::wait_for_answers(records, "test-host", max_wait);
        let (silent, first_stops) = test_runtime().block_on(wait);
        let stopped = first_stops.into_keys().map(|(id, _)| id).collect();
        (silent, stopped, started.elapsed().as_secs())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_wait_before_the_takeover_ends_once_no_vm_needs_it() {
        let root = PathBuf::from(format!("target/readopt-answers-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let supervisor = VmmSupervisor::new(supervisor_config(&root));
        let vm = |socket: &str, pid: u32| {
            let mut record = restart_record(&supervisor, Uuid::new_v4(), &root.join(socket));
            record.pid = Some(pid);
            record
        };
        let late = answer_status(&root.join("late"), |_| {
            thread::sleep(Duration::from_millis(1500));
            "running"
        });
        let errors = answer_status(&root.join("errors"), |n| if n > 2 { "paused" } else { "" });
        let stopped = answer_status(&root.join("stopped"), |_| "stopped");
        let not_asked = answer_status(&root.join("not-live"), |_| "running");
        let bind = |name| std::os::unix::net::UnixListener::bind(root.join(name)).unwrap();
        let _silent = bind("exits");
        drop(bind("refused"));
        let mut exits = Command::new("sleep").arg("1").spawn().unwrap();
        let alive = std::process::id();
        let mut records = vec![vm("exits", exits.id())];
        records.extend(["late", "errors", "stopped", "refused", "missing"].map(|s| vm(s, alive)));
        let mut not_live = [(); 4].map(|()| vm("not-live", alive));
        not_live[0].host_id = "another-host".into();
        not_live[1].status = VmStatus::Creating;
        not_live[2].status = VmStatus::Hibernated;
        not_live[3].pid = None;
        records.extend(not_live);

        let (silent, had_stopped, took) = wait_for_answers(&records, 20);
        assert!(
            silent.is_empty() && (2..10).contains(&took),
            "{took} {silent:?}"
        );
        let questions = [late, errors, stopped, not_asked].map(|n| n.load(Ordering::SeqCst));
        assert_eq!(questions, [1, 3, 1, 0]);
        assert_eq!(had_stopped, [records[3].id]);
        exits.wait().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn silent_vms_share_one_wait_and_no_question_outlives_it() {
        let root = PathBuf::from(format!("target/readopt-silent-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let supervisor = VmmSupervisor::new(supervisor_config(&root));
        let (mut records, mut listeners) = (Vec::new(), Vec::new());
        for n in 0..100 {
            let socket = root.join(n.to_string());
            let mut record = restart_record(&supervisor, Uuid::new_v4(), &socket);
            record.pid = Some(std::process::id());
            records.push(record);
            listeners.push(std::os::unix::net::UnixListener::bind(socket).unwrap());
        }
        let (silent, _, took) = wait_for_answers(&records, 2);
        assert!(
            silent.len() == 100 && (2..5).contains(&took),
            "{took} {silent:?}"
        );
        for listener in listeners {
            listener.set_nonblocking(true).unwrap();
            let (mut question, _) = listener.accept().unwrap();
            question.set_nonblocking(true).unwrap();
            let mut asked = Vec::new();
            question
                .read_to_end(&mut asked)
                .expect("the question is still open");
            assert!(asked.ends_with(br#"{"op":"status"}"#));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// The VM is silent for longer than the wait, and for longer than the
    /// takeover alone allows: it still gets the takeover's whole question.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_takeover_after_the_wait_asks_as_it_does_without_it() {
        let root = PathBuf::from(format!("target/readopt-after-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let mut config = supervisor_config(&root);
        config.vmm_bin = PathBuf::from("sh");
        let supervisor = Arc::new(VmmSupervisor::new(config));
        let socket = root.join("vmm.sock");
        let questions = answer_status(&socket, |question| {
            thread::sleep(Duration::from_secs(if question == 1 { 35 } else { 0 }));
            "paused"
        });
        let mut vmm = Command::new("sh")
            .args(["-c", "read _line", "tarit-vmm", "serve", "--socket"])
            .arg(&socket)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut records = vec![restart_record(&supervisor, Uuid::new_v4(), &socket)];
        records[0].pid = Some(vmm.id());
        let id = records[0].id;

        let (silent, _, took) = wait_for_answers(&records, 30);
        assert!(silent.contains(&id) && took < 34, "{took} {silent:?}");
        let failures = test_runtime()
            .block_on(supervisor.readopt_running_vms(&mut records, &HashMap::new()))
            .unwrap();
        assert!(failures.is_empty());
        assert_eq!(supervisor.test_runtime_pid(id), Some(vmm.id()));
        assert_eq!(
            (records[0].status, records[0].revision),
            (VmStatus::Paused, 9)
        );
        assert_eq!(questions.load(Ordering::SeqCst), 2);
        supervisor.stop_vm(id).unwrap();
        vmm.wait().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A guest shut itself down before a start on which another VM is silent for
    /// 2.5 seconds. Gives how many of the seconds after the start it is billed.
    #[cfg(target_os = "linux")]
    fn stopped_guest_is_billed(max_wait: Option<Duration>) -> f64 {
        let root = PathBuf::from(format!("target/readopt-billing-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let mut config = supervisor_config(&root);
        config.vmm_bin = PathBuf::from("sh");
        let supervisor = Arc::new(VmmSupervisor::new(config));
        let store = tarit_store::Store::open(":memory:").unwrap();
        let answers: [fn(usize) -> &'static str; 2] = [
            |question| {
                thread::sleep(Duration::from_millis(if question == 1 { 2500 } else { 0 }));
                "running"
            },
            |_| "stopped",
        ];
        let vms = answers.map(|answer| {
            let id = Uuid::new_v4();
            let socket = root.join(id.to_string());
            answer_status(&socket, answer);
            let vmm = Command::new("sh")
                .args(["-c", "read _line", "tarit-vmm", "serve", "--socket"])
                .arg(&socket)
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            let mut record = restart_record(&supervisor, id, &socket);
            record.pid = Some(vmm.id());
            store.insert_vm(&record).unwrap();
            (record, vmm)
        });
        let (mut records, mut vmms): (Vec<_>, Vec<_>) = vms.into_iter().unzip();
        thread::sleep(Duration::from_millis(100));

        let started = tarit_types::Timestamp::now();
        let failures = test_runtime().block_on(async {
            let mut first_stops = Default::default();
            if let Some(max_wait) = max_wait {
                let wait = crate::readopt_wait::wait_for_answers(&records, "test-host", max_wait);
                (_, first_stops) = wait.await;
            }
            let volumes = HashMap::new();
            let failures = supervisor.readopt_running_vms(&mut records, &volumes);
            let failures = failures.await.unwrap();
            let fence = crate::fence_unadoptable_vms;
            fence(
                &store,
                &supervisor,
                &mut records,
                &[],
                &failures,
                &first_stops,
            )
            .unwrap();
            failures
        });
        assert_eq!(failures.len(), 1);
        assert_eq!(records[1].status, VmStatus::Error);
        let usage = store.list_unsent_usage(10).unwrap();
        assert_eq!((usage.len(), usage[0].vm_id), (1, records[1].id));
        supervisor.stop_vm(records[0].id).unwrap();
        for vmm in &mut vmms {
            vmm.wait().unwrap();
        }
        std::fs::remove_dir_all(root).unwrap();
        (usage[0].window_end - started).as_seconds_f64()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_guest_that_stopped_before_the_wait_is_not_billed_for_it() {
        let billed = stopped_guest_is_billed(Some(Duration::from_secs(1)));
        assert!((0.0..1.0).contains(&billed), "{billed}");
        // As ever, up to the takeover, which first waits for the silent VM.
        let billed = stopped_guest_is_billed(None);
        assert!(billed >= 2.4, "{billed}");
    }

    #[test]
    fn a_first_stop_counts_only_if_the_takeover_saw_that_process_stopped() {
        let supervisor = test_supervisor();
        // The state that the takeover saw, the process that had answered a
        // minute ago, and how many seconds ago the VMM died.
        for (seen, answered_by, died_ago, counts) in [
            (VmStatus::Stopped, 42, 0, true),
            (VmStatus::Stopped, 43, 0, false),
            (VmStatus::Running, 42, 0, false),
            (VmStatus::Stopped, 42, 120, false),
        ] {
            let first = Instant::now() - Duration::from_secs(60);
            let id = Uuid::new_v4();
            let mut record = restart_record(&supervisor, id, Path::new("unused.sock"));
            record.pid = Some(42);
            record.updated_at -= time::SignedDuration::hours(1);
            let store = tarit_store::Store::open(":memory:").unwrap();
            store.insert_vm(&record).unwrap();
            record.status = seen;
            let own_end = tarit_types::Timestamp::now() - time::SignedDuration::seconds(died_ago);
            supervisor
                .record_runtime_stopped_at(id, (own_end, Instant::now()))
                .unwrap();
            let reason = "stopped".into();
            crate::fence_unadoptable_vms(
                &store,
                &supervisor,
                &mut [record],
                &[],
                &[ReadoptWarning { id, reason }],
                &HashMap::from([((id, Some(answered_by)), first)]),
            )
            .unwrap();
            let billed_to = store.list_unsent_usage(10).unwrap()[0].window_end;
            if counts {
                let answered = own_end - time::SignedDuration::seconds(60);
                let second = time::SignedDuration::seconds(1);
                assert!(billed_to > answered - second && billed_to < answered + second);
            } else {
                assert_eq!(billed_to, own_end);
            }
        }
    }

    #[test]
    fn network_disabled_startup_rejects_contained_taps() {
        assert!(validate_network_startup_mode(false, &[]).is_ok());
        assert!(validate_network_startup_mode(false, &["insta7".into()]).is_err());
        assert!(validate_network_startup_mode(true, &["insta7".into()]).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cgroup_io_resolves_partitions_to_parent_block_devices() {
        use std::os::unix::fs::symlink;

        let root = PathBuf::from(format!("target/taritd-sysfs-{}", Uuid::new_v4()));
        let sys_block = root.join("dev/block");
        let disk = root.join("devices/pci/block/nvme0n1");
        let partition = disk.join("nvme0n1p1");
        std::fs::create_dir_all(&sys_block).unwrap();
        std::fs::create_dir_all(&partition).unwrap();
        std::fs::write(disk.join("dev"), "259:0\n").unwrap();
        std::fs::write(partition.join("partition"), "1\n").unwrap();
        symlink(
            std::fs::canonicalize(&partition).unwrap(),
            sys_block.join("259:1"),
        )
        .unwrap();

        assert_eq!(
            resolve_cgroup_block_device("259:1", &sys_block).unwrap(),
            "259:0"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A boot stopped by its own cancellation, not by shutdown, reports the
    /// VM as gone rather than telling the caller to retry a shutdown.
    #[test]
    fn a_cancelled_boot_reports_shutdown_only_while_shutting_down() {
        let supervisor = test_supervisor();
        let cancelled = supervisor.shutdown_error();
        assert!(matches!(cancelled, OrchError::NotFound(_)), "{cancelled:?}");
        supervisor.begin_shutdown();
        let shutdown = supervisor.shutdown_error();
        assert!(
            matches!(&shutdown, OrchError::Overloaded { message, .. } if message == "taritd is shutting down"),
            "{shutdown:?}"
        );
    }

    #[test]
    fn shutdown_prevents_warm_refill_before_vmm_spawn() {
        let root = PathBuf::from(format!(
            "target/taritd-supervisor-shutdown-{}",
            Uuid::new_v4()
        ));
        let config = supervisor_config(&root);
        let class = config.warm_pool.classes[0].clone();
        let supervisor = Arc::new(VmmSupervisor::new(config.clone()));
        supervisor.begin_shutdown();

        let error = test_runtime()
            .block_on(Arc::clone(&supervisor).spawn_warm(class))
            .unwrap_err();

        assert!(matches!(error, OrchError::Overloaded { .. }));
        assert!(
            std::fs::read_dir(&config.socket_dir)
                .unwrap()
                .filter_map(Result::ok)
                .all(|entry| entry.path().extension().is_none_or(|ext| ext != "sock")),
            "shutdown must reject refill before it creates a VMM socket"
        );
        drop(supervisor);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A hung VMM (for example SIGSTOPped) keeps its socket and listen
    /// backlog, so connect succeeds and the request is accepted, but no reply
    /// ever comes. Returns the socket, a release signal, and the server thread
    /// that reports how many connections it held.
    #[cfg(target_os = "linux")]
    fn hung_vmm_socket() -> (PathBuf, mpsc::Sender<()>, thread::JoinHandle<usize>) {
        let socket_path = PathBuf::from(format!(
            "target/taritd-hung-stop-{}.sock",
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_file(&socket_path);
        let listener =
            std::os::unix::net::UnixListener::bind(&socket_path).expect("bind hung VMM socket");
        listener
            .set_nonblocking(true)
            .expect("make hung VMM socket nonblocking");
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let mut held = Vec::new();
            loop {
                match listener.accept() {
                    Ok((stream, _)) => held.push(stream),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if release_rx.try_recv().is_ok() {
                            return held.len();
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("hung VMM accept failed: {error}"),
                }
            }
        });
        (socket_path, release_tx, server)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_vmm_that_died_is_deleted_without_waiting_for_it() {
        // Its socket file outlives it, and nobody listens there any more.
        let supervisor = test_supervisor();
        let socket = supervisor.config.socket_dir.join("dead.sock");
        std::fs::create_dir_all(&supervisor.config.socket_dir).unwrap();
        drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
        let id = Uuid::new_v4();
        supervisor.install_test_control_runtime(id, socket.clone());
        let started = Instant::now();
        supervisor.stop_vm(id).unwrap();
        assert!(
            started.elapsed() < TEARDOWN_STOP_TIMEOUT / 2,
            "{:?}",
            started.elapsed()
        );
        assert!(!socket.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn teardown_stops_are_bounded_when_the_vmm_never_answers() {
        // Every teardown path must send one Stop and give up on it within
        // TEARDOWN_STOP_TIMEOUT instead of the VMM client's 30 s default
        // request budget.
        let bound = TEARDOWN_STOP_TIMEOUT + Duration::from_millis(1500);
        let supervisor = test_supervisor();

        let (delete_socket, release_delete, delete_server) = hung_vmm_socket();
        let deleted = Uuid::new_v4();
        supervisor.install_test_control_runtime(deleted, delete_socket.clone());
        let started = Instant::now();
        supervisor.stop_vm(deleted).unwrap();
        let delete_elapsed = started.elapsed();
        release_delete.send(()).unwrap();
        let delete_stops = delete_server.join().unwrap();

        let (shutdown_socket, release_shutdown, shutdown_server) = hung_vmm_socket();
        let shut_down = Uuid::new_v4();
        supervisor.install_test_control_runtime(shut_down, shutdown_socket.clone());
        let started = Instant::now();
        let summary = supervisor.stop_all().unwrap();
        let shutdown_elapsed = started.elapsed();
        release_shutdown.send(()).unwrap();
        let shutdown_stops = shutdown_server.join().unwrap();

        let _ = std::fs::remove_file(&delete_socket);
        let _ = std::fs::remove_file(&shutdown_socket);
        assert!(
            delete_elapsed < bound,
            "delete of a hung VMM took {delete_elapsed:?}"
        );
        assert!(
            shutdown_elapsed < bound,
            "shutdown of a hung VMM took {shutdown_elapsed:?}"
        );
        assert_eq!(delete_stops, 1);
        assert_eq!(shutdown_stops, 1);
        assert!(!supervisor.is_running(deleted));
        assert!(!supervisor.is_running(shut_down));
        assert!(summary.running_ids.contains(&shut_down));
    }

    #[test]
    fn teardown_vm_stops_vmm_before_killing_process() {
        let root = PathBuf::from(format!(
            "target/taritd-supervisor-teardown-{}",
            Uuid::new_v4()
        ));
        let socket_path = PathBuf::from(format!(
            "target/taritd-teardown-{}-{}.sock",
            std::process::id(),
            Uuid::new_v4()
        ));
        let listener =
            std::os::unix::net::UnixListener::bind(&socket_path).expect("bind test VMM socket");
        listener
            .set_nonblocking(true)
            .expect("make test VMM socket nonblocking");
        let process = ManagedProcess::new(
            Command::new("sleep")
                .arg("30")
                .spawn()
                .expect("spawn test VMM process"),
        );
        let process_for_liveness_check = process.clone();
        let process_for_assertion = process.clone();
        let (request_tx, request_rx) = std::sync::mpsc::sync_channel::<
            Result<(tarit_vmm_client::ApiRequest, bool), String>,
        >(1);
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // macOS hands out accepted sockets in the listener's
                        // nonblocking mode; the request may not be there yet.
                        stream
                            .set_nonblocking(false)
                            .expect("make accepted test VMM stream blocking");
                        let mut length = [0; 4];
                        stream.read_exact(&mut length).expect("read request length");
                        let mut body = vec![0; u32::from_be_bytes(length) as usize];
                        stream.read_exact(&mut body).expect("read request body");
                        let request = serde_json::from_slice(&body).expect("decode request");
                        let child_alive = process_for_liveness_check
                            .owned_child()
                            .lock()
                            .expect("lock child")
                            .try_wait()
                            .expect("inspect child")
                            .is_none();
                        let response =
                            serde_json::to_vec(&tarit_vmm_client::ApiResponse::Ok).unwrap();
                        stream
                            .write_all(&(response.len() as u32).to_be_bytes())
                            .expect("write response length");
                        stream.write_all(&response).expect("write response body");
                        stream.flush().expect("flush response");
                        request_tx
                            .send(Ok((request, child_alive)))
                            .expect("record request");
                        return;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            request_tx
                                .send(Err("timed out waiting for VMM request".into()))
                                .expect("record timeout");
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => {
                        request_tx
                            .send(Err(error.to_string()))
                            .expect("record accept error");
                        return;
                    }
                }
            }
        });
        let vm = RunningVm::new(process.pid, socket_path.clone(), process, None);
        let supervisor = VmmSupervisor::new(supervisor_config(&root));

        supervisor.teardown_vm(Uuid::new_v4(), &vm).unwrap();

        let (request, child_alive) = request_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("teardown must contact the VMM")
            .expect("test VMM server must receive a request");
        assert!(
            matches!(request, tarit_vmm_client::ApiRequest::Stop),
            "teardown must send Stop before killing the VMM, got {request:?}"
        );
        assert!(
            child_alive,
            "the VMM process must still be alive when it receives Stop"
        );
        server.join().expect("join test VMM server");
        assert!(
            process_for_assertion
                .owned_child()
                .lock()
                .expect("lock child")
                .try_wait()
                .expect("inspect child")
                .is_some(),
            "teardown must reap the VMM process"
        );

        let _ = std::fs::remove_file(socket_path);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn admission_gate_rejects_refill_after_shutdown_between_planning_and_create() {
        use std::sync::{Arc, Barrier};

        let gate = Arc::new(VmAdmissionGate::default());
        let planned = Arc::new(Barrier::new(2));
        let release_create = Arc::new(Barrier::new(2));
        let created = Arc::new(AtomicBool::new(false));
        let worker_gate = Arc::clone(&gate);
        let worker_planned = Arc::clone(&planned);
        let worker_release = Arc::clone(&release_create);
        let worker_created = Arc::clone(&created);

        let refill = std::thread::spawn(move || {
            worker_planned.wait();
            worker_release.wait();
            worker_gate
                .admit(|| worker_created.store(true, Ordering::Release))
                .unwrap_err()
        });

        planned.wait();
        gate.close();
        release_create.wait();

        assert!(matches!(
            refill.join().unwrap(),
            OrchError::Overloaded { .. }
        ));
        assert!(
            !created.load(Ordering::Acquire),
            "a refill planned before shutdown must not create a VMM after admission closes"
        );
    }

    #[test]
    fn admission_gate_admits_concurrent_operations_and_close_drains_them() {
        let gate = Arc::new(VmAdmissionGate::default());
        let slow_resume = gate.enter().unwrap();

        let (admitted_tx, admitted_rx) = mpsc::channel();
        let worker_gate = Arc::clone(&gate);
        let concurrent = thread::spawn(move || {
            let _create = worker_gate.enter().unwrap();
            admitted_tx.send(()).unwrap();
        });
        admitted_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("an in-flight operation must not serialize other admissions");
        concurrent.join().unwrap();

        let closed = Arc::new(AtomicBool::new(false));
        let closer_gate = Arc::clone(&gate);
        let closer_closed = Arc::clone(&closed);
        let closer = thread::spawn(move || {
            closer_gate.close();
            closer_closed.store(true, Ordering::Release);
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !gate.is_closed() {
            assert!(
                Instant::now() < deadline,
                "close must mark admission closed"
            );
            thread::sleep(Duration::from_millis(1));
        }
        assert!(matches!(gate.enter(), Err(OrchError::Overloaded { .. })));
        assert!(
            !closed.load(Ordering::Acquire),
            "close must wait for the in-flight operation"
        );

        drop(slow_resume);
        closer.join().unwrap();
        assert!(closed.load(Ordering::Acquire));
        assert!(matches!(gate.enter(), Err(OrchError::Overloaded { .. })));
    }

    #[test]
    fn snapshot_reservation_accounts_for_the_actual_restored_overlay() {
        let root = PathBuf::from(format!(
            "target/restored-overlay-reservation-{}",
            Uuid::new_v4()
        ));
        let supervisor = VmmSupervisor::new(supervisor_config(&root));
        let id = Uuid::new_v4();
        let restored = PathBuf::from(
            supervisor.restore_overlay_path_for_snapshot(id, &root.join("source.snap")),
        );
        std::fs::create_dir_all(restored.parent().unwrap()).unwrap();
        std::fs::write(&restored, vec![0x5a; 1024 * 1024]).unwrap();
        assert!(!Path::new(&supervisor.overlay_path_for(id)).exists());
        let allocated = std::fs::metadata(&restored).unwrap().blocks() * 512;
        assert!(allocated > 0);
        let baseline = supervisor.reserve_snapshot_space(id, 1, None).unwrap();
        let base_bytes = supervisor.refresh_disk_pressure().unwrap().reserved_bytes;
        drop(baseline);
        let reservation = supervisor
            .reserve_snapshot_space(id, 1, Some(&restored))
            .unwrap();
        let reserved = supervisor.refresh_disk_pressure().unwrap().reserved_bytes;
        assert!(
            reserved >= base_bytes + allocated,
            "restored disk copy and integrity data must add to RAM reservation"
        );
        drop(reservation);
        assert_eq!(
            supervisor.refresh_disk_pressure().unwrap().reserved_bytes,
            0
        );
        std::fs::remove_file(&restored).unwrap();
        assert!(
            supervisor
                .reserve_snapshot_space(id, 1, Some(&restored))
                .is_err(),
            "missing expected overlay must not silently reserve zero bytes"
        );
    }

    #[test]
    fn every_rootfs_uses_a_private_vm_overlay() {
        let supervisor = test_supervisor();
        let id = Uuid::parse_str("018f9f4d-07f5-7cc6-a1fd-111111111111").unwrap();
        let cfg = spawn_config(true, Some(PathBuf::from("/rootfs.ext4")));
        let expected = supervisor.overlay_path_for(id);

        assert_eq!(
            supervisor.runtime_layout_for_config(id, &cfg).overlay_path,
            Some(expected.clone())
        );

        let vmm_config = build_vmm_config(&cfg, None, &[], Some(expected.clone()), &[]);
        assert_eq!(vmm_config.volumes.len(), 1);
        assert_eq!(vmm_config.volumes[0].overlay, Some(expected));
        assert!(!vmm_config.volumes[0].read_only);
        assert!(vmm_config.kernel.cmdline.contains("root=/dev/vda ro"));

        let configured_rw = spawn_config(false, Some(PathBuf::from("/rootfs.ext4")));
        assert_eq!(
            supervisor
                .runtime_layout_for_config(id, &configured_rw)
                .overlay_path,
            Some(supervisor.overlay_path_for(id))
        );
        let rw_config = build_vmm_config(
            &configured_rw,
            None,
            &[],
            supervisor
                .runtime_layout_for_config(id, &configured_rw)
                .overlay_path,
            &[],
        );
        assert!(rw_config.kernel.cmdline.contains("root=/dev/vda rw"));
    }

    #[test]
    fn a_root_disk_is_mounted_without_inode_table_initialization_only_if_it_has_any() {
        let dir = std::env::temp_dir().join(format!("tarit-itable-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let disk = |name: &str, magic: u16, ro_compat: u32| {
            let mut bytes = vec![0u8; 4096];
            bytes[1024 + 0x38..1024 + 0x3a].copy_from_slice(&magic.to_le_bytes());
            bytes[1024 + 0x64..1024 + 0x68].copy_from_slice(&ro_compat.to_le_bytes());
            let path = dir.join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        };
        let boot = |cmdline: &str, disk: &Path| {
            let mut cmdline = cmdline.to_string();
            skip_inode_table_init(&mut cmdline, disk);
            cmdline
        };
        let ext4 = disk("ext4", 0xef53, 0x400);
        let flags = "root=/dev/vda rootflags=noinit_itable";

        let default = boot(DEFAULT_CMDLINE, &ext4);
        assert_eq!(default, DEFAULT_CMDLINE.replace("root=/dev/vda", flags));
        assert_eq!(
            boot("ro root=/dev/vda", &disk("gdt", 0xef53, 0x10)),
            format!("ro {flags}")
        );
        // Arguments of the guest's init are not kernel options.
        assert_eq!(
            boot("root=/dev/vda ro -- root=/dev/vda", &ext4),
            format!("{flags} ro -- root=/dev/vda")
        );
        for unchanged in [
            "console=ttyS0 panic=1",
            "root=/dev/vda1 rw",
            "root=/dev/vdab",
            "xroot=/dev/vda",
            "root=/dev/vda rootflags=noatime rw",
            "console=ttyS0 -- root=/dev/vda",
            "",
        ] {
            assert_eq!(boot(unchanged, &ext4), unchanged);
        }
        // Another file system would refuse the option and not mount at all.
        let short = dir.join("short");
        std::fs::write(&short, b"x").unwrap();
        for other in [
            disk("ext2", 0xef53, 0x1),
            disk("xfs", 0, 0x400),
            short,
            dir.join("missing"),
        ] {
            assert_eq!(boot(DEFAULT_CMDLINE, &other), DEFAULT_CMDLINE);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn persistent_volume_is_opened_once_and_rendered_as_an_inherited_descriptor() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/runtime-volume-{}", Uuid::new_v4()));
        let config = supervisor_config(&root);
        let provider = tarit_volume::LocalBlockProvider::open(
            config.images_dir.join("volumes"),
            config.host_id.clone(),
            16 * 1024 * 1024,
        )
        .unwrap();
        let volume_id = Uuid::new_v4();
        provider
            .create(
                tarit_volume::BackingName::legacy(volume_id),
                4 * 1024 * 1024,
            )
            .unwrap();
        let supervisor = VmmSupervisor::new(config);
        let mut cfg = spawn_config(false, None);
        cfg.data_volumes.push(VmDataVolumeConfig {
            id: volume_id,
            provider: "local_block".into(),
            size_bytes: 4 * 1024 * 1024,
            read_only: false,
            generation: 1,
            backing_key: None,
        });

        let runtime = supervisor
            .prepare_runtime(Uuid::new_v4(), &cfg, "/unused.cow".into(), None)
            .unwrap();
        assert_eq!(runtime.data_volumes.len(), 1);
        let raw_fd = runtime.data_volumes[0].file.as_raw_fd();
        assert_ne!(
            unsafe { libc::fcntl(raw_fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        let vmm = build_vmm_config(&runtime.vm_config, None, &[], None, &runtime.data_volumes);
        assert_eq!(vmm.volumes.len(), 1);
        assert_eq!(vmm.volumes[0].path, format!("volume:{volume_id}"));
        assert_eq!(vmm.volumes[0].inherited_fd, Some(raw_fd));
        assert!(!vmm.volumes[0]
            .path
            .contains(root.to_string_lossy().as_ref()));

        drop(runtime);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn jailed_restore_layout_uses_a_unique_overlay_path() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/restore-layout-{}", Uuid::new_v4()));
        let mut config = supervisor_config(&root);
        config.vm_jail = Some(crate::config::VmJailConfig {
            base_dir: root.join("jails"),
            uid_base: 20_000,
            gid_base: 30_000,
            id_count: 4,
            profile: crate::config::SUPPORTED_VM_JAIL_PROFILE.into(),
            seccomp: true,
            pid_namespace: true,
            network_namespace: true,
        });
        let supervisor = VmmSupervisor::new(config);
        let id = Uuid::new_v4();
        let cfg = spawn_config(true, Some(PathBuf::from("/rootfs.ext4")));
        let normal = supervisor.runtime_layout_for_config(id, &cfg);
        let restored = supervisor.runtime_layout_for_restore_config(id, &cfg);
        assert_ne!(normal.overlay_path, restored.overlay_path);
        assert!(restored
            .overlay_path
            .as_deref()
            .is_some_and(|path| path.ends_with(&format!("/assets/restored-rootfs-{id}.cow"))));

        let next_id = Uuid::new_v4();
        let next_restored = supervisor.runtime_layout_for_restore_config(next_id, &cfg);
        assert_ne!(restored.overlay_path, next_restored.overlay_path);

        let snapshot_overlay = supervisor
            .restore_overlay_path_for_snapshot(id, Path::new("/private/snapshot-handle.ram"));
        assert!(supervisor.is_valid_restore_overlay_path(id, Path::new(&snapshot_overlay)));
        assert!(!supervisor.is_valid_restore_overlay_path(
            id,
            &root.join(format!(
                "jails/tarit-{id}/assets/restored-rootfs-{id}-BAD.cow"
            ))
        ));
        assert!(!supervisor.is_valid_restore_overlay_path(
            id,
            &root.join(format!(
                "jails/tarit-{id}/elsewhere/restored-rootfs-{id}-0123456789abcdef.cow"
            ))
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A supervisor over a fresh directory, jailed or not.
    fn supervisor_with_overlays(name: &str, jailed: bool) -> (PathBuf, VmmSupervisor) {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/{name}-{}", Uuid::new_v4()));
        let mut config = supervisor_config(&root);
        config.disk_pressure.artifact_min_age_secs = 0;
        config.vm_jail = jailed.then(|| crate::config::VmJailConfig {
            base_dir: root.join("jails"),
            uid_base: 20_000,
            gid_base: 30_000,
            id_count: 4,
            profile: crate::config::SUPPORTED_VM_JAIL_PROFILE.into(),
            seccomp: true,
            pid_namespace: false,
            network_namespace: false,
        });
        (root, VmmSupervisor::new(config))
    }

    #[test]
    fn a_pool_clone_keeps_its_disk_where_its_record_says() {
        for jailed in [false, true] {
            let (root, supervisor) = supervisor_with_overlays("clone-disk", jailed);
            let id = Uuid::new_v4();
            let cfg = spawn_config(false, Some(PathBuf::from("/rootfs.ext4")));
            let snapshot = Path::new("/snapshots/golden.ram");
            // What a create that claims the clone records, and what a restart
            // expects of that record.
            let recorded = supervisor.runtime_layout_for_config(id, &cfg);
            assert_eq!(
                Some(supervisor.restored_overlay_path(SpawnPurpose::Refill, id, snapshot)),
                recorded.overlay_path
            );
            let restored = supervisor.runtime_layout_for_snapshot_restore(id, &cfg, snapshot);
            assert_eq!(
                Some(supervisor.restored_overlay_path(SpawnPurpose::Live, id, snapshot)),
                restored.overlay_path
            );
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn no_vmm_is_asked_to_restore_onto_the_disk_path_its_snapshot_saved() {
        let cfg = spawn_config(false, Some(PathBuf::from("/rootfs.ext4")));
        let snapshot = Path::new("/snapshots/golden.ram");
        for jailed in [false, true] {
            let (root, supervisor) = supervisor_with_overlays("golden-disk", jailed);
            let (golden, id) = (Uuid::new_v4(), Uuid::new_v4());
            // The VMM knows only the path it sees, which in a jail starts at
            // the root of that jail.
            let seen = |vm: Uuid, path: String| match &supervisor.jails {
                Some(jails) => jail_guest_path(&jails.root_for(vm), Path::new(&path)).unwrap(),
                None => path,
            };
            let clone = seen(
                id,
                supervisor.restored_overlay_path(SpawnPurpose::Refill, id, snapshot),
            );
            assert_ne!(
                clone,
                seen(golden, supervisor.golden_overlay_path_for(golden))
            );
            // A VM started from a snapshot of that clone, or of a cold boot.
            let restored = supervisor.restored_overlay_path(SpawnPurpose::Live, id, snapshot);
            assert_ne!(seen(id, restored), clone);
            assert_eq!(
                clone,
                seen(
                    id,
                    supervisor
                        .runtime_layout_for_config(id, &cfg)
                        .overlay_path
                        .unwrap()
                )
            );
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn a_disk_an_older_taritd_named_after_its_snapshot_is_still_found() {
        let (root, supervisor) = supervisor_with_overlays("older-clone-disk", false);
        let (id, other) = (Uuid::new_v4(), Uuid::new_v4());
        let recorded = PathBuf::from(supervisor.overlay_path_for(id));
        let restored = |id, snapshot: &str| {
            PathBuf::from(supervisor.restore_overlay_path_for_snapshot(id, Path::new(snapshot)))
        };
        std::fs::write(restored(other, "golden"), b"another VM's").unwrap();
        assert_eq!(supervisor.live_overlay_path(id, &recorded), recorded);
        std::fs::write(restored(id, "golden"), b"its own").unwrap();
        assert_eq!(
            supervisor.live_overlay_path(id, &recorded),
            restored(id, "golden")
        );
        // Two candidates: never guess which disk belongs in a snapshot.
        std::fs::write(restored(id, "newer"), b"ambiguous").unwrap();
        assert_eq!(supervisor.live_overlay_path(id, &recorded), recorded);
        std::fs::write(&recorded, b"as recorded").unwrap();
        assert_eq!(supervisor.live_overlay_path(id, &recorded), recorded);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_sweep_removes_a_dead_restored_vms_disk_and_keeps_a_live_ones() {
        let (root, supervisor) = supervisor_with_overlays("restored-disk-gc", false);
        let (dead, live, recorded) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let disk = |id| {
            let path = PathBuf::from(
                supervisor.restore_overlay_path_for_snapshot(id, Path::new("golden")),
            );
            std::fs::write(&path, b"upper").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            path
        };
        let paths = [disk(dead), disk(live), disk(recorded)];
        // One is protected by this process's registry, one by its record.
        supervisor.register_artifact_owner(live).unwrap();
        let references = || ArtifactReferences {
            active_vm_ids: HashSet::from([recorded]),
            ..ArtifactReferences::default()
        };
        let report = supervisor.sweep_owned_artifacts(references()).unwrap();
        assert_eq!(report.removed_files, 1);
        assert_eq!(
            paths.each_ref().map(|path| path.exists()),
            [false, true, true]
        );
        supervisor.release_artifact_owner(live).unwrap();
        supervisor.sweep_owned_artifacts(references()).unwrap();
        assert_eq!(
            paths.each_ref().map(|path| path.exists()),
            [false, false, true]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn jailed_snapshot_restore_passes_an_absolute_overlay_to_vmm() {
        let jail_root = Path::new("/worker/jails/123/root");
        let host_overlay = jail_root.join("assets/restored-rootfs-123.cow");
        assert_eq!(
            jail_guest_path(jail_root, &host_overlay).unwrap(),
            "/assets/restored-rootfs-123.cow"
        );
        assert!(jail_guest_path(jail_root, Path::new("/worker/other.cow")).is_err());
    }

    #[test]
    fn cgroup_limits_follow_exact_reserved_shape() {
        let root = PathBuf::from(format!("target/cgroup-args-{}", Uuid::new_v4()));
        let mut config = supervisor_config(&root);
        config.vm_cgroup_parent = Some("/sys/fs/cgroup/tarit".into());
        config.vm_io_quota = crate::config::VmIoQuotaConfig {
            read_bps_max: Some(1_048_576),
            write_bps_max: Some(2_097_152),
            read_iops_max: None,
            write_iops_max: None,
        };
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("rootfs"), vec![0u8; 4096]).unwrap();
        let supervisor = VmmSupervisor::new(config);
        let id = Uuid::new_v4();
        let spawn_cfg = spawn_config(false, Some(root.join("rootfs")));
        let runtime = supervisor
            .prepare_runtime(id, &spawn_cfg, supervisor.overlay_path_for(id), None)
            .unwrap();
        for (vcpus, memory_mib, cpu, memory) in [
            (1, 256, "1000m", "640M"),
            (2, 512, "2000m", "1024M"),
            (8, 4096, "8000m", "6400M"),
        ] {
            let args = supervisor
                .cgroup_args(id, ResourceShape::new(vcpus, memory_mib), &runtime)
                .unwrap();
            let path_index = args.iter().position(|arg| arg == "--cgroup").unwrap();
            let cpu_index = args
                .iter()
                .position(|arg| arg == "--cgroup-cpu-max")
                .unwrap();
            let memory_index = args
                .iter()
                .position(|arg| arg == "--cgroup-memory-max")
                .unwrap();
            assert_eq!(
                args[path_index + 1],
                format!("/sys/fs/cgroup/tarit/tarit-{id}")
            );
            assert_eq!(args[cpu_index + 1], cpu);
            assert_eq!(args[memory_index + 1], memory);
            #[cfg(target_os = "linux")]
            {
                let io_index = args
                    .iter()
                    .position(|arg| arg == "--cgroup-io-max")
                    .unwrap();
                assert!(args[io_index + 1].contains("rbps=1048576"));
                assert!(args[io_index + 1].contains("wbps=2097152"));
                assert_eq!(
                    args[io_index + 1].lines().count(),
                    1,
                    "base and overlay on the same backing device must be deduplicated"
                );
            }
            #[cfg(not(target_os = "linux"))]
            assert!(args.iter().all(|arg| arg != "--cgroup-io-max"));
        }
    }

    #[test]
    fn readoption_limits_data_only_volume_devices_and_keeps_vm_on_missing_backing() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/readopt-volume-{}", Uuid::new_v4()));
        let mut config = supervisor_config(&root);
        config.vm_io_quota.read_bps_max = Some(1048576);
        let provider = tarit_volume::LocalBlockProvider::open(
            config.images_dir.join("volumes"),
            config.host_id.clone(),
            16 * 1024 * 1024,
        )
        .unwrap();
        let volume_id = Uuid::new_v4();
        provider
            .create(
                tarit_volume::BackingName::legacy(volume_id),
                4 * 1024 * 1024,
            )
            .unwrap();
        let supervisor = VmmSupervisor::new(config);
        let id = Uuid::new_v4();
        let mut record = restart_record(&supervisor, id, &supervisor.socket_path_for(id));
        record.rootfs_path = None;
        record.runtime_layout =
            Some(supervisor.runtime_layout_for_config(id, &spawn_config(false, None)));
        let volume = VmDataVolumeConfig {
            id: volume_id,
            provider: "local_block".into(),
            size_bytes: 4 * 1024 * 1024,
            read_only: false,
            generation: 1,
            backing_key: None,
        };
        assert_eq!(
            supervisor.readopted_cgroup_io_max(&record, &[]).unwrap(),
            None
        );
        let prepared = supervisor
            .prepare_data_volumes(std::slice::from_ref(&volume))
            .unwrap();
        let device = cgroup_device_number(&prepared[0].file.metadata().unwrap()).unwrap();
        let limits = supervisor
            .readopted_cgroup_io_max(&record, std::slice::from_ref(&volume))
            .unwrap()
            .unwrap();
        assert_eq!(limits, format!("{device} rbps=1048576"));
        let mut missing = volume;
        missing.id = Uuid::new_v4();
        assert_eq!(
            supervisor
                .readopted_cgroup_io_max(&record, &[missing])
                .unwrap(),
            None
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restart_reapplies_new_and_reduced_cgroup_quotas() {
        let root = PathBuf::from(format!("target/cgroup-readopt-limits-{}", Uuid::new_v4()));
        let cgroup_parent = root.join("cgroups");
        std::fs::create_dir_all(&cgroup_parent).unwrap();
        let mut config = supervisor_config(&root);
        config.vm_cgroup_parent = Some(cgroup_parent.display().to_string());
        config.vm_cgroup_pids_max = 128;
        config.vm_io_quota = crate::config::VmIoQuotaConfig {
            read_bps_max: Some(1_048_576),
            write_bps_max: Some(2_097_152),
            read_iops_max: None,
            write_iops_max: None,
        };
        let supervisor = VmmSupervisor::new(config);
        let id = Uuid::new_v4();
        let rootfs = root.join("rootfs");
        let overlay = PathBuf::from(supervisor.overlay_path_for(id));
        std::fs::create_dir_all(overlay.parent().unwrap()).unwrap();
        std::fs::write(&rootfs, b"rootfs").unwrap();
        std::fs::write(&overlay, b"overlay").unwrap();
        let child = supervisor.exact_vm_cgroup_path(id).unwrap();
        std::fs::create_dir(&child).unwrap();
        for (key, value) in [
            ("cgroup.procs", "4242"),
            ("cpu.max", "900000 100000"),
            ("cpu.weight", "999"),
            ("memory.max", "2147483648"),
            ("pids.max", "999"),
            ("io.weight", "999"),
            ("io.max", "0:0 rbps=9999999 wbps=9999999"),
        ] {
            std::fs::write(child.join(key), value).unwrap();
        }
        let mut record = restart_record(&supervisor, id, &supervisor.socket_path_for(id));
        record.vcpus = 2;
        record.memory_mib = 512;
        record.rootfs_path = Some(rootfs.display().to_string());
        record.runtime_layout = Some(
            supervisor.runtime_layout_for_config(id, &spawn_config(true, Some(rootfs.clone()))),
        );

        supervisor
            .reconcile_readopted_cgroup(&record, 4242, &[])
            .unwrap();

        assert_eq!(
            std::fs::read_to_string(child.join("cpu.max")).unwrap(),
            "200000 100000"
        );
        assert_eq!(
            std::fs::read_to_string(child.join("cpu.weight")).unwrap(),
            "100"
        );
        assert_eq!(
            std::fs::read_to_string(child.join("memory.max")).unwrap(),
            (1024_u64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            std::fs::read_to_string(child.join("pids.max")).unwrap(),
            "128"
        );
        assert_eq!(
            std::fs::read_to_string(child.join("io.weight")).unwrap(),
            "100"
        );
        let io_max = std::fs::read_to_string(child.join("io.max")).unwrap();
        assert!(io_max.contains("rbps=1048576"));
        assert!(io_max.contains("wbps=2097152"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cgroup_recovery_rejects_unsafe_paths_and_missing_controls() {
        let root = PathBuf::from(format!("target/cgroup-readopt-unsafe-{}", Uuid::new_v4()));
        let cgroup_parent = root.join("cgroups");
        let outside = root.join("outside");
        std::fs::create_dir_all(&cgroup_parent).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("cgroup.procs"), "4242").unwrap();
        let mut config = supervisor_config(&root);
        config.vm_cgroup_parent = Some(cgroup_parent.display().to_string());
        let supervisor = VmmSupervisor::new(config);
        let id = Uuid::new_v4();
        let child = supervisor.exact_vm_cgroup_path(id).unwrap();
        std::os::unix::fs::symlink(&outside, &child).unwrap();

        let unsafe_error = validate_owned_vm_cgroup(&cgroup_parent, &child, id, 4242).unwrap_err();
        assert_eq!(unsafe_error.kind(), std::io::ErrorKind::PermissionDenied);

        std::fs::remove_file(&child).unwrap();
        std::fs::create_dir(&child).unwrap();
        std::fs::write(child.join("cgroup.procs"), "4242").unwrap();
        let record = restart_record(&supervisor, id, &supervisor.socket_path_for(id));
        let missing_error = supervisor
            .reconcile_readopted_cgroup(&record, 4242, &[])
            .unwrap_err();
        assert!(missing_error.to_string().contains("cpu.max"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cgroup_recovery_supports_io_weight_io_max_and_cpuset_verification() {
        let root = PathBuf::from(format!(
            "target/cgroup-readopt-full-plan-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        for (key, value) in [
            ("cpu.max", "900000 100000"),
            ("cpu.weight", "999"),
            ("memory.max", "2147483648"),
            ("pids.max", "999"),
            ("io.weight", "999"),
            ("io.max", "8:0 rbps=9999999"),
            ("cpuset.cpus", "2-3"),
            ("cpuset.mems", "1"),
        ] {
            std::fs::write(root.join(key), value).unwrap();
        }
        let plan = CgroupLimitPlan {
            cpu_max: Some("200000 100000".into()),
            cpu_weight: Some(100),
            memory_max: Some(1_073_741_824),
            pids_max: Some(128),
            io_weight: Some(100),
            io_max: Some("8:0 rbps=1048576".into()),
            cpuset_cpus: Some("0-1".into()),
            cpuset_mems: Some("0".into()),
        };

        apply_and_verify_cgroup_limits(&root, &plan).unwrap();

        for (key, expected) in plan.entries() {
            let actual = std::fs::read_to_string(root.join(key)).unwrap();
            assert!(cgroup_value_matches(key, &expected, &actual));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cgroup_recovery_clears_obsolete_io_limits() {
        let root = PathBuf::from(format!("target/cgroup-readopt-clear-io-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        for (key, value) in [
            ("cpu.max", "200000 100000"),
            ("cpu.weight", "100"),
            ("memory.max", "1073741824"),
            ("pids.max", "128"),
            ("io.max", "8:0 rbps=1048576 wbps=2097152"),
        ] {
            std::fs::write(root.join(key), value).unwrap();
        }
        let plan = CgroupLimitPlan {
            cpu_max: Some("200000 100000".into()),
            cpu_weight: Some(100),
            memory_max: Some(1_073_741_824),
            pids_max: Some(128),
            ..CgroupLimitPlan::default()
        };

        apply_and_verify_cgroup_limits(&root, &plan).unwrap();

        let io_max = std::fs::read_to_string(root.join("io.max")).unwrap();
        assert!(io_max.contains("rbps=max"));
        assert!(io_max.contains("wbps=max"));
        assert!(io_limits_match_exact("", &io_max));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_adoption_recovery_fences_the_identified_vmm() {
        let root = PathBuf::from(format!(
            "target/readopt-fence-cgroup-failure-{}",
            Uuid::new_v4()
        ));
        let supervisor = VmmSupervisor::new(supervisor_config(&root));
        let id = Uuid::new_v4();
        supervisor.protect_artifact_owner(id).unwrap();
        let process = ManagedProcess::new(Command::new("sleep").arg("30").spawn().unwrap());
        let pid = process.pid;
        let vm = RunningVm::new(pid, PathBuf::new(), process, None);

        let failure = supervisor.fence_readopt_failure(
            id,
            &vm,
            "injected cgroup reapplication failure".into(),
        );

        assert!(matches!(failure, ReadoptFailure::Unadoptable(_)));
        assert_ne!(unsafe { libc::kill(pid as libc::pid_t, 0) }, 0);
        assert!(!supervisor.artifact_owners.lock().unwrap().contains_key(&id));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn exact_cgroup_cleanup_removes_only_the_vm_child() {
        let parent = PathBuf::from(format!("target/cgroup-cleanup-{}", Uuid::new_v4()));
        let mut config = supervisor_config(&parent);
        config.vm_cgroup_parent = Some(parent.display().to_string());
        let supervisor = VmmSupervisor::new(config);
        let id = Uuid::new_v4();
        let child = supervisor.exact_vm_cgroup_path(id).unwrap();
        std::fs::create_dir_all(&child).unwrap();

        remove_dir_if_present(&child).unwrap();

        assert!(!child.exists());
        assert!(parent.exists(), "operator-owned cgroup parent was removed");
        remove_dir_if_present(&child).unwrap();
        std::fs::remove_dir_all(parent).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn warm_priority_keeps_the_pid_in_its_exact_limited_cgroup() {
        let parent = PathBuf::from(format!("target/cgroup-priority-{}", Uuid::new_v4()));
        let shared_refill = parent.join("shared-refill");
        let mut config = supervisor_config(&parent);
        config.vm_cgroup_parent = Some(parent.display().to_string());
        config.warm_pool.refill_cgroup.path = Some(shared_refill.clone());
        config.warm_pool.refill_cgroup.cpu_weight = 200;
        let supervisor = VmmSupervisor::new(config);
        let id = Uuid::new_v4();
        let child = supervisor.exact_vm_cgroup_path(id).unwrap();
        std::fs::create_dir_all(&child).unwrap();
        std::fs::write(child.join("cpu.weight"), "100").unwrap();

        supervisor.configure_refill_cgroup(id, 4242).unwrap();
        assert_eq!(
            std::fs::read_to_string(child.join("cpu.weight")).unwrap(),
            "200"
        );
        assert!(
            !shared_refill.exists(),
            "refill moved the VM out of its exact limited cgroup"
        );
        assert!(
            !child.join("cgroup.procs").exists(),
            "priority changes must not rewrite cgroup membership"
        );

        supervisor.configure_leased_cgroup(id, 4242);
        assert_eq!(
            std::fs::read_to_string(child.join("cpu.weight")).unwrap(),
            "100"
        );
        std::fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn overlay_path_for_config_is_absent_without_rootfs() {
        let supervisor = test_supervisor();
        let id = Uuid::parse_str("018f9f4d-07f5-7cc6-a1fd-222222222222").unwrap();

        assert_eq!(
            supervisor
                .runtime_layout_for_config(id, &spawn_config(true, None))
                .overlay_path,
            None
        );
    }

    #[test]
    fn stop_all_commits_successful_transitions_before_returning_mixed_failure() {
        let stopped_id = Uuid::new_v4();
        let retained_id = Uuid::new_v4();
        let mut transitions = ShutdownTransitions::default();

        assert!(transitions.running(stopped_id, Ok(())));
        assert!(!transitions.running(
            retained_id,
            Err(OrchError::Internal(
                "simulated retained network allocation".into()
            ))
        ));
        assert!(transitions.warm(Uuid::new_v4(), Ok(())));
        transitions.booting(Uuid::new_v4(), SpawnPurpose::Live, Ok(()));

        let failure = transitions
            .finish()
            .expect_err("a retained VM must make stop_all fail after successes commit");
        assert_eq!(failure.summary.running_ids, vec![stopped_id]);
        assert_eq!(failure.summary.running, 1);
        assert_eq!(failure.summary.warm, 1);
        assert_eq!(failure.summary.booting, 1);
        assert!(failure.error.to_string().contains(&retained_id.to_string()));
    }

    #[test]
    fn stop_all_waits_for_cancelled_provisioning_cleanup_before_transitioning_booting_vm() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let process = ManagedProcess::new(Command::new("true").spawn().unwrap());
        let control = supervisor
            .track_booting(
                id,
                PathBuf::from("booting.sock"),
                process.clone(),
                SpawnPurpose::Live,
            )
            .unwrap();
        let task_control = Arc::clone(&control);
        let (cleanup_started_tx, cleanup_started_rx) = mpsc::channel();
        let (allow_cleanup_tx, allow_cleanup_rx) = mpsc::channel();
        let task = thread::spawn(move || {
            task_control.wait_for_cancellation();
            cleanup_started_tx.send(()).unwrap();
            allow_cleanup_rx.recv().unwrap();
            process.kill_wait().unwrap();
            task_control.complete(Ok(()));
        });

        let (stop_done_tx, stop_done_rx) = mpsc::channel();
        let stop_supervisor = Arc::clone(&supervisor);
        let stopper = thread::spawn(move || {
            stop_done_tx.send(stop_supervisor.stop_all()).unwrap();
        });

        cleanup_started_rx.recv().unwrap();
        assert!(stop_done_rx.try_recv().is_err());

        allow_cleanup_tx.send(()).unwrap();
        let summary = stop_done_rx.recv().unwrap().unwrap();
        assert_eq!(summary.booting_ids, vec![id]);
        assert_eq!(summary.booting, 1);
        stopper.join().unwrap();
        task.join().unwrap();
    }

    fn assert_boot_failed_for_all_waiters(control: &Arc<BootControl>) {
        let (tx, rx) = mpsc::channel();
        for _ in 0..3 {
            let control = Arc::clone(control);
            let tx = tx.clone();
            thread::spawn(move || tx.send(control.wait_for_completion()).unwrap());
        }
        for _ in 0..3 {
            assert!(rx
                .recv_timeout(Duration::from_secs(3))
                .expect("boot waiter hung")
                .is_err());
        }
    }

    #[test]
    fn early_cgroup_failure_completes_cold_and_restore_boots_and_releases_refills() {
        for restore in [false, true] {
            let mut supervisor = test_supervisor();
            Arc::get_mut(&mut supervisor)
                .unwrap()
                .config
                .vm_cgroup_parent = Some("target/test-cgroup".into());
            let id = Uuid::new_v4();
            let mut ticket = test_runtime()
                .block_on(supervisor.begin_boot_with_registration(
                    id,
                    SpawnPurpose::Refill,
                    ResourceShape::new(1, 256),
                    || async { Ok(()) },
                ))
                .unwrap();
            let control = Arc::clone(&ticket.control);
            // Exercise the real checked-limit early return before child spawn.
            ticket.shape.memory_mib = u64::MAX;
            let shape = ticket.shape;
            let mut cfg = spawn_config(false, Some(supervisor.config.rootfs.clone()));
            cfg.memory_mib = u64::MAX;
            let result = if restore {
                supervisor
                    .spawn_and_restore(
                        ticket,
                        "unused-snapshot",
                        RestoreOverlay::None,
                        &cfg,
                        shape,
                        None,
                        false,
                    )
                    .map(|(booted, _)| booted)
            } else {
                supervisor.boot_vm(ticket, &cfg)
            };
            assert!(result
                .err()
                .unwrap()
                .to_string()
                .contains("memory cgroup limit overflow"));
            assert_boot_failed_for_all_waiters(&control);
            // Cleaned here, so a later DELETE/stop-all owes nothing.
            assert!(matches!(
                control.outcome(),
                Some(BootCompletion::FailedCleaned(_))
            ));
            assert!(!supervisor.has_retained_boot(id));
            assert!(!supervisor.scheduler.is_reserved(id));
            assert!(!supervisor.artifact_owners.lock().unwrap().contains_key(&id));
            supervisor.stop_all().unwrap();
        }
    }

    /// The restore disk writer overlaps network provisioning and the VMM
    /// spawn. A failure inside the spawn step must cancel and join it before
    /// any cleanup removes the jail/overlay it is writing into.
    #[test]
    fn restore_failure_inside_vmm_spawn_joins_overlay_writer_before_cleanup() {
        let mut supervisor = test_supervisor();
        Arc::get_mut(&mut supervisor)
            .unwrap()
            .config
            .vm_cgroup_parent = Some("target/test-cgroup".into());
        let dir = PathBuf::from(format!("target/overlay-spawn-fail-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source");
        std::fs::write(&source, vec![7u8; 4 * 1024 * 1024]).unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).unwrap();
        let id = Uuid::new_v4();
        let mut ticket = test_runtime()
            .block_on(supervisor.begin_boot_with_registration(
                id,
                SpawnPurpose::Refill,
                ResourceShape::new(1, 256),
                || async { Ok(()) },
            ))
            .unwrap();
        // The checked-limit failure happens inside the VMM spawn step, after
        // the writer has started.
        ticket.shape.memory_mib = u64::MAX;
        let shape = ticket.shape;
        let mut cfg = spawn_config(false, Some(supervisor.config.rootfs.clone()));
        cfg.memory_mib = u64::MAX;
        TEST_UNJOINED_OVERLAY_WRITERS.with(|writers| writers.set(0));
        TEST_CLEANUP_RACED_OVERLAY_WRITER.with(|raced| raced.set(false));
        let error = supervisor
            .spawn_and_restore(
                ticket,
                "unused-snapshot",
                RestoreOverlay::Seeded(source.clone()),
                &cfg,
                shape,
                None,
                false,
            )
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("memory cgroup limit overflow"),
            "{error}"
        );
        assert!(
            !TEST_CLEANUP_RACED_OVERLAY_WRITER.with(|raced| raced.get()),
            "boot cleanup ran while the restore disk writer was still live"
        );
        assert_eq!(
            TEST_UNJOINED_OVERLAY_WRITERS.with(|writers| writers.get()),
            0
        );
        assert!(!PathBuf::from(supervisor.overlay_path_for(id)).exists());
        assert!(!supervisor.has_retained_boot(id));
        assert!(!supervisor.scheduler.is_reserved(id));
        supervisor.stop_all().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cancelled_registration_unblocks_stop_all_and_retains_no_artifacts() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let runtime = test_runtime();
        let mut registration = Box::pin(supervisor.begin_boot_with_registration(
            id,
            SpawnPurpose::Live,
            ResourceShape::new(1, 1),
            std::future::pending::<Result<(), OrchError>>,
        ));
        runtime.block_on(async {
            tokio::select! {
                biased;
                _ = &mut registration => panic!("registration unexpectedly finished"),
                _ = std::future::ready(()) => {}
            }
        });
        let control = Arc::clone(&supervisor.booting.lock().unwrap().get(&id).unwrap().control);
        assert!(control.completion.0.lock().unwrap().is_none());
        drop(registration);
        assert_boot_failed_for_all_waiters(&control);
        let stopped = supervisor.stop_all().unwrap();
        assert_eq!(stopped.booting_ids, vec![id]);
        assert!(!supervisor.has_retained_boot(id));
        assert!(!supervisor.artifact_owners.lock().unwrap().contains_key(&id));
        // Live capacity belongs to the durable terminal transition owner.
        supervisor.release_reservation_after_terminal(id).unwrap();
        assert!(!supervisor.scheduler.is_reserved(id));
    }

    #[test]
    fn panicked_boot_owner_and_unregistered_child_unblock_cleanup() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let ticket = test_runtime()
            .block_on(supervisor.begin_boot_with_registration(
                id,
                SpawnPurpose::Refill,
                ResourceShape::new(1, 1),
                || async { Ok(()) },
            ))
            .unwrap();
        let control = Arc::clone(&ticket.control);
        let boot = ticket.identity();
        let process = ManagedProcess::new(Command::new("sleep").arg("30").spawn().unwrap());
        let pid = process.pid;
        let worker = thread::spawn(move || {
            let _ticket = ticket;
            let _unregistered = UnregisteredBootProcess(Some(process));
            panic!("injected pre-attachment panic");
        });
        assert!(worker.join().is_err());
        assert_boot_failed_for_all_waiters(&control);
        assert_ne!(unsafe { libc::kill(pid as libc::pid_t, 0) }, 0);
        supervisor
            .cleanup_registered_boot_failure(&boot, OrchError::Internal("worker panicked".into()));
        assert!(!supervisor.has_retained_boot(id));
        assert!(!supervisor.scheduler.is_reserved(id));
        assert!(!supervisor.artifact_owners.lock().unwrap().contains_key(&id));
        supervisor.stop_all().unwrap();
    }

    /// A DELETE or stop-all that captured a boot before it ended must never
    /// clean up a newer boot that reuses the same VM id: neither after a fully
    /// cleaned failure (nothing is owed) nor after another waiter already paid
    /// the cleanup that was owed.
    #[test]
    fn stale_teardown_waiter_never_cleans_a_newer_boot_of_the_same_id() {
        for owed in [false, true] {
            let supervisor = test_supervisor();
            let id = Uuid::new_v4();
            let runtime = test_runtime();
            let first = runtime
                .block_on(supervisor.begin_boot_with_registration(
                    id,
                    SpawnPurpose::Live,
                    ResourceShape::new(1, 1),
                    || async { Ok(()) },
                ))
                .unwrap();
            // What stop_vm/stop_all hold while they wait for the boot to end.
            let stale = supervisor
                .booting
                .lock()
                .unwrap()
                .get(&id)
                .cloned()
                .unwrap();
            if owed {
                // The owner leaves without cleaning up; one waiter pays.
                drop(first);
                assert!(matches!(
                    stale.control.outcome(),
                    Some(BootCompletion::CleanupOwed(_))
                ));
                supervisor.stop_vm(id).unwrap();
            } else {
                runtime.block_on(supervisor.abort_unstarted_boot(&first));
                assert!(matches!(
                    stale.control.outcome(),
                    Some(BootCompletion::FailedCleaned(_))
                ));
                drop(first);
            }
            assert!(!supervisor.has_retained_boot(id));
            supervisor.release_reservation_after_terminal(id).unwrap();

            let second = runtime
                .block_on(supervisor.begin_boot_with_registration(
                    id,
                    SpawnPurpose::Live,
                    ResourceShape::new(1, 1),
                    || async { Ok(()) },
                ))
                .unwrap();
            supervisor.finish_cancelled_boot(id, stale.clone()).unwrap();
            supervisor.cleanup_registered_boot_failure(
                &BootIdentity {
                    id,
                    control: Arc::clone(&stale.control),
                },
                OrchError::Internal("stale worker failure".into()),
            );

            let current = supervisor
                .booting
                .lock()
                .unwrap()
                .get(&id)
                .cloned()
                .unwrap();
            assert!(Arc::ptr_eq(&current.control, &second.control));
            assert!(!second.control.is_cancelled(), "newer boot was cancelled");
            assert!(
                second.control.outcome().is_none(),
                "newer boot was completed"
            );
            assert!(
                supervisor.artifact_owners.lock().unwrap().contains_key(&id),
                "newer boot lost its artifact ownership (owed={owed})"
            );
            assert!(supervisor.scheduler.is_reserved(id));
            runtime.block_on(supervisor.abort_unstarted_boot(&second));
            supervisor.release_reservation_after_terminal(id).unwrap();
        }
    }

    /// Two teardown waiters on one boot that owes cleanup: exactly one retries,
    /// and the other only observes that nothing is owed any more.
    #[test]
    fn owed_boot_cleanup_runs_once_for_concurrent_waiters() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let ticket = test_runtime()
            .block_on(supervisor.begin_boot_with_registration(
                id,
                SpawnPurpose::Live,
                ResourceShape::new(1, 1),
                || async { Ok(()) },
            ))
            .unwrap();
        let control = Arc::clone(&ticket.control);
        drop(ticket);
        let cleaned = thread::scope(|scope| {
            let workers = (0..4)
                .map(|_| scope.spawn(|| supervisor.retry_owed_boot_cleanup(id, &control).unwrap()))
                .collect::<Vec<_>>();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .filter(|cleaned| *cleaned)
                .count()
        });
        assert_eq!(cleaned, 1);
        assert!(!supervisor.has_retained_boot(id));
        supervisor.release_reservation_after_terminal(id).unwrap();
    }

    #[test]
    fn dropped_publication_errors_waiters_and_stop_all_reaps_attached_child() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        supervisor.reserve_existing_for_test(id);
        let process = ManagedProcess::new(Command::new("sleep").arg("30").spawn().unwrap());
        let pid = process.pid;
        let socket = supervisor.socket_path_for(id);
        let control = supervisor
            .track_booting(id, socket.clone(), process.clone(), SpawnPurpose::Live)
            .unwrap();
        let booted = BootedVm {
            id,
            vm: RunningVm::new(pid, socket, process, None),
            completion: BootCompletionGuard::new(&control),
            control: Arc::clone(&control),
        };
        let runtime = test_runtime();
        let mut publication = Box::pin(supervisor.publish_running_with(booted, |_, _| {
            std::future::pending::<Result<(), PublicationFailure>>()
        }));
        runtime.block_on(async {
            tokio::select! {
                biased;
                _ = &mut publication => panic!("publication unexpectedly finished"),
                _ = std::future::ready(()) => {}
            }
        });
        assert!(
            control.completion.0.lock().unwrap().is_none(),
            "success must wait for registration"
        );
        assert!(!supervisor.is_running(id));
        drop(publication);
        assert_boot_failed_for_all_waiters(&control);
        supervisor.stop_all().unwrap();
        assert_ne!(unsafe { libc::kill(pid as libc::pid_t, 0) }, 0);
        assert!(!supervisor.has_retained_boot(id));
        supervisor.release_reservation_after_terminal(id).unwrap();
        assert!(!supervisor.scheduler.is_reserved(id));
    }

    #[test]
    fn cancellation_between_spawn_and_registry_attachment_waits_for_cleanup() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let ticket = test_runtime()
            .block_on(supervisor.begin_boot_with_registration(
                id,
                SpawnPurpose::Live,
                ResourceShape::new(1, 1),
                || async { Ok(()) },
            ))
            .expect("boot registration must precede process spawn");
        let control = Arc::clone(&ticket.control);
        let pause = supervisor.pause_after_spawn_before_registry_attachment_for_test();
        let (done_tx, done_rx) = mpsc::channel();
        let worker_supervisor = Arc::clone(&supervisor);
        let worker_cfg = spawn_config(false, Some(supervisor.config.rootfs.clone()));
        let worker = thread::spawn(move || {
            let runtime = worker_supervisor
                .prepare_runtime(
                    id,
                    &worker_cfg,
                    worker_supervisor.overlay_path_for(id),
                    None,
                )
                .unwrap();
            done_tx
                .send(worker_supervisor.spawn_server_for_boot(&ticket, &runtime, None))
                .unwrap();
        });

        pause.wait_until_entered();
        control.request_cancellation();
        assert!(
            done_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "cancellation must not complete before the spawned process is attached"
        );

        pause.release();
        assert!(
            done_rx.recv().unwrap().is_err(),
            "the attached cancelled process must be cleaned before completion"
        );
        assert!(control.wait_for_completion().is_err());
        assert!(!supervisor.has_retained_boot(id));
        worker.join().unwrap();
    }

    #[test]
    fn stop_all_enumerates_abandoned_cold_golden_and_restore_refill_workers() {
        for refill_kind in ["cold golden", "snapshot restore"] {
            let supervisor = test_supervisor();
            let id = Uuid::new_v4();
            let control = supervisor
                .begin_owned_task(id, SpawnPurpose::Refill)
                .expect("refill work must be supervisor-owned before its caller awaits it");
            let worker_control = Arc::clone(&control);
            let worker_supervisor = Arc::clone(&supervisor);
            let (cleanup_started_tx, cleanup_started_rx) = mpsc::channel();
            let (allow_cleanup_tx, allow_cleanup_rx) = mpsc::channel();
            let worker = thread::spawn(move || {
                worker_control.wait_for_cancellation();
                cleanup_started_tx.send(()).unwrap();
                allow_cleanup_rx.recv().unwrap();
                worker_supervisor.finish_owned_task(&worker_control, Ok(()));
            });

            let stop_supervisor = Arc::clone(&supervisor);
            let (done_tx, done_rx) = mpsc::channel();
            let stopper = thread::spawn(move || done_tx.send(stop_supervisor.stop_all()).unwrap());
            cleanup_started_rx.recv().unwrap();
            assert!(
                done_rx.recv_timeout(Duration::from_millis(50)).is_err(),
                "stop-all must await the {refill_kind} worker after its caller is gone"
            );

            allow_cleanup_tx.send(()).unwrap();
            stopper.join().unwrap();
            done_rx
                .recv()
                .unwrap()
                .expect("completed refill cleanup must not block stop-all");
            worker.join().unwrap();
        }
    }

    #[test]
    fn owned_task_panic_completes_waiters_and_releases_registry_entry() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let result: Result<(), OrchError> = test_runtime().block_on({
            let supervisor = Arc::clone(&supervisor);
            async move {
                supervisor
                    .run_owned_task(id, SpawnPurpose::Refill, |_| async move {
                        panic!("injected owned task panic");
                    })
                    .await
            }
        });

        assert!(result
            .unwrap_err()
            .to_string()
            .contains("supervisor-owned lifecycle worker failed"));
        assert!(!supervisor.has_owned_task(id));
    }

    #[test]
    fn aborting_unstarted_refill_releases_its_reservation() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let ticket = test_runtime()
            .block_on(supervisor.begin_boot_with_registration(
                id,
                SpawnPurpose::Refill,
                ResourceShape::new(1, 1),
                || async { Ok(()) },
            ))
            .unwrap();
        assert!(supervisor.scheduler.is_reserved(id));

        test_runtime().block_on(supervisor.abort_unstarted_boot(&ticket));

        assert!(!supervisor.scheduler.is_reserved(id));
        assert!(!supervisor.has_retained_boot(id));
    }

    #[test]
    fn duplicate_boot_registration_joins_without_replacing_the_owner() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let ticket = test_runtime()
            .block_on(supervisor.begin_boot_with_registration(
                id,
                SpawnPurpose::Live,
                ResourceShape::new(1, 1),
                || async { Ok(()) },
            ))
            .unwrap();

        let duplicate = test_runtime().block_on(supervisor.begin_boot_with_registration(
            id,
            SpawnPurpose::Live,
            ResourceShape::new(1, 1),
            || async { Ok(()) },
        ));
        assert!(matches!(duplicate, Err(OrchError::Conflict(_))));
        assert!(supervisor
            .booting
            .lock()
            .unwrap()
            .get(&id)
            .is_some_and(|booting| Arc::ptr_eq(&booting.control, &ticket.control)));

        let waiting_supervisor = Arc::clone(&supervisor);
        let waiter = thread::spawn(move || {
            test_runtime().block_on(waiting_supervisor.wait_for_registered_boot_or_running(id))
        });
        ticket.control.complete(Ok(()));
        assert!(waiter.join().unwrap().unwrap());

        supervisor.complete_booting(id, &ticket.control, Ok(()));
        supervisor.release_reservation_after_terminal(id).unwrap();
        assert!(!supervisor.has_retained_boot(id));
    }

    #[test]
    fn late_boot_join_recognizes_runtime_handoff_without_accepting_a_bare_reservation() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        supervisor.reserve_existing_for_test(id);
        assert!(!test_runtime()
            .block_on(supervisor.wait_for_registered_boot_or_running(id))
            .unwrap());

        let process = ManagedProcess::new(Command::new("sleep").arg("30").spawn().unwrap());
        supervisor.running.lock().unwrap().insert(
            id,
            RunningVm::new(process.pid, PathBuf::new(), process, None),
        );
        assert!(test_runtime()
            .block_on(supervisor.wait_for_registered_boot_or_running(id))
            .unwrap());

        supervisor.stop_vm(id).unwrap();
        supervisor.release_reservation_after_terminal(id).unwrap();
    }

    #[test]
    fn capacity_rejection_never_runs_durable_registration() {
        let supervisor = test_supervisor();
        for _ in 0..supervisor.config.max_vms {
            supervisor.reserve_existing_for_test(Uuid::new_v4());
        }
        let id = Uuid::new_v4();
        let registered = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&registered);
        let result = test_runtime().block_on(supervisor.begin_boot_with_registration(
            id,
            SpawnPurpose::Live,
            ResourceShape::new(1, 1),
            move || async move {
                flag.store(true, Ordering::SeqCst);
                Ok(())
            },
        ));
        assert!(matches!(result, Err(OrchError::HostCapacity { .. })));
        assert!(
            !registered.load(Ordering::SeqCst),
            "capacity rejection must leave no durable trace so admission retries the same id"
        );
        assert!(!supervisor.has_retained_boot(id));
    }

    #[test]
    fn registration_failure_releases_capacity_reservation() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let result = test_runtime().block_on(supervisor.begin_boot_with_registration(
            id,
            SpawnPurpose::Live,
            ResourceShape::new(1, 1),
            || async { Err(OrchError::Internal("registration failed".into())) },
        ));
        assert!(matches!(result, Err(OrchError::Internal(_))));
        assert!(!supervisor.scheduler.is_reserved(id));
        assert!(!supervisor.has_retained_boot(id));
    }

    #[test]
    fn teardown_preserves_a_remembered_golden_overlay() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let overlay = PathBuf::from(supervisor.overlay_path_for(id));
        std::fs::create_dir_all(overlay.parent().unwrap()).unwrap();
        std::fs::write(&overlay, b"golden upper").unwrap();
        let mut artifacts = vec![OwnedArtifact::capture(&overlay).unwrap()];
        supervisor.remember_golden_artifacts(&mut artifacts, &[]);

        let process = ManagedProcess::new(Command::new("true").spawn().unwrap());
        let vm = RunningVm::new(process.pid, PathBuf::new(), process, None);
        supervisor.teardown_vm(id, &vm).unwrap();
        assert!(
            overlay.exists(),
            "warm restores seed from the golden overlay; tearing down its source VM must not delete it"
        );
        std::fs::remove_file(&overlay).unwrap();

        let other = Uuid::new_v4();
        let scratch = PathBuf::from(supervisor.overlay_path_for(other));
        std::fs::write(&scratch, b"private upper").unwrap();
        let process = ManagedProcess::new(Command::new("true").spawn().unwrap());
        let vm = RunningVm::new(process.pid, PathBuf::new(), process, None);
        supervisor.teardown_vm(other, &vm).unwrap();
        assert!(
            !scratch.exists(),
            "a non-golden overlay is removed on teardown"
        );
    }

    #[test]
    fn golden_bundle_restores_from_its_captured_disk_upper() {
        let (snapshot, overlay) = OperatorGolden {
            snapshot_path: "golden.ram".into(),
            overlay_path: Some("golden.cow".into()),
        }
        .into_restore_parts();
        assert_eq!(snapshot, "golden.ram");
        assert_eq!(overlay, RestoreOverlay::Seeded(PathBuf::from("golden.cow")));
    }

    #[test]
    fn aborting_cold_golden_refill_caller_leaves_a_supervised_cleanup_worker() {
        let supervisor = test_supervisor();
        let class = supervisor.config.warm_pool.classes[0].clone();
        let pause = supervisor.pause_after_spawn_before_registry_attachment_for_test();
        let caller_supervisor = Arc::clone(&supervisor);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let caller = runtime.spawn(async move { caller_supervisor.create_golden(class).await });
        let wait_pause = pause.clone();
        runtime.block_on(async move {
            while !wait_pause.entered() {
                tokio::task::yield_now().await;
            }
        });

        pause.wait_until_entered();
        caller.abort();
        assert!(matches!(
            runtime.block_on(caller),
            Err(error) if error.is_cancelled()
        ));

        let stop_supervisor = Arc::clone(&supervisor);
        let (done_tx, done_rx) = mpsc::channel();
        let stopper = thread::spawn(move || done_tx.send(stop_supervisor.stop_all()).unwrap());
        assert!(
            done_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "stop-all must enumerate the golden worker after its caller is aborted"
        );
        pause.release();
        done_rx
            .recv()
            .unwrap()
            .expect("the cancelled golden worker must finish cleanup");
        stopper.join().unwrap();
    }

    #[test]
    fn aborting_snapshot_restore_refill_caller_leaves_a_supervised_cleanup_worker() {
        let supervisor = test_supervisor();
        let class = supervisor.config.warm_pool.classes[0].clone();
        let pause = supervisor.pause_after_spawn_before_registry_attachment_for_test();
        let caller_supervisor = Arc::clone(&supervisor);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let caller = runtime.spawn(async move {
            caller_supervisor
                .spawn_warm_restore(
                    class,
                    OperatorGolden {
                        snapshot_path: "golden.snap".into(),
                        overlay_path: Some("golden.cow".into()),
                    },
                    false,
                )
                .await
        });
        let wait_pause = pause.clone();
        runtime.block_on(async move {
            while !wait_pause.entered() {
                tokio::task::yield_now().await;
            }
        });

        pause.wait_until_entered();
        caller.abort();
        assert!(matches!(
            runtime.block_on(caller),
            Err(error) if error.is_cancelled()
        ));

        let stop_supervisor = Arc::clone(&supervisor);
        let (done_tx, done_rx) = mpsc::channel();
        let stopper = thread::spawn(move || done_tx.send(stop_supervisor.stop_all()).unwrap());
        assert!(
            done_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "stop-all must enumerate the restore worker after its caller is aborted"
        );
        pause.release();
        done_rx
            .recv()
            .unwrap()
            .expect("the cancelled restore worker must finish cleanup");
        stopper.join().unwrap();
    }

    #[test]
    fn stop_all_winning_after_create_vmm_setup_cannot_publish_lifecycle() {
        assert_stop_all_cancellation_blocks_live_publication();
    }

    #[test]
    fn stop_all_winning_after_restore_vmm_setup_cannot_publish_lifecycle() {
        assert_stop_all_cancellation_blocks_live_publication();
    }

    #[test]
    fn single_delete_winning_after_create_vmm_setup_cancels_publication() {
        assert_single_stop_cancellation_blocks_live_publication();
    }

    #[test]
    fn single_delete_winning_after_restore_vmm_setup_cancels_publication() {
        assert_single_stop_cancellation_blocks_live_publication();
    }

    #[test]
    fn delete_waits_for_creating_claim_registered_under_lifecycle_gate() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let (claim_started_tx, claim_started_rx) = mpsc::channel();
        let (allow_claim_tx, allow_claim_rx) = mpsc::channel();
        let create_supervisor = Arc::clone(&supervisor);
        let creator = thread::spawn(move || {
            let ticket = test_runtime()
                .block_on(create_supervisor.begin_boot_with_registration(
                    id,
                    SpawnPurpose::Live,
                    ResourceShape::new(1, 1),
                    move || async move {
                        claim_started_tx.send(()).unwrap();
                        allow_claim_rx.recv().unwrap();
                        Ok(())
                    },
                ))
                .expect("the Creating registration must establish a boot entry");
            ticket.control.wait_for_cancellation();
            create_supervisor.complete_booting(id, &ticket.control, Ok(()));
        });

        claim_started_rx.recv().unwrap();
        let (delete_done_tx, delete_done_rx) = mpsc::channel();
        let delete_supervisor = Arc::clone(&supervisor);
        let deleter = thread::spawn(move || {
            delete_done_tx.send(delete_supervisor.stop_vm(id)).unwrap();
        });
        assert!(
            delete_done_rx.try_recv().is_err(),
            "DELETE must not overtake the Creating ownership claim"
        );

        allow_claim_tx.send(()).unwrap();
        delete_done_rx
            .recv()
            .unwrap()
            .expect("DELETE must cancel and wait for the registered boot");
        creator.join().unwrap();
        deleter.join().unwrap();
        assert!(!supervisor.is_running(id));
    }

    /// Two ids whose lifecycles use different gates.
    fn ids_with_separate_gates(supervisor: &VmmSupervisor) -> (Uuid, Uuid) {
        let first = Uuid::new_v4();
        loop {
            let second = Uuid::new_v4();
            if !std::ptr::eq(
                supervisor.vm_gates.of(first),
                supervisor.vm_gates.of(second),
            ) {
                return (first, second);
            }
        }
    }

    #[test]
    fn a_stop_waits_for_its_own_vms_publication_and_no_other() {
        let supervisor = test_supervisor();
        let (publishing, other) = ids_with_separate_gates(&supervisor);
        let spec = spawn_config(false, Some(PathBuf::from("/rootfs.ext4")));
        supervisor
            .seed_warm_for_test(publishing, spec.clone())
            .unwrap();
        supervisor.register_artifact_owner(other).unwrap();
        let process = ManagedProcess::new(Command::new("true").spawn().unwrap());
        supervisor.running.lock().unwrap().insert(
            other,
            RunningVm::new(
                process.pid,
                PathBuf::from(format!("other-{other}.sock")),
                process,
                None,
            ),
        );

        let (started_tx, started_rx) = mpsc::channel();
        let (allow_tx, allow_rx) = mpsc::channel();
        let claimer = Arc::clone(&supervisor);
        let claim = thread::spawn(move || {
            let outcome = test_runtime().block_on(claimer.take_warm_with_publication(
                &spec,
                &OwnedTaskControl::new(),
                |_| async { Ok(()) },
                move |id, _, _| async move {
                    started_tx.send(()).unwrap();
                    allow_rx.recv().unwrap();
                    Ok(id)
                },
            ));
            matches!(outcome, Ok(WarmClaimOutcome::Published(id, _)) if id == publishing)
        });
        started_rx.recv().unwrap();

        // Finishes while the publication is still held up.
        supervisor.stop_vm(other).unwrap();
        assert!(!supervisor.is_running(other));

        let stopper = Arc::clone(&supervisor);
        let (stopped_tx, stopped_rx) = mpsc::channel();
        let stop = thread::spawn(move || stopped_tx.send(stopper.stop_vm(publishing)).unwrap());
        assert!(
            stopped_rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "a stop must wait for its own VM's publication"
        );
        assert!(supervisor.is_running(publishing));
        allow_tx.send(()).unwrap();
        assert!(claim.join().unwrap());
        stopped_rx.recv().unwrap().unwrap();
        stop.join().unwrap();
        assert!(!supervisor.is_running(publishing));
    }

    #[test]
    fn a_claim_skips_a_warm_vm_stopped_before_it_held_the_vms_gate() {
        let supervisor = test_supervisor();
        let (stopping, spare) = ids_with_separate_gates(&supervisor);
        let spec = spawn_config(false, Some(PathBuf::from("/rootfs.ext4")));
        supervisor
            .seed_warm_for_test(stopping, spec.clone())
            .unwrap();
        supervisor.seed_warm_for_test(spare, spec.clone()).unwrap();
        // The claim selects the first VM and then waits here for its gate.
        let fence = supervisor.blocking_fence_vm_lifecycle(stopping);
        let claimer = Arc::clone(&supervisor);
        let claim = thread::spawn(move || {
            test_runtime().block_on(claimer.take_warm_with_publication(
                &spec,
                &OwnedTaskControl::new(),
                |_| async { Ok(()) },
                |id, _, _| async move { Ok::<_, PublicationFailure>(id) },
            ))
        });
        while !supervisor.warm_claims.lock().unwrap().contains(&stopping) {
            thread::yield_now();
        }
        supervisor
            .warm
            .lock()
            .unwrap()
            .iter_mut()
            .find(|vm| vm.id == stopping)
            .unwrap()
            .retiring = true;
        drop(fence);
        match claim.join().unwrap().unwrap() {
            WarmClaimOutcome::Published(id, _) => assert_eq!(id, spare),
            _ => panic!("the claim must take the VM that is still parked"),
        }
        assert!(!supervisor.is_running(stopping));
        assert!(supervisor.warm_claims.lock().unwrap().is_empty());
    }

    /// Claim any parked VM of `spec`, or `None` when there is none.
    fn claim_warm(supervisor: &VmmSupervisor, spec: &VmSpawnConfig) -> Option<Uuid> {
        let outcome = test_runtime().block_on(supervisor.take_warm_with_publication(
            spec,
            &OwnedTaskControl::new(),
            |_| async { Ok(()) },
            |id, _, _| async move {
                tokio::task::yield_now().await;
                Ok::<_, PublicationFailure>(id)
            },
        ));
        match outcome.unwrap() {
            WarmClaimOutcome::Published(id, _) => Some(id),
            _ => None,
        }
    }

    #[test]
    fn a_stop_racing_a_claim_of_the_same_vm_never_leaves_it_running() {
        let supervisor = test_supervisor();
        let spec = spawn_config(false, Some(PathBuf::from("/rootfs.ext4")));
        for _ in 0..200 {
            let id = Uuid::new_v4();
            supervisor.seed_warm_for_test(id, spec.clone()).unwrap();
            let start = Arc::new(std::sync::Barrier::new(2));
            let claimer = {
                let (supervisor, spec, start) =
                    (Arc::clone(&supervisor), spec.clone(), Arc::clone(&start));
                thread::spawn(move || {
                    start.wait();
                    claim_warm(&supervisor, &spec)
                })
            };
            start.wait();
            supervisor.stop_vm(id).unwrap();
            let claimed = claimer.join().unwrap();
            assert!(!supervisor.is_running(id), "claimed: {claimed:?}");
            assert!(supervisor.warm.lock().unwrap().is_empty());
            supervisor.release_reservation_after_terminal(id).unwrap();
        }
    }

    #[test]
    fn claims_and_stops_of_many_vms_leave_every_vm_in_one_state() {
        let supervisor = test_supervisor();
        let spec = spawn_config(false, Some(PathBuf::from("/rootfs.ext4")));
        let pooled = supervisor.config.max_vms;
        for _ in 0..8 {
            for _ in 0..pooled {
                supervisor
                    .seed_warm_for_test(Uuid::new_v4(), spec.clone())
                    .unwrap();
            }
            let claimed = Arc::new(Mutex::new(HashSet::new()));
            let workers = (0..2 * pooled)
                .map(|_| {
                    let (supervisor, spec, claimed) =
                        (Arc::clone(&supervisor), spec.clone(), Arc::clone(&claimed));
                    thread::spawn(move || {
                        while let Some(id) = claim_warm(&supervisor, &spec) {
                            assert!(claimed.lock().unwrap().insert(id), "{id} was claimed twice");
                            supervisor.stop_vm(id).unwrap();
                            assert!(!supervisor.is_running(id));
                            supervisor.release_reservation_after_terminal(id).unwrap();
                        }
                    })
                })
                .collect::<Vec<_>>();
            for worker in workers {
                worker.join().unwrap();
            }
            assert_eq!(claimed.lock().unwrap().len(), pooled);
        }
        assert!(supervisor.warm.lock().unwrap().is_empty());
        assert!(supervisor.running.lock().unwrap().is_empty());
        assert!(supervisor.warm_claims.lock().unwrap().is_empty());
    }

    #[test]
    fn warm_handoff_and_stop_all_share_the_publication_gate() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let spec = spawn_config(false, Some(PathBuf::from("/rootfs.ext4")));
        let ticket = test_runtime()
            .block_on(supervisor.begin_boot_with_registration(
                id,
                SpawnPurpose::Refill,
                spec.resource_shape(),
                || async { Ok(()) },
            ))
            .unwrap();
        let process = ManagedProcess::new(Command::new("true").spawn().unwrap());
        supervisor.complete_booting(id, &ticket.control, Ok(()));
        supervisor.warm.lock().unwrap().push_back(WarmVm {
            given_egress: false,
            retiring: false,
            retirement: WarmRetirement::default(),
            id,
            vm: RunningVm::new(
                process.pid,
                PathBuf::from("warm-handoff.sock"),
                process,
                None,
            ),
            spec: spec.clone(),
            handover: None,
        });

        let (publication_started_tx, publication_started_rx) = mpsc::channel();
        let (allow_publication_tx, allow_publication_rx) = mpsc::channel();
        let handoff_supervisor = Arc::clone(&supervisor);
        let handoff_task = Arc::new(OwnedTaskControl::new());
        let handoff = thread::spawn(move || {
            match test_runtime()
                .block_on(handoff_supervisor.take_warm_with_publication(
                    &spec,
                    &handoff_task,
                    |_| async { Ok(()) },
                    move |vm_id, _, _| async move {
                        publication_started_tx.send(()).unwrap();
                        allow_publication_rx.recv().unwrap();
                        Ok(vm_id)
                    },
                ))
                .unwrap()
            {
                WarmClaimOutcome::Published(id, _) => id,
                _ => panic!("warm handoff must publish"),
            }
        });

        publication_started_rx.recv().unwrap();
        let (stop_done_tx, stop_done_rx) = mpsc::channel();
        let stop_supervisor = Arc::clone(&supervisor);
        let stopper = thread::spawn(move || {
            stop_done_tx.send(stop_supervisor.stop_all()).unwrap();
        });
        assert!(
            stop_done_rx.try_recv().is_err(),
            "stop-all must wait for the in-flight warm publication"
        );

        allow_publication_tx.send(()).unwrap();
        assert_eq!(handoff.join().unwrap(), id);
        let summary = stop_done_rx.recv().unwrap().unwrap();
        stopper.join().unwrap();

        assert_eq!(summary.running_ids, vec![id]);
        assert!(summary.warm_ids.is_empty());
        assert!(!supervisor.is_running(id));
    }

    #[test]
    fn gc_preserves_live_overlay_during_warm_to_running_handoff() {
        let root = PathBuf::from(format!("target/warm-handoff-overlay-gc-{}", Uuid::new_v4()));
        let mut config = supervisor_config(&root);
        config.disk_pressure.artifact_min_age_secs = 0;
        let supervisor = Arc::new(VmmSupervisor::new(config));
        let id = Uuid::new_v4();
        let spec = spawn_config(false, Some(root.join("rootfs")));
        supervisor.seed_warm_for_test(id, spec.clone()).unwrap();
        let overlay = PathBuf::from(supervisor.overlay_path_for(id));
        std::fs::write(&overlay, b"live upper").unwrap();
        std::fs::set_permissions(&overlay, std::fs::Permissions::from_mode(0o600)).unwrap();
        let pause = supervisor.pause_after_warm_dequeue_for_test();
        let handoff_supervisor = Arc::clone(&supervisor);
        let handoff = thread::spawn(move || {
            test_runtime()
                .block_on(handoff_supervisor.take_warm_with_publication(
                    &spec,
                    &OwnedTaskControl::new(),
                    |_| async { Ok(()) },
                    |vm_id, _, _| async move { Ok::<_, PublicationFailure>(vm_id) },
                ))
                .unwrap()
        });

        pause.wait_until_entered();
        assert_eq!(
            supervisor.warm_count(&spawn_config(false, Some(root.join("rootfs")))),
            0
        );
        assert!(!supervisor.is_running(id));
        let report = supervisor
            .sweep_owned_artifacts(ArtifactReferences::default())
            .unwrap();
        assert_eq!(report.removed_files, 0);
        assert!(
            overlay.exists(),
            "live overlay became collectible in handoff"
        );

        pause.release();
        assert!(matches!(
            handoff.join().unwrap(),
            WarmClaimOutcome::Published(published, _) if published == id
        ));
        supervisor.stop_vm(id).unwrap();
        assert!(supervisor.scheduler.release(id));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn gc_preserves_live_jail_during_warm_to_running_handoff() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/warm-handoff-jail-gc-{}", Uuid::new_v4()));
        let mut config = supervisor_config(&root);
        config.disk_pressure.artifact_min_age_secs = 0;
        config.vm_jail = Some(crate::config::VmJailConfig {
            base_dir: root.join("jails"),
            uid_base: 20_000,
            gid_base: 30_000,
            id_count: 4,
            profile: crate::config::SUPPORTED_VM_JAIL_PROFILE.into(),
            seccomp: true,
            pid_namespace: false,
            network_namespace: false,
        });
        let supervisor = Arc::new(VmmSupervisor::new(config));
        let id = Uuid::new_v4();
        let spec = spawn_config(false, Some(root.join("rootfs")));
        let lease = supervisor.jails.as_ref().unwrap().lease(id).unwrap();
        std::fs::create_dir_all(lease.root.join("assets")).unwrap();
        std::fs::write(lease.root.join("assets/rootfs.cow"), b"live upper").unwrap();
        supervisor.seed_warm_for_test(id, spec.clone()).unwrap();
        let pause = supervisor.pause_after_warm_dequeue_for_test();
        let handoff_supervisor = Arc::clone(&supervisor);
        let handoff = thread::spawn(move || {
            test_runtime()
                .block_on(handoff_supervisor.take_warm_with_publication(
                    &spec,
                    &OwnedTaskControl::new(),
                    |_| async { Ok(()) },
                    |vm_id, _, _| async move { Ok::<_, PublicationFailure>(vm_id) },
                ))
                .unwrap()
        });

        pause.wait_until_entered();
        assert!(!supervisor.is_running(id));
        let report = supervisor
            .sweep_owned_artifacts(ArtifactReferences::default())
            .unwrap();
        assert_eq!(report.removed_jails, 0);
        assert!(
            lease.root.exists(),
            "live jail became collectible in handoff"
        );

        pause.release();
        assert!(matches!(
            handoff.join().unwrap(),
            WarmClaimOutcome::Published(published, _) if published == id
        ));
        supervisor.stop_vm(id).unwrap();
        assert!(supervisor.scheduler.release(id));
        assert!(!lease.root.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn warm_registration_failure_never_dequeues_the_unregistered_vm() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let spec = spawn_config(false, Some(PathBuf::from("/rootfs.ext4")));
        let ticket = test_runtime()
            .block_on(supervisor.begin_boot_with_registration(
                id,
                SpawnPurpose::Refill,
                spec.resource_shape(),
                || async { Ok(()) },
            ))
            .unwrap();
        let process = ManagedProcess::new(Command::new("true").spawn().unwrap());
        supervisor.complete_booting(id, &ticket.control, Ok(()));
        supervisor.warm.lock().unwrap().push_back(WarmVm {
            given_egress: false,
            retiring: false,
            retirement: WarmRetirement::default(),
            id,
            vm: RunningVm::new(
                process.pid,
                PathBuf::from("warm-registration.sock"),
                process,
                None,
            ),
            spec: spec.clone(),
            handover: None,
        });

        let (registration_started_tx, registration_started_rx) = mpsc::channel();
        let (finish_registration_tx, finish_registration_rx) = mpsc::channel();
        let handoff_supervisor = Arc::clone(&supervisor);
        let handoff_task = Arc::new(OwnedTaskControl::new());
        let handoff_spec = spec.clone();
        let handoff = thread::spawn(move || {
            test_runtime().block_on(handoff_supervisor.take_warm_with_publication(
                &handoff_spec,
                &handoff_task,
                move |_| async move {
                    registration_started_tx.send(()).unwrap();
                    finish_registration_rx.recv().unwrap();
                    Err(OrchError::Internal(
                        "injected Creating registration failure".into(),
                    ))
                },
                |_, _, _| async {
                    Err::<Uuid, PublicationFailure>(PublicationFailure(OrchError::Internal(
                        "unexpected warm publication".into(),
                    )))
                },
            ))
        });

        registration_started_rx.recv().unwrap();
        assert_eq!(
            supervisor.warm_count(&spec),
            1,
            "a selected warm VM must remain in the warm registry until Creating is registered"
        );
        finish_registration_tx.send(()).unwrap();
        assert!(matches!(
            handoff.join().unwrap().unwrap(),
            WarmClaimOutcome::PreRuntimeFailure(_)
        ));
        assert_eq!(supervisor.warm_count(&spec), 1);
        assert!(!supervisor.is_running(id));
    }

    #[test]
    fn warm_depth_and_claim_match_the_exact_spawn_configuration() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let first = spawn_config(false, Some(PathBuf::from("/images/a.ext4")));
        let second = spawn_config(false, Some(PathBuf::from("/images/b.ext4")));
        let process = ManagedProcess::new(Command::new("true").spawn().unwrap());
        supervisor.warm.lock().unwrap().push_back(WarmVm {
            given_egress: false,
            retiring: false,
            retirement: WarmRetirement::default(),
            id,
            vm: RunningVm::new(process.pid, PathBuf::from("exact-warm.sock"), process, None),
            spec: first.clone(),
            handover: None,
        });

        assert_eq!(supervisor.warm_count(&first), 1);
        assert_eq!(supervisor.warm_count(&second), 0);
        let task = OwnedTaskControl::new();
        let outcome = test_runtime()
            .block_on(supervisor.take_warm_with_publication(
                &second,
                &task,
                |_| async { Ok(()) },
                |_, _, _| async { Ok::<(), PublicationFailure>(()) },
            ))
            .unwrap();
        assert!(matches!(outcome, WarmClaimOutcome::NoMatch));
        assert_eq!(supervisor.warm_count(&first), 1);
    }

    #[test]
    fn a_waiting_create_reclaims_an_idle_warm_vm_but_never_a_claimed_one() {
        let supervisor = test_supervisor();
        let spec = spawn_config(false, Some(PathBuf::from("/images/a.ext4")));
        let mut ids = Vec::new();
        for name in ["idle", "claimed"] {
            let id = Uuid::new_v4();
            supervisor
                .scheduler
                .try_reserve(id, ResourceShape::new(1, 1))
                .unwrap();
            let process = ManagedProcess::new(Command::new("sleep").arg("30").spawn().unwrap());
            supervisor.warm.lock().unwrap().push_back(WarmVm {
                given_egress: false,
                retiring: false,
                retirement: WarmRetirement::default(),
                id,
                vm: RunningVm::new(
                    process.pid,
                    PathBuf::from(format!("target/taritd-supervisor-test/reclaim-{name}-{id}")),
                    process,
                    None,
                ),
                spec: spec.clone(),
                handover: None,
            });
            ids.push(id);
        }
        let (idle, claimed) = (ids[0], ids[1]);
        // Selected first in queue order, so the claim must be what spares it.
        supervisor.warm.lock().unwrap().swap(0, 1);
        supervisor.warm_claims.lock().unwrap().insert(claimed);

        assert!(supervisor.reclaim_idle_warm());
        assert!(!supervisor.scheduler.is_reserved(idle));
        assert!(supervisor.scheduler.is_reserved(claimed));
        assert_eq!(supervisor.warm_count(&spec), 1);

        assert!(!supervisor.reclaim_idle_warm(), "only a claimed VM is left");
        assert_eq!(supervisor.warm_count(&spec), 1);

        supervisor.warm_claims.lock().unwrap().remove(&claimed);
        assert!(supervisor.reclaim_idle_warm());
        assert_eq!(supervisor.warm_count(&spec), 0);
    }

    #[test]
    fn a_socket_directory_too_long_for_a_socket_is_refused_at_startup() {
        let mut supervisor = test_supervisor();
        supervisor.ensure_socket_paths_fit().unwrap();
        let config = &mut Arc::get_mut(&mut supervisor).unwrap().config;
        config.socket_dir = PathBuf::from("/").join("s".repeat(70));
        let error = supervisor
            .ensure_socket_paths_fit()
            .unwrap_err()
            .to_string();
        assert!(error.contains("TARIT_SOCKET_DIR"), "{error}");
    }

    /// Idle pool VMs must not keep a hibernated VM asleep or a fork from
    /// starting: on a full host they make room, and a claimed one does not.
    #[test]
    fn a_restore_on_a_full_host_takes_the_room_of_idle_warm_vms() {
        let supervisor = test_supervisor();
        let spec = spawn_config(false, Some(PathBuf::from("/images/a.ext4")));
        let shape = ResourceShape::new(1, 1);
        let mut warm = Vec::new();
        loop {
            let id = Uuid::new_v4();
            if supervisor.scheduler.try_reserve(id, shape).is_err() {
                break;
            }
            let process = ManagedProcess::new(Command::new("sleep").arg("30").spawn().unwrap());
            supervisor.warm.lock().unwrap().push_back(WarmVm {
                given_egress: false,
                retiring: false,
                retirement: WarmRetirement::default(),
                id,
                vm: RunningVm::new(
                    process.pid,
                    PathBuf::from(format!("target/taritd-supervisor-test/full-{id}")),
                    process,
                    None,
                ),
                spec: spec.clone(),
                handover: None,
            });
            warm.push(id);
        }
        // All but the first are being handed to a create.
        supervisor.warm_claims.lock().unwrap().extend(&warm[1..]);

        test_runtime().block_on(async {
            let mut registrations = 0;
            let id = Uuid::new_v4();
            let ticket = supervisor
                .begin_restore_with_registration(id, shape, || {
                    registrations += 1;
                    async { Ok(()) }
                })
                .await
                .unwrap();
            assert_eq!(registrations, 1, "a refused attempt registers nothing");
            assert!(supervisor.scheduler.is_reserved(id));
            assert!(!supervisor.scheduler.is_reserved(warm[0]));

            let refused = supervisor
                .begin_restore_with_registration(Uuid::new_v4(), shape, || async { Ok(()) })
                .await;
            assert!(matches!(refused, Err(OrchError::HostCapacity { .. })));
            assert!(warm[1..]
                .iter()
                .all(|id| supervisor.scheduler.is_reserved(*id)));
            assert!(!supervisor.creates_waiting_for_capacity());
            supervisor.abort_unstarted_boot(&ticket).await;
        });
        supervisor.warm_claims.lock().unwrap().clear();
        while supervisor.reclaim_idle_warm() {}
    }

    #[test]
    fn failed_warm_reclaim_retains_unclaimable_owner_and_retries_cleanup() {
        for mode in ["reclaim", "exit", "stop"] {
            let supervisor = test_supervisor();
            let spec = spawn_config(false, Some(PathBuf::from("/images/a.ext4")));
            let id = Uuid::new_v4();
            supervisor
                .scheduler
                .try_reserve(id, ResourceShape::new(1, 1))
                .unwrap();
            let socket =
                PathBuf::from(format!("target/taritd-supervisor-test/failed-reclaim-{id}"));
            // A directory at the socket path makes unlink fail after the process
            // stops. This exercises actual teardown rather than a mock result.
            std::fs::create_dir_all(&socket).unwrap();
            let process = ManagedProcess::new(Command::new("sleep").arg("30").spawn().unwrap());
            if mode == "exit" {
                process.kill_wait().unwrap();
            }
            supervisor.warm.lock().unwrap().push_back(WarmVm {
                given_egress: false,
                retiring: false,
                retirement: WarmRetirement::default(),
                id,
                vm: RunningVm::new(process.pid, socket.clone(), process, None),
                spec: spec.clone(),
                handover: None,
            });
            match mode {
                "reclaim" => assert!(!supervisor.reclaim_idle_warm()),
                "stop" => assert!(supervisor.stop_vm(id).is_err()),
                "exit" => supervisor.scan_for_exited_processes(),
                _ => unreachable!(),
            }
            // Teardown confirmed the VMM dead before a later step failed, so
            // its capacity is back at once; only the entry is retained.
            assert!(
                !supervisor.scheduler.is_reserved(id),
                "{mode}: a dead warm VMM kept its capacity"
            );
            assert_eq!(supervisor.warm_count(&spec), 0);
            assert!(!supervisor.has_warm_outside(|_| false));
            assert!(supervisor.warm.lock().unwrap()[0].retiring);
            let outcome = tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(supervisor.take_warm_with_publication(
                    &spec,
                    &OwnedTaskControl::new(),
                    |_| async { Ok(()) },
                    |_, _, _| async { Ok::<(), PublicationFailure>(()) },
                ))
                .unwrap();
            assert!(matches!(outcome, WarmClaimOutcome::NoMatch));
            // Backed off: the next scan does not retry yet.
            supervisor.scan_for_exited_processes();
            assert_eq!(
                supervisor.warm.lock().unwrap()[0]
                    .retirement
                    .failed_attempts,
                1,
                "{mode}: retried without backoff"
            );
            supervisor.make_warm_cleanup_due_for_test(id);
            supervisor.scan_for_exited_processes();
            assert_eq!(supervisor.warm.lock().unwrap().len(), 1);
            assert_eq!(
                supervisor.warm.lock().unwrap()[0]
                    .retirement
                    .failed_attempts,
                2
            );
            assert!(!supervisor.scheduler.is_reserved(id));
            std::fs::remove_dir(&socket).unwrap();
            supervisor.make_warm_cleanup_due_for_test(id);
            supervisor.scan_for_exited_processes();
            assert!(supervisor.warm.lock().unwrap().is_empty());
            assert!(!supervisor.scheduler.is_reserved(id));
            supervisor.scan_for_exited_processes(); // Idempotent after successful retry.
            assert!(supervisor.pending_unexpected_exits().is_empty());
        }
    }

    /// Failed attempts do not establish that resources can be reused.
    #[cfg(target_os = "linux")]
    #[test]
    fn unconfirmed_warm_vmm_keeps_capacity_after_repeated_cleanup_failures() {
        let supervisor = test_supervisor();
        let spec = spawn_config(false, Some(PathBuf::from("/images/a.ext4")));
        let id = Uuid::new_v4();
        supervisor
            .scheduler
            .try_reserve(id, ResourceShape::new(1, 1))
            .unwrap();
        // Not a pidfd: SIGKILL through it fails, so teardown can never
        // confirm this "VMM" dead. No real process is signalled.
        let not_a_pidfd: OwnedFd = File::open("/dev/null").unwrap().into();
        let process = ManagedProcess::adopted(u32::MAX - 7, not_a_pidfd);
        supervisor.warm.lock().unwrap().push_back(WarmVm {
            given_egress: false,
            retiring: false,
            retirement: WarmRetirement::default(),
            id,
            vm: RunningVm::new(
                process.pid,
                PathBuf::from(format!(
                    "target/taritd-supervisor-test/unconfirmed-{id}.sock"
                )),
                process,
                None,
            ),
            spec,
            handover: None,
        });
        assert!(!supervisor.reclaim_idle_warm());
        for attempt in 1..=8 {
            if attempt > 1 {
                supervisor.make_warm_cleanup_due_for_test(id);
                supervisor.scan_for_exited_processes();
            }
            let retirement = supervisor.warm.lock().unwrap()[0].retirement;
            assert_eq!(retirement.failed_attempts, attempt);
            assert!(!retirement.capacity_released, "attempt {attempt}");
            assert!(supervisor.scheduler.is_reserved(id), "attempt {attempt}");
        }
        assert_eq!(supervisor.scheduler.usage().vm_count, 1);
        supervisor.warm.lock().unwrap().clear();
    }

    /// One exit scan reconciles user VM exits before it spends time on
    /// retrying failed warm cleanup.
    #[test]
    fn exit_scan_detects_user_vm_exits_before_retrying_warm_cleanup() {
        let supervisor = test_supervisor();
        let warm_id = Uuid::new_v4();
        supervisor
            .scheduler
            .try_reserve(warm_id, ResourceShape::new(1, 1))
            .unwrap();
        let socket = PathBuf::from(format!(
            "target/taritd-supervisor-test/scan-order-{warm_id}"
        ));
        // A directory at the socket path keeps the warm cleanup failing.
        std::fs::create_dir_all(&socket).unwrap();
        let warm_process = ManagedProcess::new(Command::new("sleep").arg("30").spawn().unwrap());
        supervisor.warm.lock().unwrap().push_back(WarmVm {
            given_egress: false,
            retiring: true,
            retirement: WarmRetirement::default(),
            id: warm_id,
            vm: RunningVm::new(warm_process.pid, socket.clone(), warm_process, None),
            spec: spawn_config(false, Some(PathBuf::from("/images/a.ext4"))),
            handover: None,
        });
        let user_id = Uuid::new_v4();
        supervisor.reserve_existing_for_test(user_id);
        let user_process = ManagedProcess::new(Command::new("true").spawn().unwrap());
        user_process.owned_child().lock().unwrap().wait().unwrap();
        supervisor.running.lock().unwrap().insert(
            user_id,
            RunningVm::new(user_process.pid, PathBuf::new(), user_process.clone(), None),
        );
        TEST_WARM_CLEANUP_SAW_UNEXPECTED_EXITS.with(|seen| seen.set(None));
        supervisor.scan_for_exited_processes();
        assert_eq!(
            TEST_WARM_CLEANUP_SAW_UNEXPECTED_EXITS.with(|seen| seen.get()),
            Some(1),
            "warm cleanup retry ran before the user VM exit was reconciled"
        );
        let exits = supervisor.pending_unexpected_exits();
        assert_eq!(exits.len(), 1);
        assert_eq!(exits[0].id, user_id);
        std::fs::remove_dir(&socket).unwrap();
        supervisor.make_warm_cleanup_due_for_test(warm_id);
        supervisor.scan_for_exited_processes();
        assert!(supervisor.warm.lock().unwrap().is_empty());
        assert!(!supervisor.scheduler.is_reserved(warm_id));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_ledger_blocks_refill_and_failed_boot_backs_off_until_shutdown() {
        let template = test_supervisor();
        let mut config = template.config.clone();
        config.warm_pool.enabled = true;
        config.warm_pool.replenish_concurrency = 2;
        config.warm_pool.classes = vec![WarmClass::learned(
            1,
            256,
            Some("rootfs".into()),
            1000,
            None,
        )];
        config.warm_pool.classes[0].restore = false;
        let supervisor = Arc::new(VmmSupervisor::new(config.clone()));
        let estimate = Arc::new(Scheduler::new(config.clone()));
        // Even with a huge target, a full ledger must prevent all attempts.
        let reservations: Vec<_> = (0..config.max_vms).map(|_| Uuid::new_v4()).collect();
        for id in &reservations {
            estimate
                .try_reserve(*id, ResourceShape::new(1, 256))
                .unwrap();
            supervisor
                .scheduler
                .try_reserve(*id, ResourceShape::new(1, 256))
                .unwrap();
        }
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(None);
        let replenisher = crate::warmpool::spawn_replenisher(
            Arc::clone(&supervisor),
            config,
            Arc::clone(&estimate),
            shutdown_rx,
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert_eq!(supervisor.warm_spawn_attempts.load(Ordering::Relaxed), 0);

        // Simulate a race: the estimate has room, but foreground requests
        // have taken every slot by the time each spawn tries to reserve it.
        // Verify bounded retries and shutdown without starting any VMM.
        for id in reservations {
            assert!(estimate.release(id));
        }
        let started = std::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(5), async {
            while supervisor.warm_spawn_attempts.load(Ordering::Relaxed) < 2 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        // Sample early in the idle interval, relative to the first completed
        // batch. A loaded runner may oversleep past the idle interval, so the
        // count is only checked when the sample really was early.
        let batch_done = std::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let attempts = supervisor.warm_spawn_attempts.load(Ordering::Relaxed);
        if batch_done.elapsed() < Duration::from_millis(120) {
            assert_eq!(attempts, 2);
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while supervisor.warm_spawn_attempts.load(Ordering::Relaxed) < 4 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert!(started.elapsed() >= Duration::from_secs(1));
        shutdown_tx.send(Some("test")).unwrap();
        tokio::time::timeout(
            Duration::from_secs(1),
            replenisher.quiesce(Duration::from_millis(20)),
        )
        .await
        .unwrap();
        assert_eq!(supervisor.warm_spawn_attempts.load(Ordering::Relaxed), 4);
        assert!(supervisor.warm.lock().unwrap().is_empty());
    }

    #[test]
    fn a_failed_restore_is_remembered_until_a_clone_restores() {
        let supervisor = test_supervisor();
        let spec = spawn_config(false, Some(PathBuf::from("/images/a")));
        let other = spawn_config(false, Some(PathBuf::from("/images/b")));
        let failed = OrchError::Vmm("guest repair failed".into());

        // Neither a full host nor a shutdown is held against the golden.
        for error in [
            OrchError::HostCapacity {
                message: "full".into(),
                retry_after_secs: 1,
            },
            OrchError::Overloaded {
                message: "taritd is shutting down".into(),
                retry_after_secs: 1,
            },
        ] {
            supervisor.note_restore(&spec, Some(&error));
            assert!(!supervisor.restores_failing(&spec));
        }

        supervisor.note_restore(&spec, Some(&failed));
        assert!(supervisor.restores_failing(&spec));
        assert!(!supervisor.restores_failing(&other));
        // A full host does not end it either; a clone that restores does.
        supervisor.note_restore(
            &spec,
            Some(&OrchError::HostCapacity {
                message: "full".into(),
                retry_after_secs: 1,
            }),
        );
        assert!(supervisor.restores_failing(&spec));
        supervisor.note_restore(&spec, None);
        assert!(!supervisor.restores_failing(&spec));

        // So does a new golden, and the end of the class.
        supervisor.note_restore(&spec, Some(&failed));
        supervisor.publish_missing_golden_for_test(spec.clone());
        assert!(!supervisor.restores_failing(&spec));
        supervisor.note_restore(&spec, Some(&failed));
        supervisor.note_restore(&other, Some(&failed));
        supervisor.retain_goldens(|kept| *kept == other);
        assert!(!supervisor.restores_failing(&spec));
        assert!(supervisor.restores_failing(&other));

        // Without any refill to try again, creates do after a while.
        if let Some(long_ago) = Instant::now().checked_sub(RESTORE_FAILURE_PAUSE) {
            supervisor
                .restore_failures
                .lock()
                .unwrap()
                .insert(other.clone(), long_ago);
            assert!(!supervisor.restores_failing(&other));
        }
    }

    /// Creates stop cloning a golden whose clones fail, and rely on the refill
    /// to find out when it works again. So the refill must not stop.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refill_keeps_trying_a_golden_that_fails_to_restore() {
        let template = test_supervisor();
        let mut config = template.config.clone();
        config.vmm_bin = "target/never-created/vmm".into();
        config.warm_pool.enabled = true;
        config.warm_pool.replenish_concurrency = 1;
        config.warm_pool.classes = vec![WarmClass::learned(1, 256, Some("rootfs".into()), 1, None)];
        let spec = VmSpawnConfig::from_warm_class(&config, &config.warm_pool.classes[0]);
        let supervisor = Arc::new(VmmSupervisor::new(config.clone()));
        let scheduler = Arc::new(Scheduler::new(config.clone()));
        supervisor.publish_missing_golden_for_test(spec.clone());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(None);
        let replenisher = crate::warmpool::spawn_replenisher(
            Arc::clone(&supervisor),
            config,
            scheduler,
            shutdown_rx,
        )
        .unwrap();
        let tries = |wanted: usize| {
            let supervisor = Arc::clone(&supervisor);
            async move {
                while supervisor.warm_spawn_attempts_for_test() < wanted {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), tries(1))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while !supervisor.restores_failing(&spec) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a failed refill must be remembered");
        tokio::time::timeout(Duration::from_secs(20), tries(3))
            .await
            .expect("the refill must go on");
        shutdown_tx.send(Some("test")).unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            replenisher.quiesce(Duration::from_millis(20)),
        )
        .await
        .unwrap();
    }

    /// A supervisor over stand-in VMMs whose only warm class may require the
    /// hook, on a node that may require it too.
    fn hook_supervisor(
        class_requires: bool,
        node_requires: bool,
        hook_succeeds: bool,
    ) -> (Arc<VmmSupervisor>, VmSpawnConfig, super::fake_vmm::FakeVmms) {
        let mut config = test_supervisor().config.clone();
        config.warm_pool.enabled = true;
        config.warm_pool.replenish_concurrency = 1;
        let mut class = WarmClass::learned(1, 256, Some("rootfs".into()), 1, None);
        class.require_post_fork_hook = class_requires;
        config.warm_pool.classes = vec![class];
        config.require_post_fork_hook = node_requires;
        let vmms =
            super::fake_vmm::FakeVmms::start(&mut config, super::fake_vmm::guest(hook_succeeds));
        let spec = VmSpawnConfig::from_warm_class(&config, &config.warm_pool.classes[0]);
        let supervisor = Arc::new(VmmSupervisor::new(config));
        supervisor.publish_missing_golden_for_test(spec.clone());
        (supervisor, spec, vmms)
    }

    #[test]
    fn a_class_that_requires_the_hook_pools_a_copy_only_after_it_ran() {
        use tarit_proto::CloneRepairPolicy::{Identity, RequireHook};
        for (class_requires, node_requires, hook_succeeds, asked) in [
            (false, false, false, Identity),
            (false, true, false, RequireHook),
            (true, false, false, RequireHook),
            (true, false, true, RequireHook),
            (true, true, true, RequireHook),
        ] {
            let case = format!("class {class_requires}, node {node_requires}, {hook_succeeds}");
            let (supervisor, spec, vmms) =
                hook_supervisor(class_requires, node_requires, hook_succeeds);
            let class = supervisor.config.warm_pool.classes[0].clone();
            let bundle = supervisor.golden(&spec).unwrap();
            let restored = test_runtime()
                .block_on(Arc::clone(&supervisor).spawn_warm_restore(class, bundle, false));
            assert_eq!(vmms.restores(), [Some(asked)], "{case}");
            let pooled = asked == Identity || hook_succeeds;
            assert_eq!(restored.is_ok(), pooled, "{case}: {restored:?}");
            assert_eq!(supervisor.warm_count(&spec), usize::from(pooled), "{case}");
            assert_eq!(
                supervisor.restore_failure_count(&spec),
                u64::from(!pooled),
                "{case}"
            );
            // The copy is gone, with the room it took.
            if !pooled {
                assert!(supervisor.booting.lock().unwrap().is_empty(), "{case}");
                assert!(supervisor.running.lock().unwrap().is_empty(), "{case}");
                assert_eq!(supervisor.scheduler.usage().vm_count, 0, "{case}");
            }
            supervisor.stop_all().unwrap();
        }
    }

    /// A tenant's own snapshot, fork or wake of a VM from the class.
    #[test]
    fn a_class_that_requires_the_hook_leaves_other_restores_to_the_node() {
        use tarit_proto::CloneRepairPolicy::{Identity, RequireHook};
        for (node_requires, asked) in [(false, Identity), (true, RequireHook)] {
            let (supervisor, spec, vmms) = hook_supervisor(true, node_requires, false);
            let ticket = test_runtime()
                .block_on(supervisor.begin_boot_with_registration(
                    Uuid::new_v4(),
                    SpawnPurpose::Live,
                    spec.resource_shape(),
                    || async { Ok(()) },
                ))
                .unwrap();
            let shape = spec.resource_shape();
            let restored = supervisor.restore_vm(
                ticket,
                "tenant.snap".into(),
                None,
                spec,
                shape,
                VerifiedSnapshotIntegrity {
                    manifest_path: "tenant.manifest".into(),
                    manifest_sha256: String::new(),
                    overlay: None,
                    chunk_size: 0,
                    verified_disk: None,
                },
            );
            assert_eq!(restored.is_ok(), !node_requires);
            assert_eq!(vmms.restores(), [Some(asked)]);
            if let Ok(booted) = restored {
                let _ = supervisor.discard_booted_vm(booted);
            }
            supervisor.stop_all().unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_class_whose_hook_always_fails_is_retried_with_backoff() {
        let (supervisor, spec, vmms) = hook_supervisor(true, false, false);
        let config = supervisor.config.clone();
        let scheduler = Arc::new(Scheduler::new(config.clone()));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(None);
        let started = Instant::now();
        let replenisher = crate::warmpool::spawn_replenisher(
            Arc::clone(&supervisor),
            config,
            scheduler,
            shutdown_rx,
        )
        .unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            while supervisor.restore_failure_count(&spec) < 3 {
                assert_eq!(supervisor.warm_count(&spec), 0);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the refill must go on");
        // One second after the first failure, two after the second.
        assert!(started.elapsed() >= Duration::from_secs(3));
        assert_eq!(vmms.restores().len(), 3);
        shutdown_tx.send(Some("test")).unwrap();
        replenisher.quiesce(Duration::from_millis(20)).await;
        assert_eq!(supervisor.warm_count(&spec), 0);
        let stopping = Arc::clone(&supervisor);
        tokio::task::spawn_blocking(move || stopping.stop_all())
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn learned_classes_keep_the_most_recently_demanded_and_expire_when_idle() {
        let supervisor = test_supervisor();
        let spec = |name: &str| spawn_config(false, Some(PathBuf::from(format!("/images/{name}"))));
        let class = |name: &str| {
            WarmClass::learned(
                1,
                256,
                Some(PathBuf::from(format!("/images/{name}"))),
                4,
                None,
            )
        };
        assert!(supervisor.learn_warm_class(spec("a"), class("a"), 2));
        assert!(supervisor.learn_warm_class(spec("b"), class("b"), 2));
        // Fresh demand for a makes b the least recently asked for.
        assert!(supervisor.learn_warm_class(spec("a"), class("a"), 2));
        assert!(supervisor.learn_warm_class(spec("c"), class("c"), 2));
        assert!(supervisor.learned_warm_class(&spec("a")).is_some());
        assert!(supervisor.learned_warm_class(&spec("b")).is_none());
        assert!(supervisor.learned_warm_class(&spec("c")).is_some());
        assert!(!supervisor.learn_warm_class(spec("d"), class("d"), 0));

        assert_eq!(
            supervisor
                .learned_warm_classes(Duration::from_secs(60))
                .len(),
            2
        );
        std::thread::sleep(Duration::from_millis(20));
        assert!(supervisor
            .learned_warm_classes(Duration::from_millis(10))
            .is_empty());
        assert!(supervisor.learned_classes_snapshot().is_empty());
    }

    #[test]
    fn overlay_copy_and_hash_stop_at_cancellation_checkpoints() {
        let dir = PathBuf::from(format!("target/overlay-cancel-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let source_path = dir.join("source");
        let destination_path = dir.join("destination");
        let bytes = vec![7u8; 4 * 1024 * 1024];
        std::fs::write(&source_path, &bytes).unwrap();
        std::fs::set_permissions(&source_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let source = File::open(&source_path).unwrap();
        let destination = File::create(&destination_path).unwrap();
        // Force the real fallback, including on reflink-capable Linux filesystems.
        let checks = std::cell::Cell::new(0);
        let error =
            copy_artifact_data_fallback_checked(&source, &destination, bytes.len() as u64, &|| {
                checks.set(checks.get() + 1);
                if destination.metadata()?.len() >= 1024 * 1024 {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "injected cancellation",
                    ))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
        assert_eq!(destination.metadata().unwrap().len(), 1024 * 1024);
        assert!(checks.get() >= 2);
        let hash_checks = std::cell::Cell::new(0);
        let error = hash_artifact_range_checked(
            &source,
            tarit_proto::ArtifactKind::Overlay,
            0,
            bytes.len() as u64,
            64 * 1024,
            &|| {
                hash_checks.set(hash_checks.get() + 1);
                if hash_checks.get() == 3 {
                    Err(OrchError::Internal("injected hash cancellation".into()))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("injected hash cancellation"));
        assert_eq!(hash_checks.get(), 3, "stopped after the first hash window");
        // Actual private-copy ownership compensation also removes its new inode.
        let staged = dir.join("staged");
        for durability in [ArtifactDurability::Synced, ArtifactDurability::Ephemeral] {
            let copy_checks = std::cell::Cell::new(0);
            assert!(copy_private_artifact_owned_checked(
                &source_path,
                &staged,
                unsafe { libc::geteuid() }, // SAFETY: takes no arguments and cannot fail.
                durability,
                &|| {
                    copy_checks.set(copy_checks.get() + 1);
                    if copy_checks.get() >= 2 {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::Interrupted,
                            "cancel",
                        ))
                    } else {
                        Ok(())
                    }
                }
            )
            .is_err());
            assert!(!staged.exists());
        }
        assert_eq!(std::fs::read(&source_path).unwrap(), bytes);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dropping_overlay_writer_joins_before_jail_directory_cleanup() {
        let dir = PathBuf::from(format!("target/overlay-join-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let destination = dir.join("disk.cow");
        let cancellation = Arc::new(SeedCancellation {
            requested: AtomicBool::new(false),
            boot: None,
        });
        let worker_cancellation = Arc::clone(&cancellation);
        let target = destination.clone();
        let (started_tx, started_rx) = mpsc::channel();
        let stopped = Arc::new(AtomicBool::new(false));
        let worker_stopped = Arc::clone(&stopped);
        let thread = thread::spawn(move || {
            std::fs::write(target, b"partial disk").unwrap();
            started_tx.send(()).unwrap();
            while worker_cancellation.check().is_ok() {
                thread::sleep(Duration::from_millis(1));
            }
            worker_stopped.store(true, Ordering::Release);
            Err(OrchError::Internal("cancelled".into()))
        });
        let seeding = FileSeeding {
            destination: destination.clone(),
            thread: Some(thread),
            spawn_error: None,
            keep: false,
            cancellation,
        };
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(seeding);
        assert!(stopped.load(Ordering::Acquire));
        assert!(!destination.exists());
        std::fs::remove_dir(dir).expect("joined writer removed before jail release");
    }

    #[test]
    fn lifecycle_cancellation_interrupts_overlay_seeding_and_removes_destination() {
        let dir = PathBuf::from(format!("target/overlay-boot-cancel-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source");
        let destination = dir.join("disk.cow");
        std::fs::write(&source, b"private disk").unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).unwrap();
        let boot = Arc::new(BootControl::new(SpawnPurpose::Refill));
        boot.request_cancellation();
        let error = FileSeeding::start(
            source.clone(),
            destination.clone(),
            None,
            None,
            0,
            None,
            Some(boot),
        )
        .finish()
        .unwrap_err();
        assert!(error.to_string().contains("cancelled"));
        assert!(!destination.exists());
        assert_eq!(std::fs::read(source).unwrap(), b"private disk");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Longer than `FileIdentity::settled` asks for, with its whole seconds.
    const SETTLED: Duration = Duration::from_millis(3100);

    /// A snapshot of 2 RAM chunks and `disk`, its files settled, and its record.
    fn settled_snapshot(dir: &Path, disk: &[u8]) -> tarit_store::SnapshotRecord {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (ram_path, overlay_path) = (dir.join("snapshot.ram"), dir.join("snapshot.cow"));
        let memory = vec![0x5a; tarit_proto::INTEGRITY_CHUNK_SIZE as usize * 2];
        let mut ram = Vec::new();
        ram.extend_from_slice(b"VMSN");
        ram.extend_from_slice(&1u16.to_le_bytes());
        ram.extend_from_slice(&0u16.to_le_bytes());
        ram.extend_from_slice(&5u64.to_le_bytes());
        ram.extend_from_slice(&0u32.to_le_bytes());
        ram.extend_from_slice(&(memory.len() as u64).to_le_bytes());
        ram.extend_from_slice(&0u32.to_le_bytes());
        ram.extend_from_slice(b"state");
        ram.extend_from_slice(&memory);
        for (path, bytes) in [(&ram_path, ram.as_slice()), (&overlay_path, disk)] {
            std::fs::write(path, bytes).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let artifacts = vec![
            OwnedArtifact::capture(&ram_path).unwrap(),
            OwnedArtifact::capture(&overlay_path).unwrap(),
        ];
        let manifest = snapshot_integrity_manifest(&artifacts, None)
            .unwrap()
            .encode()
            .unwrap();
        let path = ram_path.display().to_string();
        std::fs::write(snapshot_manifest_path(&path), &manifest).unwrap();
        std::thread::sleep(SETTLED);
        tarit_store::SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            path,
            overlay_path: Some(overlay_path.display().to_string()),
            host_id: "host".into(),
            owner_key: None,
            api_key_id: None,
            vm_id: Uuid::new_v4(),
            ephemeral_owner_vm_id: None,
            memory_mib: None,
            vcpus: None,
            kernel_path: None,
            rootfs_path: None,
            rootfs_read_only: None,
            cmdline: None,
            content_digest: Some(format!("sha256:{:x}", Sha256::digest(&manifest))),
            size_bytes: Some((ram.len() + disk.len()) as u64),
            allocated_bytes: None,
            created_at: tarit_types::Timestamp::now(),
        }
    }

    fn disk_hash_passes<T>(run: impl FnOnce() -> T) -> (T, usize) {
        TEST_DISK_INTEGRITY_HASH_PASSES.with(|passes| passes.set(0));
        let result = run();
        (
            result,
            TEST_DISK_INTEGRITY_HASH_PASSES.with(|passes| passes.get()),
        )
    }

    fn writable(path: &Path) -> File {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap()
    }

    /// Change one byte and set the mtime back, as a careful tamperer would.
    fn flip_byte(file: &File) {
        let modified = file.metadata().unwrap().modified().unwrap();
        let mut byte = [0u8; 1];
        file.read_exact_at(&mut byte, 70_000).unwrap();
        file.write_all_at(&[byte[0] ^ 1], 70_000).unwrap();
        file.set_modified(modified).unwrap();
    }

    #[test]
    fn a_snapshot_disk_is_read_once_for_as_long_as_it_does_not_change() {
        let dir = PathBuf::from(format!("target/verified-disk-{}", Uuid::new_v4()));
        let record = settled_snapshot(&dir, &vec![7u8; 128 * 1024]);
        let disk = dir.join("snapshot.cow");
        let handle = writable(&disk);
        let verify = || disk_hash_passes(|| verify_snapshot_integrity(&record));

        let (first, passes) = verify();
        let first = first.unwrap();
        assert_eq!(passes, 1);
        assert_eq!(
            first.verified_disk,
            Some(FileIdentity::of(&std::fs::metadata(&disk).unwrap()))
        );
        let (again, passes) = verify();
        assert_eq!((again.unwrap(), passes), (first, 0));

        // Another manifest for the very same file is not vouched for by the first.
        let mut lying = tarit_proto::IntegrityManifest::decode(
            &std::fs::read(snapshot_manifest_path(&record.path)).unwrap(),
        )
        .unwrap();
        for artifact in &mut lying.artifacts {
            if artifact.kind == tarit_proto::ArtifactKind::Overlay {
                artifact.chunk_hashes[1] = [0u8; 32];
            }
        }
        let genuine = std::fs::read(snapshot_manifest_path(&record.path)).unwrap();
        let lying = lying.encode().unwrap();
        std::fs::write(snapshot_manifest_path(&record.path), &lying).unwrap();
        let mut other = record.clone();
        other.content_digest = Some(format!("sha256:{:x}", Sha256::digest(&lying)));
        let error = verify_snapshot_integrity(&other).unwrap_err();
        assert!(error.to_string().contains("snapshot disk integrity"));
        std::fs::write(snapshot_manifest_path(&record.path), &genuine).unwrap();

        // Changed in place through a handle from before the check, with its old
        // size and mtime.
        flip_byte(&handle);
        let (changed, passes) = verify();
        assert!(changed
            .unwrap_err()
            .to_string()
            .contains("snapshot disk integrity"));
        assert_eq!(passes, 1);

        // Changed back: good again, but too new to be remembered.
        flip_byte(&handle);
        for _ in 0..2 {
            let (back, passes) = verify();
            assert_eq!((back.unwrap().verified_disk, passes), (None, 1));
        }

        // Another file in its place.
        std::thread::sleep(SETTLED);
        assert!(verify().0.unwrap().verified_disk.is_some());
        let swapped = dir.join("swapped");
        std::fs::copy(&disk, &swapped).unwrap();
        flip_byte(&writable(&swapped));
        std::fs::rename(&swapped, &disk).unwrap();
        assert!(verify().0.is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The API's threads are few, and requests wait while one reads a disk.
    #[tokio::test]
    async fn a_snapshot_disk_is_not_read_on_the_thread_that_asks() {
        let dir = PathBuf::from(format!("target/blocking-disk-{}", Uuid::new_v4()));
        let record = settled_snapshot(&dir, &vec![7u8; 128 * 1024]);
        TEST_DISK_INTEGRITY_HASH_PASSES.with(|passes| passes.set(0));
        let verified = verify_snapshot_integrity_async(&record, || None)
            .await
            .unwrap();
        assert!(verified.verified_disk.is_some());
        TEST_DISK_INTEGRITY_HASH_PASSES.with(|passes| assert_eq!(passes.get(), 0));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// What `starts` at once find, and how often they read the disk.
    async fn first_starts_at_once(
        record: &tarit_store::SnapshotRecord,
        starts: usize,
    ) -> (Vec<Result<VerifiedSnapshotIntegrity, OrchError>>, usize) {
        let disk = std::fs::metadata(record.overlay_path.as_ref().unwrap()).unwrap();
        let reads = || {
            let reads = test_disk_reads().lock().unwrap();
            reads.get(&(disk.dev(), disk.ino())).copied().unwrap_or(0)
        };
        let before = reads();
        let starts: Vec<_> = (0..starts)
            .map(|_| {
                let record = record.clone();
                tokio::spawn(async move { verify_snapshot_integrity_async(&record, || None).await })
            })
            .collect();
        let mut results = Vec::new();
        for start in starts {
            results.push(start.await.unwrap());
        }
        (results, reads() - before)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn many_first_starts_of_one_snapshot_read_its_disk_once() {
        let dir = PathBuf::from(format!("target/one-reader-{}", Uuid::new_v4()));
        let record = settled_snapshot(&dir, &vec![7u8; 8 * 1024 * 1024]);
        let (results, reads) = first_starts_at_once(&record, 64).await;
        assert!(results.iter().all(|start| start
            .as_ref()
            .is_ok_and(|verified| verified.verified_disk.is_some())));
        assert_eq!(reads, 1);
        // Damaged: every start finds that out for itself.
        flip_byte(&writable(&dir.join("snapshot.cow")));
        std::thread::sleep(SETTLED);
        let (results, reads) = first_starts_at_once(&record, 4).await;
        assert!(results.iter().all(|start| start
            .as_ref()
            .is_err_and(|error| error.to_string().contains("snapshot disk integrity"))));
        assert_eq!(reads, 4);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_waits_only_for_its_own_disk_and_only_while_it_is_wanted() {
        let dir = PathBuf::from(format!("target/own-disk-{}", Uuid::new_v4()));
        let record = settled_snapshot(&dir.join("a"), &vec![7u8; 128 * 1024]);
        let other = settled_snapshot(&dir.join("b"), &vec![8u8; 128 * 1024]);
        // As a start that is reading `record`'s disk.
        let reader = turn_to_read_disk(&record, || None).await.unwrap();
        assert!(reader.is_some());

        let wanted = Arc::new(AtomicBool::new(true));
        let still = Arc::clone(&wanted);
        let deleted = record.clone();
        let deleted = tokio::spawn(async move {
            let gone =
                || (!still.load(Ordering::SeqCst)).then(|| OrchError::NotFound("deleted".into()));
            verify_snapshot_integrity_async(&deleted, gone).await
        });
        let next = record.clone();
        let next =
            tokio::spawn(async move { verify_snapshot_integrity_async(&next, || None).await });
        verify_snapshot_integrity_async(&other, || None)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!deleted.is_finished() && !next.is_finished());
        wanted.store(false, Ordering::SeqCst);
        let error = deleted.await.unwrap().unwrap_err().to_string();
        assert!(error.contains("deleted"), "{error}");
        assert!(!next.is_finished());
        // The reader gave up without a result: the next one reads.
        drop(reader);
        assert!(next.await.unwrap().unwrap().verified_disk.is_some());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_disk_verified_before_a_restart_is_held_to_the_same_rule() {
        let dir = PathBuf::from(format!("target/remembered-disk-{}", Uuid::new_v4()));
        let record = settled_snapshot(&dir, &vec![7u8; 128 * 1024]);
        let disk = dir.join("snapshot.cow");
        let verify = || disk_hash_passes(|| verify_snapshot_integrity(&record));
        let identity = verify().0.unwrap().verified_disk.unwrap();
        let digest = record.content_digest.clone().unwrap();
        // What a taritd that starts now knows, with this from the record.
        let restart_with = |digest: &str| {
            verified_disks().lock().unwrap().remove(&identity.inode());
            keep_verified_disk(identity, digest.to_string());
        };

        restart_with(&digest);
        let (known, passes) = verify();
        assert_eq!((known.unwrap().verified_disk, passes), (Some(identity), 0));
        // For another manifest: read.
        restart_with(&format!("sha256:{}", "0".repeat(64)));
        let (known, passes) = verify();
        assert_eq!((known.unwrap().verified_disk, passes), (Some(identity), 1));
        // Changed while no taritd ran, with its old size and mtime.
        flip_byte(&writable(&disk));
        std::thread::sleep(SETTLED);
        restart_with(&digest);
        let (changed, passes) = verify();
        assert!(changed
            .unwrap_err()
            .to_string()
            .contains("snapshot disk integrity"));
        assert_eq!(passes, 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_restore_disk_is_read_again_unless_it_is_a_reflink_of_the_verified_file() {
        let dir = std::env::current_dir()
            .unwrap()
            .join(format!("target/cloned-disk-{}", Uuid::new_v4()));
        let record = settled_snapshot(&dir, &vec![7u8; 128 * 1024]);
        let disk = dir.join("snapshot.cow");
        let handle = writable(&disk);
        let verified = verify_snapshot_integrity(&record).unwrap();
        let cancellation = SeedCancellation {
            requested: AtomicBool::new(false),
            boot: None,
        };
        let seed = |name: &str, verified_disk| {
            let destination = dir.join(name);
            let result = disk_hash_passes(|| {
                seed_restore_overlay(
                    &disk,
                    &destination,
                    None,
                    verified.overlay.as_ref(),
                    verified.chunk_size,
                    verified_disk,
                    &cancellation,
                )
            });
            (result.0, result.1, std::fs::read(&destination).unwrap())
        };
        let bytes = std::fs::read(&disk).unwrap();
        let reflinks = directory_supports_reflink(&dir).unwrap_or(false);

        for name in ["first", "second"] {
            let (result, passes, copied) = seed(name, verified.verified_disk);
            result.unwrap();
            assert_eq!(passes, usize::from(!reflinks), "reflinks: {reflinks}");
            assert_eq!(copied, bytes);
        }
        // Nobody vouches for the source.
        let (result, passes, _) = seed("unknown", None);
        result.unwrap();
        assert_eq!(passes, 1);
        // The source is no longer what was verified.
        flip_byte(&handle);
        let (result, passes, _) = seed("changed", verified.verified_disk);
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("seeded restore disk integrity"));
        assert_eq!(passes, 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Older kernels report success for a reflink a full disk ended halfway.
    #[test]
    fn a_reflink_that_ended_halfway_is_no_copy_of_a_verified_disk() {
        let dir = std::env::current_dir()
            .unwrap()
            .join(format!("target/short-reflink-{}", Uuid::new_v4()));
        let record = settled_snapshot(&dir, &vec![7u8; 128 * 1024]);
        let verified = verify_snapshot_integrity(&record).unwrap();
        let cancellation = SeedCancellation {
            requested: AtomicBool::new(false),
            boot: None,
        };
        let seed = |name: &str, bytes| {
            let destination = dir.join(name);
            TEST_REFLINK_ENDS_AFTER.with(|end| end.set(Some(bytes)));
            let result = seed_restore_overlay(
                &dir.join("snapshot.cow"),
                &destination,
                None,
                verified.overlay.as_ref(),
                verified.chunk_size,
                verified.verified_disk,
                &cancellation,
            );
            TEST_REFLINK_ENDS_AFTER.with(|end| end.set(None));
            (result, destination.exists())
        };
        for bytes in [0, 64 * 1024, 128 * 1024 - 1] {
            let (result, left) = seed("short", bytes);
            let error = result.unwrap_err().to_string();
            assert!(error.contains("the reflink ended after"), "{error}");
            assert!(!left);
        }
        let (result, left) = seed("whole", 128 * 1024);
        result.unwrap();
        assert!(left);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn overlay_seeding_keeps_a_verified_upper_and_cleans_up_otherwise() {
        let dir = std::env::current_dir()
            .unwrap()
            .join(format!("target/overlay-seeding-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("snapshot.cow");
        std::fs::write(&source, vec![7u8; 128 * 1024]).unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).unwrap();
        let chunk = 64 * 1024;
        let manifest = hash_artifact_range(
            &File::open(&source).unwrap(),
            tarit_proto::ArtifactKind::Overlay,
            0,
            128 * 1024,
            chunk,
        )
        .unwrap();

        let kept = dir.join("kept.cow");
        let seeding = FileSeeding::start(
            source.clone(),
            kept.clone(),
            None,
            Some(manifest.clone()),
            chunk,
            None,
            None,
        );
        seeding.finish().unwrap();
        assert_eq!(std::fs::read(&kept).unwrap(), vec![7u8; 128 * 1024]);

        // An abandoned restore leaves nothing behind.
        let dropped = dir.join("dropped.cow");
        drop(FileSeeding::start(
            source.clone(),
            dropped.clone(),
            None,
            None,
            chunk,
            None,
            None,
        ));
        assert!(!dropped.exists());

        // A seeded upper that does not match the manifest is refused and removed.
        let mut wrong = manifest;
        wrong.chunk_hashes[1] = [0u8; 32];
        let damaged = dir.join("damaged.cow");
        let error = FileSeeding::start(
            source,
            damaged.clone(),
            None,
            Some(wrong),
            chunk,
            None,
            None,
        )
        .finish()
        .unwrap_err();
        assert!(error.to_string().contains("integrity"), "{error}");
        assert!(!damaged.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_new_prewarm_for_a_learned_class_retires_its_golden() {
        let supervisor = test_supervisor();
        let spec = spawn_config(false, Some(PathBuf::from("/images/node")));
        let other = spawn_config(false, Some(PathBuf::from("/images/py")));
        let class = WarmClass::learned(1, 256, Some(PathBuf::from("/images/node")), 4, None);
        assert!(!supervisor.set_learned_prewarm(&spec, Some("node -e 0".into())));
        assert!(supervisor.learn_warm_class(spec.clone(), class, 4));
        let bundle = |name: &str| OperatorGolden {
            snapshot_path: format!("target/never-created/{name}.snap"),
            overlay_path: None,
        };
        supervisor.publish_golden(spec.clone(), bundle("node"));
        supervisor.publish_golden(other.clone(), bundle("py"));

        // The same command keeps the golden.
        assert!(supervisor.set_learned_prewarm(&spec, None));
        assert!(supervisor.golden(&spec).is_some());

        assert!(supervisor.set_learned_prewarm(&spec, Some("node -e 0".into())));
        assert!(supervisor.golden(&spec).is_none());
        assert!(supervisor.golden(&other).is_some());
        assert_eq!(
            supervisor
                .learned_warm_class(&spec)
                .unwrap()
                .prewarm
                .as_deref(),
            Some("node -e 0")
        );
    }

    #[test]
    fn retiring_a_golden_deletes_only_its_own_files() {
        let supervisor = test_supervisor();
        let dir = std::env::current_dir()
            .unwrap()
            .join(format!("target/retire-goldens-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut bundles = Vec::new();
        for name in ["kept", "retired"] {
            let snapshot = dir.join(format!("{name}.snap"));
            let overlay = dir.join(format!("{name}.cow"));
            std::fs::write(&snapshot, b"memory").unwrap();
            std::fs::write(&overlay, b"disk").unwrap();
            let mut artifacts = vec![
                OwnedArtifact::capture(&snapshot).unwrap(),
                OwnedArtifact::capture(&overlay).unwrap(),
            ];
            supervisor.remember_golden_artifacts(&mut artifacts, &[]);
            let spec = spawn_config(false, Some(PathBuf::from(format!("/images/{name}"))));
            supervisor.publish_golden(
                spec.clone(),
                OperatorGolden {
                    snapshot_path: snapshot.display().to_string(),
                    overlay_path: Some(overlay.display().to_string()),
                },
            );
            bundles.push((spec, snapshot, overlay));
        }
        let (kept, retired) = (&bundles[0], &bundles[1]);

        supervisor.retain_goldens(|spec| spec == &kept.0);

        assert!(supervisor.golden(&kept.0).is_some());
        assert!(supervisor.golden(&retired.0).is_none());
        assert!(kept.1.exists() && kept.2.exists());
        assert!(!retired.1.exists() && !retired.2.exists());
        assert_eq!(supervisor.golden_artifacts.lock().unwrap().len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_warm_vm_still_held_by_its_restore_task_is_not_claimed_yet() {
        let supervisor = test_supervisor();
        let spec = spawn_config(false, Some(PathBuf::from("/images/a.ext4")));
        let id = Uuid::new_v4();
        let process = ManagedProcess::new(Command::new("true").spawn().unwrap());
        supervisor.warm.lock().unwrap().push_back(WarmVm {
            given_egress: false,
            retiring: false,
            retirement: WarmRetirement::default(),
            id,
            vm: RunningVm::new(
                process.pid,
                PathBuf::from("restoring-warm.sock"),
                process,
                None,
            ),
            spec: spec.clone(),
            handover: None,
        });
        // The restore that published this VM has not finished its task.
        let restore = supervisor
            .begin_owned_task(id, SpawnPurpose::Refill)
            .unwrap();
        let claim = || {
            let task = OwnedTaskControl::new();
            test_runtime().block_on(supervisor.take_warm_with_publication(
                &spec,
                &task,
                |_| async { Ok(()) },
                |_, _, _| async { Ok::<(), PublicationFailure>(()) },
            ))
        };
        assert!(matches!(claim(), Ok(WarmClaimOutcome::NoMatch)));
        assert!(!supervisor.reclaim_idle_warm());
        assert_eq!(supervisor.warm_count(&spec), 1);

        supervisor.finish_owned_task(&restore, Ok(()));
        assert!(!matches!(claim(), Ok(WarmClaimOutcome::NoMatch)));
    }

    #[test]
    fn capacity_waiters_are_counted_while_their_guards_live() {
        let supervisor = test_supervisor();
        assert!(!supervisor.creates_waiting_for_capacity());
        let first = supervisor.wait_for_capacity();
        let second = supervisor.wait_for_capacity();
        drop(first);
        assert!(supervisor.creates_waiting_for_capacity());
        drop(second);
        assert!(!supervisor.creates_waiting_for_capacity());
    }

    #[test]
    fn failed_boot_cleanup_retains_its_scheduler_reservation() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let ticket = test_runtime()
            .block_on(supervisor.begin_boot_with_registration(
                id,
                SpawnPurpose::Refill,
                ResourceShape::new(1, 1),
                || async { Ok(()) },
            ))
            .unwrap();
        let retained_socket = PathBuf::from(format!("target/taritd-supervisor-test/retained-{id}"));
        std::fs::create_dir_all(&retained_socket).unwrap();
        let process = ManagedProcess::new(Command::new("true").spawn().unwrap());
        let vm = RunningVm::new(process.pid, retained_socket.clone(), process, None);

        let error = supervisor.cleanup_boot_failure(
            id,
            &ticket.control,
            &vm,
            OrchError::Internal("injected boot failure".into()),
        );

        assert!(error
            .to_string()
            .contains("shutdown cleanup retained booting VM"));
        assert!(supervisor.booting.lock().unwrap().contains_key(&id));
        assert!(supervisor.scheduler.is_reserved(id));
        assert_eq!(
            supervisor.scheduler.local_capacity(1, 1).sandbox_count,
            1,
            "a retained VMM/socket cleanup must retain the matching capacity reservation"
        );
        std::fs::remove_dir(&retained_socket).unwrap();
    }

    #[test]
    fn cancelled_internal_boot_is_not_returned_as_a_user_stopped_transition() {
        let mut transitions = ShutdownTransitions::default();
        let internal_id = Uuid::new_v4();

        transitions.booting(internal_id, SpawnPurpose::Refill, Ok(()));
        let summary = transitions.finish().unwrap();

        assert!(summary.booting_ids.is_empty());
        assert_eq!(summary.booting, 0);
        assert_eq!(summary.internal_booting, 1);
    }

    fn assert_stop_all_cancellation_blocks_live_publication() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let process = ManagedProcess::new(Command::new("true").spawn().unwrap());
        let control = supervisor
            .track_booting(
                id,
                PathBuf::from("booting-publication.sock"),
                process.clone(),
                SpawnPurpose::Live,
            )
            .unwrap();
        let published = Arc::new(AtomicBool::new(false));
        let worker_supervisor = Arc::clone(&supervisor);
        let worker_control = Arc::clone(&control);
        let worker_published = Arc::clone(&published);
        let (vmm_ready_tx, vmm_ready_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            vmm_ready_tx.send(()).unwrap();
            worker_control.wait_for_cancellation();
            let vm = RunningVm::new(
                process.pid,
                PathBuf::from("booting-publication.sock"),
                process,
                None,
            );
            let result = test_runtime().block_on(worker_supervisor.publish_running_with(
                BootedVm {
                    id,
                    vm,
                    completion: BootCompletionGuard::new(&worker_control),
                    control: worker_control,
                },
                move |_, _| async move {
                    worker_published.store(true, Ordering::SeqCst);
                    Ok(())
                },
            ));
            assert!(result.is_err());
        });

        vmm_ready_rx.recv().unwrap();
        let summary = supervisor.stop_all().unwrap();
        worker.join().unwrap();

        assert_eq!(summary.booting_ids, vec![id]);
        assert!(!published.load(Ordering::SeqCst));
        assert!(!supervisor.is_running(id));
    }

    fn assert_single_stop_cancellation_blocks_live_publication() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        let process = ManagedProcess::new(Command::new("true").spawn().unwrap());
        let control = supervisor
            .track_booting(
                id,
                PathBuf::from("single-stop-publication.sock"),
                process.clone(),
                SpawnPurpose::Live,
            )
            .unwrap();
        let worker_supervisor = Arc::clone(&supervisor);
        let worker_control = Arc::clone(&control);
        let (ready_tx, ready_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            ready_tx.send(()).unwrap();
            worker_control.wait_for_cancellation();
            let result = test_runtime().block_on(worker_supervisor.publish_running_with(
                BootedVm {
                    id,
                    vm: RunningVm::new(
                        process.pid,
                        PathBuf::from("single-stop-publication.sock"),
                        process,
                        None,
                    ),
                    completion: BootCompletionGuard::new(&worker_control),
                    control: worker_control,
                },
                |_, _| async { Ok(()) },
            ));
            assert!(result.is_err());
        });

        ready_rx.recv().unwrap();
        supervisor
            .stop_vm(id)
            .expect("delete must cancel an in-flight boot");
        worker.join().unwrap();

        assert!(
            control.is_cancelled(),
            "delete must cancel the boot before it can publish Running"
        );
    }

    fn test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn network_lease_defers_teardown_until_final_release() {
        let alloc = NetAlloc {
            idx: 7,
            vm_id: Uuid::nil(),
            tap: "insta7".into(),
            host_ip: "172.16.0.29".into(),
            guest_ip: "172.16.0.30".into(),
            prefix: 30,
        };
        let mut state = NetworkLeaseState::default();
        state.acquire();

        assert_eq!(state.defer_teardown(alloc.clone()), None);
        assert_eq!(state.release(), Some(alloc));
        assert!(state.teardown_in_progress());
        state.complete_teardown();
        assert!(!state.teardown_in_progress());
    }

    #[test]
    fn restored_network_rebind_uses_typed_agent_repair() {
        let socket_path = PathBuf::from(format!(
            "target/taritd-restore-network-{}-{}.sock",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(socket_path.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).unwrap();
            let mut body = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut body).unwrap();
            let request: tarit_vmm_client::ApiRequest = serde_json::from_slice(&body).unwrap();
            assert!(matches!(
                request,
                tarit_vmm_client::ApiRequest::RepairGuestNetwork {
                    network: tarit_vmm_client::GuestNetworkRepair {
                        ref addr,
                        prefix: 30,
                        ref gateway,
                        ref dns_servers,
                    }
                } if addr == "172.16.0.30"
                    && gateway == "172.16.0.29"
                    && dns_servers.is_empty()
            ));
            let response = tarit_vmm_client::ApiResponse::GuestNetworkRepaired;
            let encoded = serde_json::to_vec(&response).unwrap();
            stream
                .write_all(&(encoded.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&encoded).unwrap();
            stream.flush().unwrap();
        });
        let allocation = NetAlloc {
            idx: 7,
            vm_id: Uuid::new_v4(),
            tap: "insta7".into(),
            host_ip: "172.16.0.29".into(),
            guest_ip: "172.16.0.30".into(),
            prefix: 30,
        };
        let connectivity = restored_guest_connectivity_command(&allocation).unwrap();
        assert_eq!(connectivity.get_program(), "ping");
        assert_eq!(
            connectivity
                .get_args()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            [
                "-4",
                "-n",
                "-c",
                "1",
                "-W",
                "2",
                "-I",
                "insta7",
                "172.16.0.30"
            ]
        );

        rebind_restored_guest_network(&socket_path, &allocation, &[]).unwrap();

        server.join().unwrap();
        std::fs::remove_file(socket_path).unwrap();
    }

    #[test]
    fn restored_network_rebind_rejects_non_ip_input_before_exec() {
        let allocation = NetAlloc {
            idx: 7,
            vm_id: Uuid::new_v4(),
            tap: "insta7".into(),
            host_ip: "172.16.0.29".into(),
            guest_ip: "172.16.0.30; reboot".into(),
            prefix: 30,
        };

        let error =
            rebind_restored_guest_network(Path::new("missing.sock"), &allocation, &[]).unwrap_err();

        assert!(error.to_string().contains("parse restored guest IPv4"));
    }

    #[test]
    fn shared_exit_scan_releases_resources_and_emits_reconcile_event() {
        let supervisor = test_supervisor();
        let id = Uuid::new_v4();
        supervisor.reserve_existing_for_test(id);
        let process = ManagedProcess::new(
            Command::new("sh")
                .arg("-c")
                .arg("exit 7")
                .spawn()
                .expect("spawn exiting VMM stand-in"),
        );
        let pid = process.pid;
        supervisor.running.lock().unwrap().insert(
            id,
            RunningVm::new(pid, PathBuf::new(), process.clone(), None),
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        let exit = loop {
            supervisor.scan_for_exited_processes();
            if let Some(exit) = supervisor.pending_unexpected_exits().into_iter().next() {
                break exit;
            }
            assert!(Instant::now() < deadline, "exit scan did not reconcile");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(exit.id, id);
        assert_eq!(exit.pid, pid);
        assert!(exit.status.contains('7'));
        assert_eq!(supervisor.pending_unexpected_exits(), vec![exit.clone()]);
        supervisor.scan_for_exited_processes();
        assert_eq!(supervisor.pending_unexpected_exits(), vec![exit.clone()]);
        supervisor.acknowledge_unexpected_exit(&exit);
        assert!(supervisor.pending_unexpected_exits().is_empty());
        assert!(!supervisor.is_running(id));
        assert_eq!(supervisor.scheduler.usage(), Default::default());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_cgroup_v2_self_path() {
        assert_eq!(
            parse_self_cgroup("0::/user.slice/taritd.service\n"),
            Some(PathBuf::from("/sys/fs/cgroup/user.slice/taritd.service"))
        );
        assert_eq!(
            parse_self_cgroup("0::/\n"),
            Some(PathBuf::from("/sys/fs/cgroup"))
        );
    }

    #[test]
    fn guest_readiness_gate_rejects_an_unresponsive_agent() {
        let error = wait_for_guest_ready(Duration::ZERO, || Ok(()), |_| Ok(false))
            .expect_err("an unresponsive guest must not pass the readiness gate");

        assert!(matches!(
            error,
            ReadinessWaitError::TimedOut(message) if message.contains("guest agent never became ready")
        ));
    }

    #[test]
    fn guest_readiness_gate_accepts_a_successful_probe() {
        let mut attempts = 0;

        wait_for_guest_ready(
            Duration::from_secs(1),
            || Ok(()),
            |_| {
                attempts += 1;
                Ok(true)
            },
        )
        .expect("a successful guest-agent probe must pass the readiness gate");

        assert_eq!(attempts, 1);
    }

    #[test]
    fn guest_readiness_gate_stops_when_refill_is_cancelled_between_probes() {
        let cancelled = AtomicBool::new(false);
        let mut attempts = 0;

        let error = wait_for_guest_ready(
            Duration::from_secs(1),
            || {
                if cancelled.load(Ordering::Acquire) {
                    return Err(shutdown_error());
                }
                Ok(())
            },
            |_| {
                attempts += 1;
                cancelled.store(true, Ordering::Release);
                Ok(false)
            },
        )
        .expect_err("a cancelled refill must stop waiting for guest readiness");

        assert_eq!(
            attempts, 1,
            "cancellation must prevent another readiness probe"
        );
        assert!(matches!(
            error,
            ReadinessWaitError::Cancelled(OrchError::Overloaded { .. })
        ));
    }

    #[test]
    fn boot_readiness_uses_the_full_guest_ready_window() {
        assert_eq!(
            readiness_timeout(ReadinessCheck::Boot),
            GUEST_READY_TIMEOUT,
            "newly booted, refilled, and golden-builder VMs need the full readiness window"
        );
    }

    #[test]
    fn resume_readiness_is_bounded() {
        assert_eq!(
            readiness_timeout(ReadinessCheck::Resume),
            RESUME_READY_TIMEOUT,
            "resume must prove the guest agent is usable without inheriting the full boot window"
        );
        assert!(RESUME_READY_TIMEOUT < GUEST_READY_TIMEOUT);
    }

    #[test]
    fn warm_handoff_exec_timeout_is_short_and_nonzero() {
        assert_eq!(
            readiness_exec_timeout_ms(Duration::from_secs(20)),
            1_000,
            "long boot readiness retains its existing per-exec timeout"
        );
        assert_eq!(
            readiness_exec_timeout_ms(Duration::from_millis(200)),
            200,
            "a wedged parked VM must not use the long readiness probe timeout"
        );
        assert_eq!(readiness_exec_timeout_ms(Duration::ZERO), 1);
    }

    #[test]
    fn readiness_request_timeout_is_capped_by_the_per_probe_limit() {
        assert_eq!(
            readiness_request_timeout(Duration::from_secs(20)),
            GUEST_READY_EXEC_TIMEOUT
        );
        assert_eq!(
            readiness_request_timeout(Duration::from_millis(200)),
            Duration::from_millis(200)
        );
    }

    #[test]
    fn readiness_poll_sleep_never_exceeds_the_remaining_deadline() {
        assert_eq!(
            readiness_poll_sleep(Duration::from_millis(200)),
            GUEST_READY_POLL_INTERVAL
        );
        assert_eq!(
            readiness_poll_sleep(Duration::from_millis(5)),
            Duration::from_millis(5)
        );
        assert_eq!(readiness_poll_sleep(Duration::ZERO), Duration::ZERO);
    }

    #[test]
    fn socket_wait_backoff_keeps_startup_quantization_below_five_milliseconds() {
        let mut delay = SOCKET_WAIT_INITIAL;
        let mut observed = Vec::new();
        for _ in 0..6 {
            observed.push(delay);
            delay = next_socket_wait_delay(delay);
        }
        assert_eq!(
            observed,
            vec![
                Duration::from_millis(1),
                Duration::from_millis(2),
                Duration::from_millis(4),
                Duration::from_millis(4),
                Duration::from_millis(4),
                Duration::from_millis(4),
            ]
        );
    }

    #[test]
    fn snapshot_disk_artifact_survives_source_deletion_and_seeds_private_restores() {
        let dir = PathBuf::from(format!("target/snapshot-disk-bundle-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create test directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("protect test directory");
        let source = dir.join("live.cow");
        let bundle = dir.join("snapshot.cow");
        let clone_a = dir.join("clone-a.cow");
        let clone_b = dir.join("clone-b.cow");
        let checkpoint = b"checkpoint-disk-state";

        let mut source_options = OpenOptions::new();
        source_options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut source_file = source_options.open(&source).expect("create live upper");
        source_file
            .write_all(checkpoint)
            .expect("write checkpoint state");
        source_file.sync_all().expect("sync live upper");
        drop(source_file);

        let bundle_artifact =
            copy_private_artifact(&source, &bundle).expect("capture snapshot disk artifact");
        std::fs::remove_file(&source).expect("delete source VM upper");
        let clone_a_artifact =
            copy_private_artifact(&bundle, &clone_a).expect("seed first restore");
        let clone_b_artifact =
            copy_private_artifact(&bundle, &clone_b).expect("seed second restore");

        assert_ne!(clone_a, clone_b, "restores must use unique writable uppers");
        assert_eq!(std::fs::read(&clone_a).unwrap(), checkpoint);
        assert_eq!(std::fs::read(&clone_b).unwrap(), checkpoint);
        std::fs::write(&clone_a, b"first-restore-private").expect("mutate first restore");
        assert_eq!(
            std::fs::read(&clone_b).unwrap(),
            checkpoint,
            "restores must not share writable disk state"
        );
        assert_eq!(
            std::fs::read(&bundle).unwrap(),
            checkpoint,
            "restore writes must not mutate the snapshot artifact"
        );

        clone_a_artifact.remove().unwrap();
        clone_b_artifact.remove().unwrap();
        bundle_artifact.remove().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn durable_ram_bundle_survives_removal_of_vmm_scratch_name() {
        let dir = PathBuf::from(format!("target/snapshot-ram-bundle-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create test directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("protect test directory");
        let scratch = dir.join("vmm-snap-123-456.snap");
        let durable = dir.join(format!("bundle-{}.ram", Uuid::new_v4()));
        let bytes = b"RAM snapshot contents";
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut scratch_file = options.open(&scratch).unwrap();
        scratch_file.write_all(bytes).unwrap();
        scratch_file.sync_all().unwrap();
        drop(scratch_file);

        let scratch_artifact = OwnedArtifact::capture(&scratch).unwrap();
        let durable_artifact = copy_private_artifact(&scratch, &durable).unwrap();
        assert!(scratch_artifact.remove().unwrap());
        assert!(!scratch.exists(), "released VMM scratch must be removed");
        assert_eq!(
            std::fs::read(&durable).unwrap(),
            bytes,
            "durable RAM bundle must not depend on the VMM scratch name"
        );

        durable_artifact.remove().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A VMM control socket that answers every request with `respond` until
    /// the test collects the requests it received, in arrival order.
    struct ScriptedVmm {
        stop: Arc<AtomicBool>,
        server: Option<thread::JoinHandle<Vec<serde_json::Value>>>,
    }

    impl ScriptedVmm {
        fn start(
            socket_path: &Path,
            mut respond: impl FnMut(&serde_json::Value) -> tarit_vmm_client::ApiResponse
                + Send
                + 'static,
        ) -> Self {
            let listener = std::os::unix::net::UnixListener::bind(socket_path)
                .expect("bind scripted VMM socket");
            listener
                .set_nonblocking(true)
                .expect("make scripted VMM socket nonblocking");
            let stop = Arc::new(AtomicBool::new(false));
            let server_stop = Arc::clone(&stop);
            let server = thread::spawn(move || {
                let mut requests = Vec::new();
                while !server_stop.load(Ordering::Acquire) {
                    let mut stream = match listener.accept() {
                        Ok((stream, _)) => stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1));
                            continue;
                        }
                        Err(error) => panic!("accept scripted VMM client: {error}"),
                    };
                    stream
                        .set_nonblocking(false)
                        .expect("make scripted VMM stream blocking");
                    let mut length = [0_u8; 4];
                    stream.read_exact(&mut length).expect("read request length");
                    let mut body = vec![0; u32::from_be_bytes(length) as usize];
                    stream.read_exact(&mut body).expect("read request body");
                    let request: serde_json::Value =
                        serde_json::from_slice(&body).expect("decode request");
                    let response = serde_json::to_vec(&respond(&request)).expect("encode response");
                    requests.push(request);
                    stream
                        .write_all(&(response.len() as u32).to_be_bytes())
                        .expect("write response length");
                    stream.write_all(&response).expect("write response body");
                    stream.flush().expect("flush response");
                }
                requests
            });
            Self {
                stop,
                server: Some(server),
            }
        }

        fn requests(mut self) -> Vec<serde_json::Value> {
            self.stop.store(true, Ordering::Release);
            self.server
                .take()
                .expect("scripted VMM server")
                .join()
                .expect("join scripted VMM server")
        }
    }

    impl Drop for ScriptedVmm {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
        }
    }

    fn request_ops(requests: &[serde_json::Value]) -> Vec<&str> {
        requests
            .iter()
            .map(|request| request["op"].as_str().expect("request op"))
            .collect()
    }

    /// A supervisor with one running runtime whose VMM socket the test serves.
    struct SnapshotFixture {
        root: PathBuf,
        supervisor: Arc<VmmSupervisor>,
        id: Uuid,
        socket_path: PathBuf,
        /// Host directory the scripted VMM writes RAM scratch into, and the
        /// same directory as the VMM names it.
        scratch_host_dir: PathBuf,
        scratch_vmm_dir: String,
    }

    impl SnapshotFixture {
        fn new(name: &str, jailed: bool) -> Self {
            let root = PathBuf::from(format!("target/taritd-{name}-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let mut config = supervisor_config(&root);
            if jailed {
                // Leasing the test's own identity lets an unprivileged test
                // own the jail's files exactly as a jailed VMM would.
                config.vm_jail = Some(crate::config::VmJailConfig {
                    base_dir: std::env::current_dir().unwrap().join(&root).join("jails"),
                    uid_base: unsafe { libc::geteuid() },
                    gid_base: unsafe { libc::getegid() },
                    id_count: 1,
                    profile: crate::config::SUPPORTED_VM_JAIL_PROFILE.into(),
                    seccomp: true,
                    pid_namespace: false,
                    network_namespace: false,
                });
            }
            let supervisor = Arc::new(VmmSupervisor::new(config));
            let id = Uuid::new_v4();
            let (scratch_host_dir, scratch_vmm_dir) = match &supervisor.jails {
                Some(jails) => {
                    let lease = jails.lease(id).unwrap();
                    (lease.root.join("tmp"), "/tmp".to_string())
                }
                None => {
                    let dir = root.join("vmm-tmp");
                    let vmm_dir = dir.display().to_string();
                    (dir, vmm_dir)
                }
            };
            std::fs::create_dir_all(&scratch_host_dir).unwrap();
            let socket_path = root.join("vmm.sock");
            let process = ManagedProcess::new(Command::new("sleep").arg("30").spawn().unwrap());
            supervisor.running.lock().unwrap().insert(
                id,
                RunningVm::new(process.pid, socket_path.clone(), process, None),
            );
            Self {
                root,
                supervisor,
                id,
                socket_path,
                scratch_host_dir,
                scratch_vmm_dir,
            }
        }

        fn snapshot_dir(&self) -> PathBuf {
            self.supervisor.config.socket_dir.join("snapshots")
        }

        fn write_overlay(&self, contents: &[u8]) -> PathBuf {
            let path = self.root.join("live.cow");
            let mut options = OpenOptions::new();
            options.write(true).create_new(true).mode(0o600);
            let mut file = options.open(&path).expect("create live disk upper");
            file.write_all(contents).expect("write live disk upper");
            file.sync_all().expect("sync live disk upper");
            path
        }

        fn snapshot_dir_entries(&self) -> Vec<String> {
            let mut names = std::fs::read_dir(self.snapshot_dir())
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect::<Vec<_>>();
            names.sort();
            names
        }

        fn finish(self) {
            let vm = self
                .supervisor
                .running
                .lock()
                .unwrap()
                .remove(&self.id)
                .expect("test runtime is still registered");
            vm.process.kill_wait().unwrap();
            if let Some(jails) = &self.supervisor.jails {
                jails.release(self.id).unwrap();
            }
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }

    #[derive(Clone, Copy)]
    enum ScriptedRam {
        /// Write a private RAM scratch file and report it.
        Written,
        /// Report a RAM scratch path that does not exist.
        Unclaimable,
        /// Fail the snapshot request.
        Failed,
    }

    const SCRIPTED_RAM: &[u8] = b"scripted RAM snapshot";

    /// Contents of the disk uppers staged in the snapshot directory, as seen
    /// by the VMM at each RAM snapshot request.
    type StagedOverlays = Arc<Mutex<Vec<Vec<Vec<u8>>>>>;

    fn staged_overlay_contents(snapshot_dir: &Path) -> Vec<Vec<u8>> {
        let mut staged = std::fs::read_dir(snapshot_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                let name = path.file_name().unwrap().to_string_lossy();
                name.starts_with(".stage-") && name.ends_with(".cow")
            })
            .map(|path| std::fs::read(path).unwrap())
            .collect::<Vec<_>>();
        staged.sort();
        staged
    }

    fn scripted_snapshot_vmm(
        fixture: &SnapshotFixture,
        ram: ScriptedRam,
    ) -> (ScriptedVmm, StagedOverlays) {
        let staged = StagedOverlays::default();
        let observed = Arc::clone(&staged);
        let snapshot_dir = fixture.snapshot_dir();
        let scratch_host_dir = fixture.scratch_host_dir.clone();
        let scratch_vmm_dir = fixture.scratch_vmm_dir.clone();
        let mut snapshots = 0;
        let vmm = ScriptedVmm::start(&fixture.socket_path, move |request| {
            match request["op"].as_str() {
                Some("pause" | "resume" | "release_scratch") => tarit_vmm_client::ApiResponse::Ok,
                Some("snapshot") => {
                    observed
                        .lock()
                        .unwrap()
                        .push(staged_overlay_contents(&snapshot_dir));
                    snapshots += 1;
                    let name = format!("vmm-snap-{snapshots}.snap");
                    match ram {
                        ScriptedRam::Failed => tarit_vmm_client::ApiResponse::Err {
                            msg: "scripted RAM snapshot failure".into(),
                            code: None,
                        },
                        ScriptedRam::Unclaimable | ScriptedRam::Written => {
                            if matches!(ram, ScriptedRam::Written) {
                                let mut options = OpenOptions::new();
                                options.write(true).create_new(true).mode(0o600);
                                let mut file = options
                                    .open(scratch_host_dir.join(&name))
                                    .expect("create RAM scratch");
                                file.write_all(SCRIPTED_RAM).expect("write RAM scratch");
                            }
                            tarit_vmm_client::ApiResponse::Snapshot {
                                path: format!("{scratch_vmm_dir}/{name}"),
                                overlay_path: None,
                                volume_paths: Vec::new(),
                                integrity_path: None,
                                live_stats: None,
                            }
                        }
                    }
                }
                other => panic!("unexpected VMM request {other:?}"),
            }
        });
        (vmm, staged)
    }

    #[test]
    fn checkpoint_base_is_tracked_per_runtime_and_shared_by_its_clones() {
        let fixture = SnapshotFixture::new("checkpoint-base", false);
        let supervisor = &fixture.supervisor;
        assert_eq!(
            supervisor.checkpoint_base(fixture.id),
            None,
            "a new runtime has no checkpoint base"
        );

        supervisor.set_checkpoint_base(fixture.id, Some("/snapshots/a.snap".into()));
        assert_eq!(
            supervisor.checkpoint_base(fixture.id).as_deref(),
            Some("/snapshots/a.snap")
        );

        let unknown = Uuid::new_v4();
        supervisor.set_checkpoint_base(unknown, Some("/snapshots/b.snap".into()));
        assert_eq!(supervisor.checkpoint_base(unknown), None);
        assert!(
            !supervisor.running.lock().unwrap().contains_key(&unknown),
            "recording a base must not register a runtime"
        );

        let clone = supervisor
            .running
            .lock()
            .unwrap()
            .get(&fixture.id)
            .cloned()
            .unwrap();
        clone.set_checkpoint_base(Some("/snapshots/c.snap".into()));
        assert_eq!(
            supervisor.checkpoint_base(fixture.id).as_deref(),
            Some("/snapshots/c.snap"),
            "a cloned runtime entry must update the registered runtime's base"
        );
        supervisor.set_checkpoint_base(fixture.id, None);
        assert_eq!(*clone.checkpoint_base.lock().unwrap(), None);
        drop(clone);
        fixture.finish();
    }

    #[test]
    fn paused_snapshot_captures_disk_upper_before_ram_and_passes_checkpoint_base() {
        let fixture = SnapshotFixture::new("snapshot-bundle-order", false);
        fixture
            .supervisor
            .set_checkpoint_base(fixture.id, Some("/snapshots/restored-from.snap".into()));
        let disk = b"disk upper at the checkpoint";
        let overlay = fixture.write_overlay(disk);
        let (vmm, staged) = scripted_snapshot_vmm(&fixture, ScriptedRam::Written);

        let bundle = fixture
            .supervisor
            .snapshot_bundle_vm(fixture.id, true, Some(overlay), 1)
            .expect("snapshot bundle");
        let requests = vmm.requests();

        assert_eq!(
            request_ops(&requests),
            ["pause", "snapshot", "resume", "release_scratch"]
        );
        assert_eq!(
            requests[1],
            serde_json::json!({
                "op": "snapshot",
                "diff": false,
                "live": false,
                "capture_disks": false,
                "base": "/snapshots/restored-from.snap",
                "resume": true,
            })
        );
        assert_eq!(
            *staged.lock().unwrap(),
            vec![vec![disk.to_vec()]],
            "the disk upper must be staged before RAM is requested"
        );
        assert_eq!(std::fs::read(bundle.snapshot_path()).unwrap(), SCRIPTED_RAM);
        assert_eq!(
            std::fs::read(bundle.overlay_path().expect("bundle disk upper")).unwrap(),
            disk
        );
        assert!(
            !fixture.scratch_host_dir.join("vmm-snap-1.snap").exists(),
            "released RAM scratch must be removed"
        );
        assert_eq!(
            fixture.supervisor.checkpoint_base(fixture.id).as_deref(),
            Some(bundle.snapshot_path()),
            "an unjailed runtime's next base is the durable RAM snapshot"
        );
        drop(bundle);
        fixture.finish();
    }

    #[test]
    fn snapshot_of_paused_vm_leaves_it_paused_and_chains_checkpoint_bases() {
        let fixture = SnapshotFixture::new("snapshot-bundle-paused", false);
        let (vmm, staged) = scripted_snapshot_vmm(&fixture, ScriptedRam::Written);

        let first = fixture
            .supervisor
            .snapshot_bundle_vm(fixture.id, false, None, 1)
            .expect("first snapshot bundle");
        let second = fixture
            .supervisor
            .snapshot_bundle_vm(fixture.id, false, None, 1)
            .expect("second snapshot bundle");
        let requests = vmm.requests();

        assert_eq!(
            request_ops(&requests),
            ["snapshot", "release_scratch", "snapshot", "release_scratch"],
            "a VM the caller already paused is neither paused nor resumed"
        );
        assert_eq!(
            requests[0],
            serde_json::json!({
                "op": "snapshot",
                "diff": false,
                "live": false,
                "capture_disks": false,
            }),
            "without a recorded base and with resume=false both are omitted"
        );
        assert_eq!(
            requests[2],
            serde_json::json!({
                "op": "snapshot",
                "diff": false,
                "live": false,
                "capture_disks": false,
                "base": first.snapshot_path(),
            }),
            "the next checkpoint uses the previous one as its base"
        );
        assert_eq!(*staged.lock().unwrap(), vec![Vec::<Vec<u8>>::new(); 2]);
        assert_ne!(first.snapshot_path(), second.snapshot_path());
        assert_eq!(
            fixture.supervisor.checkpoint_base(fixture.id).as_deref(),
            Some(second.snapshot_path())
        );
        drop(first);
        drop(second);
        fixture.finish();
    }

    #[test]
    fn failed_ram_snapshot_discards_staged_disk_upper_and_resumes_vm() {
        let fixture = SnapshotFixture::new("snapshot-bundle-ram-failure", false);
        fixture
            .supervisor
            .set_checkpoint_base(fixture.id, Some("/snapshots/previous.snap".into()));
        let disk = b"disk upper";
        let overlay = fixture.write_overlay(disk);
        let (vmm, staged) = scripted_snapshot_vmm(&fixture, ScriptedRam::Failed);

        let error = match fixture
            .supervisor
            .snapshot_bundle_vm(fixture.id, true, Some(overlay), 1)
        {
            Ok(_) => panic!("a failed RAM snapshot must fail the bundle"),
            Err(error) => error,
        };
        let requests = vmm.requests();

        assert!(error.to_string().contains("snapshot RAM"), "{error}");
        assert_eq!(request_ops(&requests), ["pause", "snapshot", "resume"]);
        assert_eq!(requests[1]["base"], "/snapshots/previous.snap");
        assert_eq!(requests[1]["resume"], true);
        assert_eq!(*staged.lock().unwrap(), vec![vec![disk.to_vec()]]);
        assert_eq!(
            fixture.snapshot_dir_entries(),
            Vec::<String>::new(),
            "the staged disk upper must be discarded"
        );
        assert_eq!(
            fixture.supervisor.checkpoint_base(fixture.id).as_deref(),
            Some("/snapshots/previous.snap"),
            "a failed snapshot keeps the previous base"
        );
        fixture.finish();
    }

    #[test]
    fn unclaimable_ram_snapshot_discards_staged_disk_upper_and_resumes_vm() {
        let fixture = SnapshotFixture::new("snapshot-bundle-ram-claim", false);
        fixture
            .supervisor
            .set_checkpoint_base(fixture.id, Some("/snapshots/previous.snap".into()));
        let overlay = fixture.write_overlay(b"disk upper");
        let (vmm, _) = scripted_snapshot_vmm(&fixture, ScriptedRam::Unclaimable);

        let error = match fixture
            .supervisor
            .snapshot_bundle_vm(fixture.id, true, Some(overlay), 1)
        {
            Ok(_) => panic!("an unclaimable RAM snapshot must fail the bundle"),
            Err(error) => error,
        };
        let requests = vmm.requests();

        assert!(
            error.to_string().contains("capture RAM snapshot ownership"),
            "{error}"
        );
        assert_eq!(request_ops(&requests), ["pause", "snapshot", "resume"]);
        assert_eq!(fixture.snapshot_dir_entries(), Vec::<String>::new());
        assert_eq!(
            fixture.supervisor.checkpoint_base(fixture.id).as_deref(),
            Some("/snapshots/previous.snap")
        );
        fixture.finish();
    }

    #[test]
    fn jailed_snapshot_uses_restore_base_then_clears_it() {
        let fixture = SnapshotFixture::new("snapshot-bundle-jailed", true);
        assert!(fixture.supervisor.jails.is_some());
        fixture
            .supervisor
            .set_checkpoint_base(fixture.id, Some("/restore.snap".into()));
        let (vmm, _) = scripted_snapshot_vmm(&fixture, ScriptedRam::Written);

        let first = fixture
            .supervisor
            .snapshot_bundle_vm(fixture.id, false, None, 1)
            .expect("first jailed snapshot bundle");
        assert_eq!(
            fixture.supervisor.checkpoint_base(fixture.id),
            None,
            "a jailed VMM cannot see the durable snapshot, so no base is kept"
        );
        let second = fixture
            .supervisor
            .snapshot_bundle_vm(fixture.id, false, None, 1)
            .expect("second jailed snapshot bundle");
        let requests = vmm.requests();

        assert_eq!(
            request_ops(&requests),
            ["snapshot", "release_scratch", "snapshot", "release_scratch"]
        );
        assert_eq!(requests[0]["base"], "/restore.snap");
        assert!(requests[2].get("base").is_none(), "{}", requests[2]);
        assert_eq!(std::fs::read(first.snapshot_path()).unwrap(), SCRIPTED_RAM);
        assert!(
            !fixture.scratch_host_dir.join("vmm-snap-1.snap").exists(),
            "released RAM scratch inside the jail must be removed"
        );
        assert_eq!(fixture.supervisor.checkpoint_base(fixture.id), None);
        drop(first);
        drop(second);
        fixture.finish();
    }

    #[test]
    fn sparse_artifact_hashes_match_reading_every_chunk() {
        let dir = PathBuf::from(format!("target/sparse-integrity-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let chunk = 64 * 1024u64;
        // Data, a long hole, data straddling a chunk edge, then a trailing
        // hole that ends in a partial chunk.
        let len = chunk * 40 + 1234;
        let sparse_path = dir.join("sparse.bin");
        let sparse = File::create(&sparse_path).unwrap();
        sparse.set_len(len).unwrap();
        sparse.write_all_at(&[0x11; 5000], 100).unwrap();
        sparse
            .write_all_at(&[0x22; 9000], chunk * 20 - 4000)
            .unwrap();
        let mut dense_bytes = vec![0u8; len as usize];
        dense_bytes[100..5100].fill(0x11);
        let edge = (chunk * 20 - 4000) as usize;
        dense_bytes[edge..edge + 9000].fill(0x22);
        let dense_path = dir.join("dense.bin");
        std::fs::write(&dense_path, &dense_bytes).unwrap();

        let kind = tarit_proto::ArtifactKind::Ram;
        for start in [0, 4096] {
            let range = len - start;
            let from_sparse = hash_artifact_range(
                &File::open(&sparse_path).unwrap(),
                kind,
                start,
                range,
                chunk,
            )
            .unwrap();
            let expected: Vec<[u8; 32]> = dense_bytes[start as usize..]
                .chunks(chunk as usize)
                .map(|bytes| Sha256::digest(bytes).into())
                .collect();
            assert_eq!(from_sparse.chunk_hashes, expected, "start {start}");
            let from_dense =
                hash_artifact_range(&File::open(&dense_path).unwrap(), kind, start, range, chunk)
                    .unwrap();
            assert_eq!(from_dense.chunk_hashes, expected, "start {start}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn snapshot_reports_the_space_of_a_sparse_disk_next_to_its_length() {
        let dir = PathBuf::from(format!("target/snapshot-allocated-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let create = |name: &str| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.join(name))
                .unwrap()
        };
        // A minimal RAM file: header, one byte of state, one page of memory.
        let mut ram = create("snapshot.ram");
        ram.write_all(b"VMSN\x01\0\0\0").unwrap();
        ram.write_all(&1u64.to_le_bytes()).unwrap();
        ram.write_all(&0u32.to_le_bytes()).unwrap();
        ram.write_all(&4096u64.to_le_bytes()).unwrap();
        ram.write_all(&0u32.to_le_bytes()).unwrap();
        ram.write_all(&[7; 4097]).unwrap();
        ram.sync_all().unwrap();
        // A disk whose only written block is its last one.
        const DISK: u64 = 64 << 20;
        let disk = create("snapshot.cow");
        disk.write_all_at(&[7; 4096], DISK - 4096).unwrap();
        disk.sync_all().unwrap();

        let mut bundle = SnapshotBundle {
            snapshot_path: dir.join("snapshot.ram").display().to_string(),
            overlay_path: Some(dir.join("snapshot.cow").display().to_string()),
            live_stats: None,
            artifacts: ["snapshot.ram", "snapshot.cow"]
                .map(|name| OwnedArtifact::capture(dir.join(name)).unwrap())
                .into(),
            precomputed_integrity: None,
            in_progress_artifacts: Arc::default(),
            registered_paths: Vec::new(),
        };
        let integrity = bundle.integrity().unwrap();
        assert_eq!(integrity.size_bytes, 32 + 4097 + DISK);
        let allocated = integrity.allocated_bytes.unwrap();
        assert!(allocated >= 2 * 4096, "{allocated}");
        assert!(allocated < DISK / 16, "{allocated}");

        // Not known is not zero, and does not fail the snapshot.
        assert_eq!(allocated_bytes([]), None);
        assert_eq!(
            allocated_bytes([ram.metadata(), std::fs::metadata(dir.join("missing"))]),
            None
        );
        drop(bundle);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn integrity_manifest_authenticates_snapshot_metadata_ram_and_disk_chunks() {
        let dir = PathBuf::from(format!("target/snapshot-integrity-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let ram_path = dir.join("snapshot.ram");
        let overlay_path = dir.join("snapshot.cow");
        let state = b"serialized-device-and-vcpu-state";
        let memory = vec![0x5a; tarit_proto::INTEGRITY_CHUNK_SIZE as usize * 2];
        let mut header = Vec::new();
        header.extend_from_slice(b"VMSN");
        header.extend_from_slice(&1u16.to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes());
        header.extend_from_slice(&(state.len() as u64).to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&(memory.len() as u64).to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(header.len(), 32);
        let mut ram = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&ram_path)
            .unwrap();
        ram.write_all(&header).unwrap();
        ram.write_all(state).unwrap();
        ram.write_all(&memory).unwrap();
        ram.sync_all().unwrap();
        std::fs::write(&overlay_path, b"private disk upper").unwrap();
        std::fs::set_permissions(&overlay_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let artifacts = vec![
            OwnedArtifact::capture(&ram_path).unwrap(),
            OwnedArtifact::capture(&overlay_path).unwrap(),
        ];
        let manifest = snapshot_integrity_manifest(&artifacts, None).unwrap();
        assert_eq!(
            manifest
                .artifact(tarit_proto::ArtifactKind::SnapshotMetadata)
                .unwrap()
                .len,
            (header.len() + state.len()) as u64
        );
        let memory_integrity = manifest.artifact(tarit_proto::ArtifactKind::Ram).unwrap();
        assert_eq!(memory_integrity.chunk_hashes.len(), 2);
        assert!(manifest
            .artifact(tarit_proto::ArtifactKind::Overlay)
            .is_some());
        let encoded = manifest.encode().unwrap();
        assert_eq!(
            tarit_proto::IntegrityManifest::decode(&encoded).unwrap(),
            manifest
        );

        ram.write_all_at(b"tampered", (header.len() + state.len()) as u64)
            .unwrap();
        let tampered = hash_artifact_range(
            &ram,
            tarit_proto::ArtifactKind::Ram,
            (header.len() + state.len()) as u64,
            memory.len() as u64,
            u64::from(tarit_proto::INTEGRITY_CHUNK_SIZE),
        )
        .unwrap();
        assert_ne!(tampered.chunk_hashes, memory_integrity.chunk_hashes);

        drop(artifacts);
        drop(ram);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn precomputed_live_integrity_is_layout_bound_and_preserves_disk_verification() {
        let dir = PathBuf::from(format!(
            "target/precomputed-live-integrity-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let ram_path = dir.join("snapshot.ram");
        let overlay_path = dir.join("snapshot.cow");
        let sidecar_path = dir.join("snapshot.precomputed");
        let state = b"live-state";
        let memory = vec![0xa5; tarit_proto::INTEGRITY_CHUNK_SIZE as usize + 17];
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"VMSN");
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&(state.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&(memory.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(state);
        bytes.extend_from_slice(&memory);
        std::fs::write(&ram_path, &bytes).unwrap();
        std::fs::set_permissions(&ram_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&overlay_path, b"disk-upper").unwrap();
        std::fs::set_permissions(&overlay_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let ram_artifact = OwnedArtifact::capture(&ram_path).unwrap();
        let mut generated =
            snapshot_integrity_manifest(std::slice::from_ref(&ram_artifact), None).unwrap();
        // The VMM records the chunks a restored guest needed; taritd keeps them.
        generated.working_set = vec![1];
        TEST_RAM_INTEGRITY_HASH_PASSES.with(|passes| passes.set(0));
        std::fs::write(&sidecar_path, generated.encode().unwrap()).unwrap();
        std::fs::set_permissions(&sidecar_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let sidecar = OwnedArtifact::capture(&sidecar_path).unwrap();
        let artifacts = vec![ram_artifact, OwnedArtifact::capture(&overlay_path).unwrap()];
        let adopted = snapshot_integrity_manifest(&artifacts, Some(&sidecar)).unwrap();
        TEST_RAM_INTEGRITY_HASH_PASSES.with(|passes| {
            assert_eq!(
                passes.get(),
                0,
                "precomputed live integrity must avoid a second RAM hash pass"
            );
        });
        assert_eq!(
            adopted.artifact(tarit_proto::ArtifactKind::Ram).unwrap(),
            generated.artifact(tarit_proto::ArtifactKind::Ram).unwrap()
        );
        assert!(adopted
            .artifact(tarit_proto::ArtifactKind::Overlay)
            .is_some());
        assert_eq!(adopted.working_set, vec![1]);
        let encoded = adopted.encode().unwrap();
        assert_eq!(
            tarit_proto::IntegrityManifest::decode(&encoded)
                .unwrap()
                .working_set,
            vec![1]
        );

        OpenOptions::new()
            .write(true)
            .open(&ram_path)
            .unwrap()
            .write_all_at(b"X", 4)
            .unwrap();
        let error = snapshot_integrity_manifest(&artifacts, Some(&sidecar)).unwrap_err();
        assert!(error
            .to_string()
            .contains("does not match snapshot metadata"));

        drop(artifacts);
        drop(sidecar);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn snapshot_disk_capture_preserves_sparse_virtual_regions() {
        let dir = PathBuf::from(format!("target/snapshot-disk-sparse-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create test directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("protect test directory");
        let source = dir.join("live.cow");
        let snapshot = dir.join("snapshot.cow");
        let mut source_options = OpenOptions::new();
        source_options
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let source_file = source_options.open(&source).expect("create sparse source");
        let virtual_len = 1024 * 1024 * 1024u64;
        source_file.set_len(virtual_len).unwrap();
        source_file.write_all_at(b"header", 0).unwrap();
        source_file.write_all_at(b"tail", virtual_len - 4).unwrap();
        source_file.sync_all().unwrap();
        drop(source_file);

        let artifact =
            copy_private_artifact(&source, &snapshot).expect("capture sparse snapshot upper");
        let metadata = std::fs::metadata(&snapshot).unwrap();
        assert_eq!(metadata.len(), virtual_len);
        assert!(
            metadata.blocks() * 512 < virtual_len / 8,
            "snapshot capture unexpectedly allocated the virtual disk: {} blocks",
            metadata.blocks()
        );
        let snapshot_file = File::open(&snapshot).unwrap();
        let mut header = [0u8; 6];
        snapshot_file.read_exact_at(&mut header, 0).unwrap();
        assert_eq!(&header, b"header");
        let mut tail = [0u8; 4];
        snapshot_file
            .read_exact_at(&mut tail, virtual_len - 4)
            .unwrap();
        assert_eq!(&tail, b"tail");

        artifact.remove().unwrap();
        std::fs::remove_file(source).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn golden_artifact_cleanup_removes_snapshot_and_overlay() {
        let dir = PathBuf::from(format!("target/golden-artifact-cleanup-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create test directory");
        let snapshot = dir.join("golden.snap");
        let overlay = dir.join("golden.overlay");
        std::fs::write(&snapshot, b"snapshot").expect("write snapshot");
        std::fs::write(&overlay, b"overlay").expect("write overlay");

        let artifacts = [
            OwnedArtifact::capture(&snapshot).expect("capture snapshot"),
            OwnedArtifact::capture(&overlay).expect("capture overlay"),
        ];
        cleanup_golden_artifacts(artifacts);

        assert!(!snapshot.exists(), "golden snapshot must be removed");
        assert!(!overlay.exists(), "golden overlay must be removed");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn golden_artifact_cleanup_preserves_replacements() {
        let dir = PathBuf::from(format!(
            "target/golden-artifact-replacement-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("create test directory");
        let snapshot = dir.join("vmm-snap-123-456.snap");
        std::fs::write(&snapshot, b"owned snapshot").expect("write owned snapshot");
        let artifact = OwnedArtifact::capture(&snapshot).expect("capture owned artifact");
        std::fs::remove_file(&snapshot).expect("replace owned artifact");
        std::fs::write(&snapshot, b"replacement").expect("write replacement");

        cleanup_golden_artifacts([artifact]);

        assert_eq!(
            std::fs::read(&snapshot).expect("replacement survives cleanup"),
            b"replacement"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn golden_cancellation_removes_registry_entry_and_preserves_replacement() {
        let dir = PathBuf::from(format!(
            "target/golden-artifact-cancellation-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("create test directory");
        let snapshot = dir.join("vmm-snap-123-456.snap");
        std::fs::write(&snapshot, b"owned snapshot").expect("write owned snapshot");
        let artifact = OwnedArtifact::capture(&snapshot).expect("capture golden artifact");
        let key = (artifact.path.clone(), artifact.identity());
        let mut registry = vec![artifact];

        let cancelled = take_matching_artifacts(&mut registry, &[key]);
        assert!(
            registry.is_empty(),
            "cancellation must remove the registry entry"
        );
        std::fs::remove_file(&snapshot).expect("replace the cancelled artifact");
        std::fs::write(&snapshot, b"replacement").expect("write replacement");
        cleanup_golden_artifacts(cancelled);

        assert_eq!(std::fs::read(&snapshot).unwrap(), b"replacement");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn published_snapshot_is_gc_protected_until_registration_finishes() {
        let root = PathBuf::from(format!(
            "target/snapshot-publication-registry-{}",
            Uuid::new_v4()
        ));
        let mut config = supervisor_config(&root);
        config.disk_pressure.artifact_min_age_secs = 0;
        let supervisor = VmmSupervisor::new(config);
        let staging = supervisor.snapshot_ram_staging_path();
        let destination = supervisor.snapshot_ram_path();
        let artifact = OwnedArtifact::create_private(&staging).unwrap();
        artifact._file.write_all_at(b"snapshot", 0).unwrap();
        artifact._file.sync_all().unwrap();
        let mut publications = vec![(artifact, destination.clone())];

        let registered = supervisor.publish_artifacts(&mut publications).unwrap();
        let report = supervisor
            .sweep_owned_artifacts(ArtifactReferences::default())
            .unwrap();
        assert_eq!(report.removed_files, 0);
        assert!(destination.exists());
        SnapshotBundle {
            snapshot_path: destination.display().to_string(),
            overlay_path: None,
            live_stats: None,
            artifacts: publications
                .into_iter()
                .map(|(artifact, _)| artifact)
                .collect(),
            precomputed_integrity: None,
            in_progress_artifacts: Arc::clone(&supervisor.in_progress_artifacts),
            registered_paths: registered.clone(),
        }
        .persist();
        assert!(
            supervisor
                .in_progress_artifacts
                .lock()
                .unwrap()
                .contains(&destination),
            "durable publication fence must survive a GC pass with stale metadata"
        );

        {
            let mut in_progress = supervisor.in_progress_artifacts.lock().unwrap();
            for path in registered {
                in_progress.remove(&path);
            }
        }
        let report = supervisor
            .sweep_owned_artifacts(ArtifactReferences::default())
            .unwrap();
        assert_eq!(report.removed_files, 1);
        assert!(!destination.exists());
        std::fs::remove_dir_all(root).unwrap();
    }
}
