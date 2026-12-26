//! The baseline is inherited by every VMM thread. Threads stack their role
//! filter before handling requests, guest I/O or page faults.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreadKind {
    /// Installed process-wide before VM setup.
    Vmm,
    Coordinator,
    Rpc,
    Pty,
    Signal,
    Irqfd,
    Watchdog,
    BootVcpu,
    Vcpu,
    Device,
    Block,
    Vsock,
    /// The userfaultfd fault handler of a lazy restore.
    Uffd,
    /// Helper threads that only poll and move bytes between descriptors.
    Helper,
}
/// `TUNSETOFFLOAD` (`_IOW('T', 208, unsigned int)`): the one TAP ioctl the
/// network worker may issue, to apply the offloads its guest negotiated.
pub const TUNSETOFFLOAD: u64 = 0x4004_54d0;

/// `FIONBIO`: std's `set_nonblocking`, which the vsock pump calls for every
/// lazily connected host stream and the exec accept loop for the guest agent.
const FIONBIO: u64 = 0x5421;

/// The KVM requests a vCPU thread issues (x86-64 encodings). On its `VcpuFd`:
/// `KVM_RUN`, and the `KVM_KVMCLOCK_CTRL` + `KVM_GET_*` capture that a pause
/// performs for snapshots. vCPU state is set up and restored on the
/// coordinator before the thread starts, so no vCPU `KVM_SET_*` is here.
pub const VCPU_KVM_IOCTLS: [u64; 10] = [
    0xae80,      // KVM_RUN
    0xaead,      // KVM_KVMCLOCK_CTRL
    0x8090_ae81, // KVM_GET_REGS
    0x8138_ae83, // KVM_GET_SREGS
    0xc008_ae88, // KVM_GET_MSRS
    0x8400_ae8e, // KVM_GET_LAPIC
    0x8004_ae98, // KVM_GET_MP_STATE
    0x8040_ae9f, // KVM_GET_VCPU_EVENTS
    0x9000_aea4, // KVM_GET_XSAVE
    0x8188_aea6, // KVM_GET_XCRS
];

/// `UFFDIO_COPY` and `UFFDIO_ZEROPAGE`, the only requests the userfaultfd
/// handler issues.
pub const UFFDIO_COPY: u64 = 0xc028_aa03;
pub const UFFDIO_ZEROPAGE: u64 = 0xc020_aa04;

/// Non-KVM ioctl requests the coordinator issues: descriptor flags, the
/// `isatty` probe of each libc, TAP setup, the TAP address query used for the
/// guest `ip=` argument, reflink and file flags for snapshots, block device
/// sizing, and userfaultfd setup for lazy restore.
const VMM_IOCTLS: [u64; 22] = [
    FIONBIO,
    0x5451,      // FIOCLEX
    0x5401,      // TCGETS
    0x802c_542a, // TCGETS2
    0x5413,      // TIOCGWINSZ
    0x4004_54ca, // TUNSETIFF
    0x8004_54d2, // TUNGETIFF
    0x4004_54cb, // TUNSETPERSIST
    0x4004_54d8, // TUNSETVNETHDRSZ
    TUNSETOFFLOAD,
    0x8915,      // SIOCGIFADDR
    0x891b,      // SIOCGIFNETMASK
    0x4004_9409, // FICLONE
    0x4020_940d, // FICLONERANGE
    0x8008_6601, // FS_IOC_GETFLAGS
    0x4008_6602, // FS_IOC_SETFLAGS
    0x8008_1272, // BLKGETSIZE64
    0xaa00,      // USERFAULTFD_IOC_NEW
    0xc018_aa3f, // UFFDIO_API
    0xc020_aa00, // UFFDIO_REGISTER
    UFFDIO_COPY,
    UFFDIO_ZEROPAGE,
];

/// Exit status of a VMM that could not confine one of its helper threads.
const SECCOMP_INSTALL_EXIT_STATUS: i32 = 80;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeccompProfile {
    pub kind: ThreadKind,
    pub allow: Vec<String>,
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|name| (*name).to_owned()).collect()
}

impl SeccompProfile {
    /// Union of the calls needed for VM setup, serving and teardown.
    pub fn vmm() -> Self {
        Self {
            kind: ThreadKind::Vmm,
            allow: names(&[
                // Threads, signals, time and process identity.
                "clone",
                "membarrier",
                "set_robust_list",
                "rseq",
                "prctl",
                "seccomp",
                "futex",
                "sched_yield",
                "sched_getaffinity",
                "exit",
                "exit_group",
                "getpid",
                "gettid",
                "getuid",
                "geteuid",
                "getgid",
                "getegid",
                "tgkill",
                "rt_sigaction",
                "rt_sigprocmask",
                "rt_sigreturn",
                "rt_sigtimedwait",
                "sigaltstack",
                "restart_syscall",
                "nanosleep",
                "clock_nanosleep",
                "clock_gettime",
                "clock_getres",
                "gettimeofday",
                "getrandom",
                "uname",
                "prlimit64",
                // Memory.
                "brk",
                "mmap",
                "munmap",
                "mprotect",
                "mremap",
                "madvise",
                "mincore",
                "msync",
                // Descriptors and files (kernel, disks, snapshots, sockets).
                "open",
                "openat",
                "openat2",
                "close",
                "dup",
                "dup2",
                "dup3",
                "fcntl",
                "ioctl",
                "pipe2",
                "eventfd2",
                "read",
                "write",
                "readv",
                "writev",
                "pread64",
                "pwrite64",
                "preadv",
                "pwritev",
                "lseek",
                "fstat",
                "stat",
                "lstat",
                "newfstatat",
                "statx",
                "fstatfs",
                "statfs",
                "fsync",
                "fdatasync",
                "fadvise64",
                "fallocate",
                "ftruncate",
                "copy_file_range",
                "sendfile",
                "getdents64",
                "getcwd",
                "access",
                "faccessat",
                "faccessat2",
                "readlink",
                "readlinkat",
                "rename",
                "renameat",
                "renameat2",
                "unlink",
                "unlinkat",
                "mkdir",
                "mkdirat",
                "rmdir",
                "link",
                "linkat",
                "chmod",
                "fchmod",
                "fchmodat",
                "getxattr",
                "fgetxattr",
                "fsetxattr",
                // Polling and sockets (API, vsock bridges, guest exec, PTY).
                "poll",
                "ppoll",
                "epoll_create1",
                "epoll_ctl",
                "epoll_wait",
                "epoll_pwait",
                "socket",
                "socketpair",
                "bind",
                "listen",
                "accept",
                "accept4",
                "connect",
                "shutdown",
                "getsockopt",
                "setsockopt",
                "getsockname",
                "getpeername",
                "sendto",
                "recvfrom",
                "sendmsg",
                "recvmsg",
            ]),
        }
    }

    fn runtime(kind: ThreadKind) -> Self {
        Self {
            kind,
            allow: names(&[
                "read",
                "write",
                "writev",
                "close",
                "fcntl",
                "futex",
                "brk",
                "mmap",
                "munmap",
                "mremap",
                "mprotect",
                "madvise",
                "rt_sigreturn",
                "rt_sigaction",
                "rt_sigprocmask",
                "sigaltstack",
                "restart_syscall",
                "sched_yield",
                "nanosleep",
                "clock_nanosleep",
                "clock_gettime",
                "getrandom",
                "gettid",
                "getpid",
                "exit",
                "exit_group",
            ]),
        }
    }

    pub fn coordinator() -> Self {
        let mut profile = Self::vmm();
        profile.kind = ThreadKind::Coordinator;
        // Shutdown signals are consumed by the dedicated waiter.
        profile.allow.retain(|name| name != "rt_sigtimedwait");
        profile
    }

    pub fn uffd() -> Self {
        let mut profile = Self::runtime(ThreadKind::Uffd);
        profile
            .allow
            .extend(names(&["poll", "ppoll", "ioctl", "pread64"]));
        profile
    }

    pub fn helper() -> Self {
        let mut profile = Self::runtime(ThreadKind::Helper);
        profile.allow.extend(names(&[
            "poll",
            "ppoll",
            "readv",
            "recvfrom",
            "recvmsg",
            "sendto",
            "sendmsg",
            "accept4",
            "shutdown",
            "getsockopt",
            "setsockopt",
            "ioctl",
        ]));
        profile
    }

    pub fn pty() -> Self {
        let mut profile = Self::helper();
        profile.kind = ThreadKind::Pty;
        profile.allow.extend(names(&[
            "socketpair",
            "dup",
            "clone",
            "rseq",
            "set_robust_list",
            "prctl",
            "seccomp",
            "sched_getaffinity",
        ]));
        profile
    }

    // Status processing on the accept thread can reap a stopped VM. Both
    // it and the signal thread join workers and clean up owned scratch files.
    fn teardown_calls() -> Vec<String> {
        names(&[
            "tgkill",
            "getuid",
            "geteuid",
            "getxattr",
            "fgetxattr",
            "fstat",
            "newfstatat",
            "statx",
            "stat",
            "lstat",
            "unlink",
            "unlinkat",
            "rmdir",
            "shutdown",
            "getcwd",
            "readlink",
            "readlinkat",
        ])
    }

    pub fn rpc() -> Self {
        let mut profile = Self::pty();
        profile.kind = ThreadKind::Rpc;
        profile.allow.extend(Self::teardown_calls());
        profile
    }

    pub fn signal() -> Self {
        let mut profile = Self::runtime(ThreadKind::Signal);
        profile.allow.extend(Self::teardown_calls());
        profile.allow.push("rt_sigtimedwait".into());
        profile
    }

    pub fn irqfd() -> Self {
        let mut profile = Self::runtime(ThreadKind::Irqfd);
        profile.allow.push("ioctl".into());
        profile
    }

    pub fn watchdog() -> Self {
        let mut profile = Self::runtime(ThreadKind::Watchdog);
        profile.allow.push("tgkill".into());
        profile
    }

    // Standalone boot handles block requests synchronously on the vCPU.
    pub fn boot_vcpu() -> Self {
        let mut profile = Self::block();
        profile.kind = ThreadKind::BootVcpu;
        profile
            .allow
            .extend(names(&["ioctl", "fcntl", "dup", "readv", "writev"]));
        profile
    }

    /// The exact `ioctl` requests this profile admits. The baseline also
    /// admits the KVM request family for the coordinator.
    pub fn ioctl_requests(&self) -> &'static [u64] {
        match self.kind {
            ThreadKind::Vmm | ThreadKind::Coordinator => &VMM_IOCTLS,
            ThreadKind::BootVcpu => &[0xae80],
            ThreadKind::Irqfd => &[0x4020_ae76], // KVM_IRQFD
            ThreadKind::Vcpu => &VCPU_KVM_IOCTLS,
            // The network worker applies the offloads a guest negotiated to
            // its TAP. TUNSETOFFLOAD only changes the offload flags of a TAP
            // fd (and fails on any other fd).
            ThreadKind::Device => &[TUNSETOFFLOAD],
            ThreadKind::Vsock | ThreadKind::Helper | ThreadKind::Rpc | ThreadKind::Pty => {
                &[FIONBIO]
            }
            ThreadKind::Uffd => &[UFFDIO_COPY, UFFDIO_ZEROPAGE],
            ThreadKind::Block | ThreadKind::Watchdog | ThreadKind::Signal => &[],
        }
    }

    /// Install this profile on a helper thread whose spawner is not waiting
    /// for the result. Such a thread must neither run unconfined nor stop
    /// silently, so a failed install ends the process.
    pub fn install_or_exit(&self) {
        if let Err(error) = self.install() {
            eprintln!("SECURITY: seccomp install failed ({error}); terminating VMM");
            log::error!("seccomp install failed: {error}");
            std::process::exit(SECCOMP_INSTALL_EXIT_STATUS);
        }
    }

    pub fn vcpu() -> Self {
        Self {
            kind: ThreadKind::Vcpu,
            allow: vec![
                "ioctl".into(),
                "read".into(),
                "write".into(),
                "futex".into(),
                "clock_gettime".into(),
                "rt_sigreturn".into(),
                "mmap".into(),
                "munmap".into(),
                "brk".into(),
                "close".into(),
                "dup".into(),
                "exit".into(),
                "exit_group".into(),
                // vCPU pause-spin + idle HLT both use `thread::sleep`,
                // which compiles to nanosleep (or clock_nanosleep on
                // newer glibc).
                "nanosleep".into(),
                "clock_nanosleep".into(),
                // glibc lazy-loads thread-local storage and may madvise
                // the stack on the first `thread::sleep` call.
                "madvise".into(),
                // A restored guest's virtio-balloon MMIO notification is
                // processed on this thread. Lazy-page discard checks
                // residency before MADV_DONTNEED so it never waits on an
                // unresolved UFFD fault.
                "mincore".into(),
                // Rust's owned-fd drop path checks that the KVM vCPU fd is
                // still valid with fcntl(F_GETFD) immediately before close.
                // Permit only that read-only query; general fcntl operations
                // (duplication, flag mutation, and locking) stay denied.
                "fcntl".into(),
                // Rust runtime + glibc need these during normal operation and
                // especially during a panic unwind: the stack-overflow guard
                // (sigaltstack), TLS/guard pages (mprotect/mremap), signal setup
                // (rt_sigaction/rt_sigprocmask), spin backoff (sched_yield),
                // signal-interrupted syscall restart, RNG seeding, and gettid.
                "sigaltstack".into(),
                "mprotect".into(),
                "rt_sigaction".into(),
                "rt_sigprocmask".into(),
                "sched_yield".into(),
                "restart_syscall".into(),
                "mremap".into(),
                "getrandom".into(),
                "gettid".into(),
            ],
        }
    }

    pub fn device() -> Self {
        Self {
            kind: ThreadKind::Device,
            allow: vec![
                "epoll_create1".into(),
                "epoll_ctl".into(),
                "epoll_wait".into(),
                "epoll_pwait".into(),
                "poll".into(),
                "ppoll".into(),
                "read".into(),
                "write".into(),
                "readv".into(),
                "writev".into(),
                "recvfrom".into(),
                "sendto".into(),
                "recvmsg".into(),
                "sendmsg".into(),
                "eventfd2".into(),
                "futex".into(),
                "close".into(),
                "dup".into(),
                "mmap".into(),
                "munmap".into(),
                "mprotect".into(),
                "mremap".into(),
                "rt_sigreturn".into(),
                "rt_sigaction".into(),
                "rt_sigprocmask".into(),
                "sigaltstack".into(),
                "exit".into(),
                "exit_group".into(),
                "nanosleep".into(),
                "clock_nanosleep".into(),
                "sched_yield".into(),
                "restart_syscall".into(),
                "getrandom".into(),
                "madvise".into(),
                "brk".into(),
                "gettid".into(),
                "getpid".into(),
                "clock_gettime".into(),
                // Only TUNSETOFFLOAD; see rules_for_syscall.
                "ioctl".into(),
            ],
        }
    }

    /// Block queue worker. It can poll eventfds and perform positional I/O or
    /// durable flushes on descriptors opened before confinement, but cannot
    /// create sockets, open paths, issue ioctls, or use network syscalls.
    pub fn block() -> Self {
        Self {
            kind: ThreadKind::Block,
            allow: vec![
                "poll".into(),
                "ppoll".into(),
                "read".into(),
                "write".into(),
                "pread64".into(),
                "preadv".into(),
                "pwrite64".into(),
                "lseek".into(),
                "fdatasync".into(),
                "fsync".into(),
                "futex".into(),
                "close".into(),
                "mmap".into(),
                "munmap".into(),
                "mprotect".into(),
                "mremap".into(),
                "rt_sigreturn".into(),
                "rt_sigaction".into(),
                "rt_sigprocmask".into(),
                "sigaltstack".into(),
                "exit".into(),
                "exit_group".into(),
                "nanosleep".into(),
                "clock_nanosleep".into(),
                "sched_yield".into(),
                "restart_syscall".into(),
                "getrandom".into(),
                "madvise".into(),
                "brk".into(),
                "gettid".into(),
                "getpid".into(),
                "clock_gettime".into(),
            ],
        }
    }

    /// Device profile for the virtio-vsock pump. Unlike the network data
    /// plane, this thread must lazily create host Unix streams. Its `socket`
    /// syscall is argument-filtered to AF_UNIX/SOCK_STREAM at compile time.
    pub fn vsock() -> Self {
        let mut profile = Self::device();
        profile.kind = ThreadKind::Vsock;
        profile.allow.extend(
            ["socket", "connect", "fcntl", "getsockopt", "setsockopt"]
                .into_iter()
                .map(str::to_owned),
        );
        profile
    }
}

/// Path-opening syscalls that confined threads must never complete, but that
/// glibc issues lazily from inside malloc/free (for example `free()` reads
/// /proc/sys/vm/overcommit_memory the first time any thread trims a non-main
/// arena heap). Killing there would take the VM down for a benign lookup, so
/// these fail with EACCES instead. glibc treats the failed open as "use the
/// conservative default".
#[cfg(target_os = "linux")]
const PATH_OPEN_SYSCALLS: [i64; 3] = [libc::SYS_open, libc::SYS_openat, libc::SYS_openat2];

/// `clone3` passes its flags in a struct that seccomp cannot inspect. The
/// baseline answers it with ENOSYS so libc falls back to `clone`, whose flags
/// the allowlist limits to new threads.
#[cfg(target_os = "linux")]
const CLONE3_SYSCALL: [i64; 1] = [libc::SYS_clone3];

#[cfg(target_os = "linux")]
impl SeccompProfile {
    /// Install the seccomp filter for this profile.
    /// Must be called from the thread that will be filtered. The baseline
    /// ([`ThreadKind::Vmm`]) is applied to every thread of the process.
    pub fn install(&self) -> Result<(), String> {
        let apply = if self.kind == ThreadKind::Vmm {
            seccompiler::apply_filter_all_threads
        } else {
            seccompiler::apply_filter
        };
        for filter in self.compile()? {
            apply(&filter).map_err(|e| format!("seccomp {:?}: {e}", self.kind))?;
        }
        Ok(())
    }

    fn compile(&self) -> Result<Vec<seccompiler::BpfProgram>, String> {
        use seccompiler::{SeccompAction, SeccompFilter};
        use std::convert::TryInto;

        let arch: seccompiler::TargetArch = std::env::consts::ARCH
            .try_into()
            .map_err(|e| format!("arch: {e:?}"))?;

        let mut rules: std::collections::BTreeMap<i64, Vec<seccompiler::SeccompRule>> =
            std::collections::BTreeMap::new();

        for name in &self.allow {
            let nr = self.syscall_nr(name)?;
            rules.insert(nr, self.rules_for_syscall(name)?);
        }
        // OwnedFd validates descriptors in debug builds. Newer glibc also
        // names anonymous mappings when allocating or reclaiming thread stacks.
        rules
            .entry(libc::SYS_fcntl)
            .or_insert(self.rules_for_syscall("getfd")?);
        rules
            .entry(libc::SYS_prctl)
            .or_insert(self.rules_for_syscall("vma_name")?);
        let mut programs = Vec::new();
        // Keep the errno exceptions reachable in the final allowlist. The
        // kernel takes the most restrictive verdict across the stacked filters.
        let mut add_errno = |syscalls: &[i64], errno: i32| -> Result<(), String> {
            for &nr in syscalls {
                rules.entry(nr).or_default();
            }
            let filter = SeccompFilter::new(
                syscalls.iter().map(|&nr| (nr, Vec::new())).collect(),
                SeccompAction::Allow,
                SeccompAction::Errno(errno as u32),
                arch,
            )
            .map_err(|e| e.to_string())?;
            programs.push(
                filter
                    .try_into()
                    .map_err(|e: seccompiler::BackendError| e.to_string())?,
            );
            Ok(())
        };
        if self.allow.iter().any(|name| name == "clone") {
            add_errno(&CLONE3_SYSCALL, libc::ENOSYS)?;
        }
        if !matches!(self.kind, ThreadKind::Vmm | ThreadKind::Coordinator) {
            add_errno(&PATH_OPEN_SYSCALLS, libc::EACCES)?;
        }
        let filter = SeccompFilter::new(
            rules,
            SeccompAction::KillProcess,
            SeccompAction::Allow,
            arch,
        )
        .map_err(|e| e.to_string())?;
        programs.push(
            filter
                .try_into()
                .map_err(|e: seccompiler::BackendError| e.to_string())?,
        );
        Ok(programs)
    }

    fn rules_for_syscall(&self, name: &str) -> Result<Vec<seccompiler::SeccompRule>, String> {
        use seccompiler::{SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompRule};

        // Only the low 32 bits are compared: the kernel ignores the rest of
        // these arguments, and musl sign-extends ioctl requests above 2^31.
        let eq = |index: u8, value: u64| {
            SeccompCondition::new(index, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, value)
                .map_err(|e| format!("{name} condition: {e}"))
        };
        let masked = |index: u8, mask: u64, value: u64| {
            SeccompCondition::new(
                index,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::MaskedEq(mask),
                value,
            )
            .map_err(|e| format!("{name} condition: {e}"))
        };
        // Rust may OR CLOEXEC/NONBLOCK into the socket type, so mask only
        // the low socket-type nibble and separately require the domain and
        // protocol 0.
        let socket = |domain: libc::c_int, kind: libc::c_int| {
            Ok::<_, String>(vec![
                eq(0, domain as u64)?,
                masked(1, 0xf, kind as u64)?,
                eq(2, 0)?,
            ])
        };

        // Each inner list is one alternative, and all of its conditions must
        // hold.
        let alternatives = match (self.kind, name) {
            // Lifecycle setup needs the KVM family. The vCPU filters match
            // the complete request number, including direction and size.
            (kind, "ioctl") => {
                let mut alternatives = Vec::new();
                if matches!(kind, ThreadKind::Vmm | ThreadKind::Coordinator) {
                    alternatives.push(vec![masked(1, 0xff00, 0xae00)?]);
                }
                for &request in self.ioctl_requests() {
                    alternatives.push(vec![eq(1, request)?]);
                }
                // An empty rule list would allow every request.
                if alternatives.is_empty() {
                    return Err(format!("{kind:?} profile allows ioctl without requests"));
                }
                alternatives
            }
            (
                ThreadKind::Vcpu
                | ThreadKind::BootVcpu
                | ThreadKind::Uffd
                | ThreadKind::Irqfd
                | ThreadKind::Watchdog
                | ThreadKind::Signal,
                "fcntl",
            ) => vec![vec![eq(1, libc::F_GETFD as u64)?]],
            // Control and stream workers duplicate descriptors and change
            // their status flags. They do not need locks or signal ownership.
            (_, "fcntl") => [
                libc::F_DUPFD,
                libc::F_DUPFD_CLOEXEC,
                libc::F_GETFD,
                libc::F_SETFD,
                libc::F_GETFL,
                libc::F_SETFL,
            ]
            .into_iter()
            .map(|cmd| Ok(vec![eq(1, cmd as u64)?]))
            .collect::<Result<Vec<_>, String>>()?,
            // This prevents the guest-facing pump from creating Internet
            // sockets even if it is compromised.
            (ThreadKind::Vsock, "socket") => vec![socket(libc::AF_UNIX, libc::SOCK_STREAM)?],
            // Unix sockets for the API, guest exec and vsock bridges, and the
            // UDP socket that only carries SIOCGIFADDR/SIOCGIFNETMASK queries.
            (ThreadKind::Vmm | ThreadKind::Coordinator, "socket") => vec![
                socket(libc::AF_UNIX, libc::SOCK_STREAM)?,
                socket(libc::AF_INET, libc::SOCK_DGRAM)?,
            ],
            (_, "socketpair") => vec![socket(libc::AF_UNIX, libc::SOCK_STREAM)?],
            // Permit pthread flags only. clone3 has an opaque flags pointer
            // and returns ENOSYS so libc retries through this rule.
            (_, "clone") => {
                let required = libc::CLONE_THREAD | libc::CLONE_VM | libc::CLONE_SIGHAND;
                let optional = libc::CLONE_FS
                    | libc::CLONE_FILES
                    | libc::CLONE_SYSVSEM
                    | libc::CLONE_SETTLS
                    | libc::CLONE_PARENT_SETTID
                    | libc::CLONE_CHILD_SETTID
                    | libc::CLONE_CHILD_CLEARTID
                    | libc::CLONE_DETACHED;
                vec![vec![masked(0, (!optional) as u32 as u64, required as u64)?]]
            }
            // musl registers its private barrier when it starts the first pthread.
            (_, "membarrier") => vec![vec![eq(0, 1 << 4)?, eq(1, 0)?]],
            (_, "prlimit64") => vec![vec![
                eq(0, 0)?,
                SeccompCondition::new(2, SeccompCmpArgLen::Qword, SeccompCmpOp::Eq, 0)
                    .map_err(|e| format!("{name} condition: {e}"))?,
            ]],
            (_, "tgkill") => vec![vec![eq(0, std::process::id() as u64)?]],
            (_, "getfd") => vec![vec![eq(1, libc::F_GETFD as u64)?]],
            (_, "vma_name") => vec![vec![
                eq(0, libc::PR_SET_VMA as u64)?,
                eq(1, libc::PR_SET_VMA_ANON_NAME as u64)?,
            ]],
            (_, "prctl") => vec![
                vec![eq(0, libc::PR_SET_NAME as u64)?],
                vec![eq(0, libc::PR_SET_NO_NEW_PRIVS as u64)?],
                vec![
                    eq(0, libc::PR_SET_VMA as u64)?,
                    eq(1, libc::PR_SET_VMA_ANON_NAME as u64)?,
                ],
            ],
            (_, "seccomp") => vec![vec![
                eq(0, libc::SECCOMP_SET_MODE_FILTER as u64)?,
                eq(1, 0)?,
            ]],
            _ => return Ok(Vec::new()),
        };
        alternatives
            .into_iter()
            .map(|conditions| {
                SeccompRule::new(conditions).map_err(|e| format!("seccomp rule: {e}"))
            })
            .collect()
    }

    fn syscall_nr(&self, name: &str) -> Result<i64, String> {
        match name {
            "ioctl" => Ok(libc::SYS_ioctl),
            "read" => Ok(libc::SYS_read),
            "write" => Ok(libc::SYS_write),
            "futex" => Ok(libc::SYS_futex),
            "clock_gettime" => Ok(libc::SYS_clock_gettime),
            "rt_sigreturn" => Ok(libc::SYS_rt_sigreturn),
            "mmap" => Ok(libc::SYS_mmap),
            "munmap" => Ok(libc::SYS_munmap),
            "brk" => Ok(libc::SYS_brk),
            "close" => Ok(libc::SYS_close),
            "dup" => Ok(libc::SYS_dup),
            "exit" => Ok(libc::SYS_exit),
            "exit_group" => Ok(libc::SYS_exit_group),
            "epoll_create1" => Ok(libc::SYS_epoll_create1),
            "epoll_wait" => Ok(libc::SYS_epoll_wait),
            "epoll_pwait" => Ok(libc::SYS_epoll_pwait),
            "epoll_ctl" => Ok(libc::SYS_epoll_ctl),
            "poll" => Ok(libc::SYS_poll),
            "ppoll" => Ok(libc::SYS_ppoll),
            "eventfd2" => Ok(libc::SYS_eventfd2),
            "pread64" => Ok(libc::SYS_pread64),
            "preadv" => Ok(libc::SYS_preadv),
            "pwrite64" => Ok(libc::SYS_pwrite64),
            "recvfrom" => Ok(libc::SYS_recvfrom),
            "sendto" => Ok(libc::SYS_sendto),
            "recvmsg" => Ok(libc::SYS_recvmsg),
            "sendmsg" => Ok(libc::SYS_sendmsg),
            "rt_sigaction" => Ok(libc::SYS_rt_sigaction),
            "rt_sigprocmask" => Ok(libc::SYS_rt_sigprocmask),
            "alarm" => Ok(libc::SYS_alarm),
            "nanosleep" => Ok(libc::SYS_nanosleep),
            "clock_nanosleep" => Ok(libc::SYS_clock_nanosleep),
            "madvise" => Ok(libc::SYS_madvise),
            "mincore" => Ok(libc::SYS_mincore),
            "lseek" => Ok(libc::SYS_lseek),
            "fdatasync" => Ok(libc::SYS_fdatasync),
            "fsync" => Ok(libc::SYS_fsync),
            "fstat" => Ok(libc::SYS_fstat),
            "openat" => Ok(libc::SYS_openat),
            "readv" => Ok(libc::SYS_readv),
            "writev" => Ok(libc::SYS_writev),
            "sigaltstack" => Ok(libc::SYS_sigaltstack),
            "mprotect" => Ok(libc::SYS_mprotect),
            "sched_yield" => Ok(libc::SYS_sched_yield),
            "restart_syscall" => Ok(libc::SYS_restart_syscall),
            "mremap" => Ok(libc::SYS_mremap),
            "getrandom" => Ok(libc::SYS_getrandom),
            "gettid" => Ok(libc::SYS_gettid),
            "getpid" => Ok(libc::SYS_getpid),
            "tgkill" => Ok(libc::SYS_tgkill),
            "tkill" => Ok(libc::SYS_tkill),
            "socket" => Ok(libc::SYS_socket),
            "connect" => Ok(libc::SYS_connect),
            "fcntl" => Ok(libc::SYS_fcntl),
            "getsockopt" => Ok(libc::SYS_getsockopt),
            "setsockopt" => Ok(libc::SYS_setsockopt),
            "clone" => Ok(libc::SYS_clone),
            "set_robust_list" => Ok(libc::SYS_set_robust_list),
            "rseq" => Ok(libc::SYS_rseq),
            "membarrier" => Ok(libc::SYS_membarrier),
            "prctl" => Ok(libc::SYS_prctl),
            "seccomp" => Ok(libc::SYS_seccomp),
            "sched_getaffinity" => Ok(libc::SYS_sched_getaffinity),
            "getuid" => Ok(libc::SYS_getuid),
            "geteuid" => Ok(libc::SYS_geteuid),
            "getgid" => Ok(libc::SYS_getgid),
            "getegid" => Ok(libc::SYS_getegid),
            "rt_sigtimedwait" => Ok(libc::SYS_rt_sigtimedwait),
            "clock_getres" => Ok(libc::SYS_clock_getres),
            "gettimeofday" => Ok(libc::SYS_gettimeofday),
            "uname" => Ok(libc::SYS_uname),
            "prlimit64" => Ok(libc::SYS_prlimit64),
            "msync" => Ok(libc::SYS_msync),
            "open" => Ok(libc::SYS_open),
            "openat2" => Ok(libc::SYS_openat2),
            "dup2" => Ok(libc::SYS_dup2),
            "dup3" => Ok(libc::SYS_dup3),
            "pipe2" => Ok(libc::SYS_pipe2),
            "pwritev" => Ok(libc::SYS_pwritev),
            "stat" => Ok(libc::SYS_stat),
            "lstat" => Ok(libc::SYS_lstat),
            "newfstatat" => Ok(libc::SYS_newfstatat),
            "statx" => Ok(libc::SYS_statx),
            "fstatfs" => Ok(libc::SYS_fstatfs),
            "statfs" => Ok(libc::SYS_statfs),
            "fadvise64" => Ok(libc::SYS_fadvise64),
            "fallocate" => Ok(libc::SYS_fallocate),
            "ftruncate" => Ok(libc::SYS_ftruncate),
            "copy_file_range" => Ok(libc::SYS_copy_file_range),
            "sendfile" => Ok(libc::SYS_sendfile),
            "getdents64" => Ok(libc::SYS_getdents64),
            "getcwd" => Ok(libc::SYS_getcwd),
            "access" => Ok(libc::SYS_access),
            "faccessat" => Ok(libc::SYS_faccessat),
            "faccessat2" => Ok(libc::SYS_faccessat2),
            "readlink" => Ok(libc::SYS_readlink),
            "readlinkat" => Ok(libc::SYS_readlinkat),
            "rename" => Ok(libc::SYS_rename),
            "renameat" => Ok(libc::SYS_renameat),
            "renameat2" => Ok(libc::SYS_renameat2),
            "unlink" => Ok(libc::SYS_unlink),
            "unlinkat" => Ok(libc::SYS_unlinkat),
            "mkdir" => Ok(libc::SYS_mkdir),
            "mkdirat" => Ok(libc::SYS_mkdirat),
            "rmdir" => Ok(libc::SYS_rmdir),
            "link" => Ok(libc::SYS_link),
            "linkat" => Ok(libc::SYS_linkat),
            "chmod" => Ok(libc::SYS_chmod),
            "fchmod" => Ok(libc::SYS_fchmod),
            "fchmodat" => Ok(libc::SYS_fchmodat),
            "getxattr" => Ok(libc::SYS_getxattr),
            "fgetxattr" => Ok(libc::SYS_fgetxattr),
            "fsetxattr" => Ok(libc::SYS_fsetxattr),
            "socketpair" => Ok(libc::SYS_socketpair),
            "bind" => Ok(libc::SYS_bind),
            "listen" => Ok(libc::SYS_listen),
            "accept" => Ok(libc::SYS_accept),
            "accept4" => Ok(libc::SYS_accept4),
            "shutdown" => Ok(libc::SYS_shutdown),
            "getsockname" => Ok(libc::SYS_getsockname),
            "getpeername" => Ok(libc::SYS_getpeername),
            _ => Err(format!("unknown syscall: {name}")),
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl SeccompProfile {
    pub fn install(&self) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vcpu_profile_has_vcpu_kind() {
        let p = SeccompProfile::vcpu();
        assert_eq!(p.kind, ThreadKind::Vcpu);
    }

    #[test]
    fn device_profile_has_device_kind() {
        let p = SeccompProfile::device();
        assert_eq!(p.kind, ThreadKind::Device);
    }

    #[test]
    fn block_profile_has_no_path_network_or_ioctl_authority() {
        let profile = SeccompProfile::block();
        assert_eq!(profile.kind, ThreadKind::Block);
        for denied in [
            "open", "openat", "socket", "connect", "ioctl", "recvfrom", "sendto",
        ] {
            assert!(!profile.allow.contains(&denied.to_string()), "{denied}");
        }
        for required in [
            "poll",
            "read",
            "write",
            "pread64",
            "preadv",
            "pwrite64",
            "lseek",
            "fdatasync",
            "fsync",
        ] {
            assert!(profile.allow.contains(&required.to_string()), "{required}");
        }
    }

    #[test]
    fn vsock_profile_is_the_only_device_profile_with_socket_creation() {
        let device = SeccompProfile::device();
        let vsock = SeccompProfile::vsock();
        assert_eq!(vsock.kind, ThreadKind::Vsock);
        assert!(!device.allow.contains(&"socket".to_string()));
        assert!(!device.allow.contains(&"connect".to_string()));
        // The network worker may issue one ioctl, TUNSETOFFLOAD (below).
        assert!(device.allow.contains(&"ioctl".to_string()));
        assert!(vsock.allow.contains(&"socket".to_string()));
        assert!(vsock.allow.contains(&"connect".to_string()));
        // set_nonblocking on lazily connected host streams needs ioctl(FIONBIO).
        assert!(vsock.allow.contains(&"ioctl".to_string()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sensitive_syscalls_compile_to_argument_filtered_rules() {
        // One rule per listed KVM request, not one for the KVM family.
        assert_eq!(
            SeccompProfile::vcpu()
                .rules_for_syscall("ioctl")
                .unwrap()
                .len(),
            VCPU_KVM_IOCTLS.len()
        );
        assert_eq!(
            SeccompProfile::vcpu()
                .rules_for_syscall("fcntl")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            SeccompProfile::vsock()
                .rules_for_syscall("socket")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            SeccompProfile::vsock()
                .rules_for_syscall("ioctl")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            SeccompProfile::device()
                .rules_for_syscall("ioctl")
                .unwrap()
                .len(),
            1
        );
        assert!(SeccompProfile::device()
            .rules_for_syscall("read")
            .unwrap()
            .is_empty());
    }

    /// Under the network worker's profile TUNSETOFFLOAD reaches the kernel:
    /// on a non-TAP fd it fails with ENOTTY and the thread keeps running.
    #[cfg(target_os = "linux")]
    #[test]
    fn device_profile_allows_tunsetoffload() {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors pipe2 returns.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let errno = std::thread::spawn(move || {
            SeccompProfile::device().install().expect("install profile");
            // SAFETY: TUNSETOFFLOAD takes its flags by value; on a pipe the
            // kernel rejects it without side effects.
            let rc = unsafe { libc::ioctl(fds[0], TUNSETOFFLOAD as _, 0 as libc::c_ulong) };
            assert_eq!(rc, -1);
            std::io::Error::last_os_error().raw_os_error()
        })
        .join()
        .expect("network worker profile must allow TUNSETOFFLOAD");
        assert_eq!(errno, Some(libc::ENOTTY));
        for fd in fds {
            // SAFETY: both descriptors came from pipe2 above.
            unsafe { libc::close(fd) };
        }
    }

    /// A confined thread that opens a path (as glibc does lazily inside
    /// free()) must get EACCES and keep running, not be killed while it may
    /// hold locks other threads need.
    #[cfg(target_os = "linux")]
    #[test]
    fn confined_threads_survive_path_opens_with_eacces() {
        for profile in role_profiles()
            .into_iter()
            .filter(|p| p.kind != ThreadKind::Coordinator)
        {
            let kind = profile.kind;
            std::thread::spawn(move || {
                profile.install().expect("install profile");
                for syscall in PATH_OPEN_SYSCALLS {
                    // SAFETY: all pointer arguments are null. EACCES must precede
                    // kernel pathname or open_how validation for each syscall.
                    let rc = unsafe { libc::syscall(syscall, 0usize, 0usize, 0usize, 0usize) };
                    assert_eq!(rc, -1, "{kind:?} syscall {syscall}");
                    assert_eq!(
                        std::io::Error::last_os_error().raw_os_error(),
                        Some(libc::EACCES)
                    );
                }
            })
            .join()
            .unwrap();
        }
    }

    fn role_profiles() -> [SeccompProfile; 13] {
        [
            SeccompProfile::vcpu(),
            SeccompProfile::device(),
            SeccompProfile::block(),
            SeccompProfile::vsock(),
            SeccompProfile::uffd(),
            SeccompProfile::helper(),
            SeccompProfile::coordinator(),
            SeccompProfile::rpc(),
            SeccompProfile::pty(),
            SeccompProfile::signal(),
            SeccompProfile::irqfd(),
            SeccompProfile::watchdog(),
            SeccompProfile::boot_vcpu(),
        ]
    }

    /// Every allowed name has a syscall number and every argument rule is
    /// well formed, so no install can fail on the profile itself.
    #[cfg(target_os = "linux")]
    #[test]
    fn every_profile_compiles_to_bpf() {
        for profile in role_profiles().into_iter().chain([SeccompProfile::vmm()]) {
            let kind = profile.kind;
            profile
                .compile()
                .unwrap_or_else(|error| panic!("{kind:?}: {error}"));
        }
    }

    /// Stacked filters apply the most restrictive verdict, so a role can use
    /// only what the baseline it runs under also admits.
    #[test]
    fn baseline_admits_everything_a_role_admits() {
        let baseline = SeccompProfile::vmm();
        // A role install issues these itself.
        for required in ["prctl", "seccomp"] {
            assert!(baseline.allow.contains(&required.to_string()), "{required}");
        }
        for role in role_profiles() {
            for name in &role.allow {
                assert!(baseline.allow.contains(name), "{:?}: {name}", role.kind);
            }
            for request in role.ioctl_requests() {
                assert!(
                    request & 0xff00 == 0xae00 || VMM_IOCTLS.contains(request),
                    "{:?}: ioctl {request:#x}",
                    role.kind
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    const CHILD_ENV: &str = "VMM_SECCOMP_CHILD";

    /// Run one test of this binary in its own process with `action` set, and
    /// return how that process ended.
    #[cfg(target_os = "linux")]
    fn run_child(test: &str, action: &str) -> std::process::ExitStatus {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env(CHILD_ENV, action)
            .status()
            .unwrap()
    }

    /// A forbidden syscall on one confined thread ends the whole process. It
    /// must not leave the other threads running without the dead one.
    #[cfg(target_os = "linux")]
    #[test]
    fn forbidden_syscall_kills_the_whole_process() {
        use std::os::unix::process::ExitStatusExt as _;

        if std::env::var_os(CHILD_ENV).is_none() {
            let status = run_child(
                "seccomp::tests::forbidden_syscall_kills_the_whole_process",
                "1",
            );
            assert_eq!(status.signal(), Some(libc::SIGSYS), "{status:?}");
            return;
        }
        let (ready, waiting) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            SeccompProfile::block().install().expect("install profile");
            ready.send(()).unwrap();
            // SAFETY: getppid takes no arguments; no profile allows it.
            unsafe { libc::getppid() };
        });
        // Reached only if the kill spared this thread: end without SIGSYS.
        waiting
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        std::process::exit(1);
    }

    /// The vCPU profile passes each listed KVM request to the kernel (which
    /// rejects it on a non-KVM descriptor) and is fatal for any other request
    /// of the KVM family.
    #[cfg(target_os = "linux")]
    #[test]
    fn vcpu_profile_admits_only_the_listed_kvm_requests() {
        use std::os::unix::process::ExitStatusExt as _;
        const KVM_SET_REGS: u64 = 0x4090_ae82;

        const TEST: &str = "seccomp::tests::vcpu_profile_admits_only_the_listed_kvm_requests";
        let Some(action) = std::env::var_os(CHILD_ENV) else {
            assert!(run_child(TEST, "allowed").success());
            let status = run_child(TEST, "denied");
            assert_eq!(status.signal(), Some(libc::SIGSYS), "{status:?}");
            return;
        };
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors pipe2 returns.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        SeccompProfile::vcpu().install().expect("install profile");
        if action == "denied" {
            // SAFETY: a pipe rejects the request before reading its argument.
            unsafe {
                libc::ioctl(fds[0], KVM_SET_REGS as _, 0 as libc::c_ulong);
                libc::_exit(1)
            }
        }
        for request in VCPU_KVM_IOCTLS {
            // SAFETY: a pipe rejects the request before reading its argument.
            let rc = unsafe { libc::ioctl(fds[0], request as _, 0 as libc::c_ulong) };
            if rc != -1 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOTTY) {
                // SAFETY: ends this dedicated child without SIGSYS.
                unsafe { libc::_exit(1) }
            }
        }
        // SAFETY: this test runs in a dedicated subprocess.
        unsafe { libc::_exit(0) }
    }

    /// Under the baseline a process still starts threads, stacks role
    /// filters and opens files; every thread is confined, including one that
    /// already existed; and the operations the baseline denies are fatal.
    #[cfg(target_os = "linux")]
    #[test]
    fn baseline_confines_every_thread_and_denies_escapes() {
        use std::os::unix::process::ExitStatusExt as _;
        const TEST: &str = "seccomp::tests::baseline_confines_every_thread_and_denies_escapes";

        let Some(action) = std::env::var_os(CHILD_ENV) else {
            let status = run_child(TEST, "none");
            assert!(status.success(), "{status:?}");
            for action in ["fork", "userfaultfd", "inet-socket"] {
                let status = run_child(TEST, action);
                assert_eq!(status.signal(), Some(libc::SIGSYS), "{action}: {status:?}");
            }
            return;
        };
        let (release, released) = std::sync::mpsc::channel::<()>();
        let earlier = std::thread::spawn(move || released.recv());
        let count = |status: &str| -> u32 {
            status
                .lines()
                .find_map(|line| line.strip_prefix("Seccomp_filters:"))
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        };
        let inherited = count(&std::fs::read_to_string("/proc/thread-self/status").unwrap());
        SeccompProfile::vmm().install().expect("install baseline");
        std::thread::spawn(|| SeccompProfile::helper().install().expect("install role"))
            .join()
            .expect("start a thread under the baseline");
        std::fs::read("/proc/self/status").expect("open a path under the baseline");
        for entry in std::fs::read_dir("/proc/self/task").unwrap() {
            // A thread that has just exited (such as the joined role thread above)
            // can still be listed and then be gone when its status is read. The
            // read then fails with ENOENT, or with ESRCH once the task is reaped
            // between the open and the read.
            let status = match std::fs::read_to_string(entry.unwrap().path().join("status")) {
                Ok(status) => status,
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound
                        || error.raw_os_error() == Some(libc::ESRCH) =>
                {
                    continue
                }
                Err(error) => panic!("read thread status: {error}"),
            };
            assert!(status.lines().any(|line| line == "Seccomp:\t2"));
            assert!(count(&status) > inherited);
        }
        drop(release);
        let _ = earlier.join();
        match action.to_str() {
            // SAFETY: each call takes scalar arguments only and must not return.
            Some("fork") => unsafe {
                libc::fork();
            },
            Some("userfaultfd") => unsafe {
                libc::syscall(libc::SYS_userfaultfd, 0);
            },
            Some("inet-socket") => unsafe {
                libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            },
            // SAFETY: this test runs in a dedicated subprocess.
            _ => unsafe { libc::_exit(0) },
        }
        // SAFETY: reached only if the call was not fatal.
        unsafe { libc::_exit(1) }
    }

    #[test]
    fn thread_kind_eq() {
        assert_eq!(ThreadKind::Vcpu, ThreadKind::Vcpu);
        assert_ne!(ThreadKind::Vcpu, ThreadKind::Device);
    }

    #[test]
    fn profile_round_trips_json() {
        let p = SeccompProfile::vcpu();
        let s = serde_json::to_string(&p).unwrap();
        let back: SeccompProfile = serde_json::from_str(&s).unwrap();
        assert_eq!(back.kind, p.kind);
        assert_eq!(back.allow.len(), p.allow.len());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn vcpu_profile_covers_kvm_and_lazy_balloon_syscalls() {
        let p = SeccompProfile::vcpu();
        for syscall in ["ioctl", "fcntl", "madvise", "mincore"] {
            assert!(p.allow.contains(&syscall.to_string()), "{syscall}");
            assert!(p.syscall_nr(syscall).is_ok(), "{syscall}");
        }
    }

    #[test]
    fn device_profile_allows_epoll() {
        let p = SeccompProfile::device();
        assert!(p.allow.contains(&"epoll_wait".to_string()));
    }

    #[test]
    fn device_profile_covers_guest_facing_io_loop_syscalls() {
        let p = SeccompProfile::device();
        for syscall in [
            "epoll_create1",
            "epoll_ctl",
            "epoll_wait",
            "epoll_pwait",
            "poll",
            "ppoll",
            "read",
            "write",
            "readv",
            "writev",
            "recvfrom",
            "sendto",
            "recvmsg",
            "sendmsg",
            "eventfd2",
            "futex",
            "close",
            "dup",
            "mmap",
            "munmap",
            "mprotect",
            "mremap",
            "rt_sigreturn",
            "rt_sigaction",
            "rt_sigprocmask",
            "sigaltstack",
            "exit",
            "exit_group",
            "nanosleep",
            "clock_nanosleep",
            "sched_yield",
            "restart_syscall",
            "getrandom",
            "madvise",
            "brk",
            "gettid",
            "getpid",
            "clock_gettime",
        ] {
            assert!(p.allow.contains(&syscall.to_string()), "{syscall}");
        }
    }
}
