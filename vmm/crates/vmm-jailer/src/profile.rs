//! seccomp-BPF profile compilation.
//!
//! Serializable baseline and thread-role profiles. Linux compiles these
//! allowlists to BPF in `seccomp`.

use crate::seccomp::{SeccompProfile, ThreadKind};
use serde::{Deserialize, Serialize};

/// Built-in profiles for the VMM and its threads.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmmSeccompProfiles {
    pub vcpu: SeccompProfile,
    pub device: SeccompProfile,
    #[serde(default = "SeccompProfile::block")]
    pub block: SeccompProfile,
    #[serde(default = "SeccompProfile::vsock")]
    pub vsock: SeccompProfile,
    #[serde(default = "SeccompProfile::vmm")]
    pub vmm: SeccompProfile,
    #[serde(default = "SeccompProfile::uffd")]
    pub uffd: SeccompProfile,
    #[serde(default = "SeccompProfile::helper")]
    pub helper: SeccompProfile,
    #[serde(default = "SeccompProfile::boot_vcpu")]
    pub boot_vcpu: SeccompProfile,
    #[serde(default = "SeccompProfile::watchdog")]
    pub watchdog: SeccompProfile,
    #[serde(default = "SeccompProfile::irqfd")]
    pub irqfd: SeccompProfile,
    #[serde(default = "SeccompProfile::signal")]
    pub signal: SeccompProfile,
    #[serde(default = "SeccompProfile::pty")]
    pub pty: SeccompProfile,
    #[serde(default = "SeccompProfile::rpc")]
    pub rpc: SeccompProfile,
    #[serde(default = "SeccompProfile::coordinator")]
    pub coordinator: SeccompProfile,
}

impl VmmSeccompProfiles {
    pub fn minimal() -> Self {
        Self {
            vcpu: SeccompProfile::vcpu(),
            device: SeccompProfile::device(),
            block: SeccompProfile::block(),
            vsock: SeccompProfile::vsock(),
            vmm: SeccompProfile::vmm(),
            uffd: SeccompProfile::uffd(),
            helper: SeccompProfile::helper(),
            boot_vcpu: SeccompProfile::boot_vcpu(),
            watchdog: SeccompProfile::watchdog(),
            irqfd: SeccompProfile::irqfd(),
            signal: SeccompProfile::signal(),
            pty: SeccompProfile::pty(),
            rpc: SeccompProfile::rpc(),
            coordinator: SeccompProfile::coordinator(),
        }
    }

    /// Look up the profile for a thread kind.
    pub fn for_thread(&self, kind: ThreadKind) -> &SeccompProfile {
        match kind {
            ThreadKind::Vcpu => &self.vcpu,
            ThreadKind::Device => &self.device,
            ThreadKind::Block => &self.block,
            ThreadKind::Vsock => &self.vsock,
            ThreadKind::Vmm => &self.vmm,
            ThreadKind::Uffd => &self.uffd,
            ThreadKind::Helper => &self.helper,
            ThreadKind::BootVcpu => &self.boot_vcpu,
            ThreadKind::Watchdog => &self.watchdog,
            ThreadKind::Irqfd => &self.irqfd,
            ThreadKind::Signal => &self.signal,
            ThreadKind::Pty => &self.pty,
            ThreadKind::Rpc => &self.rpc,
            ThreadKind::Coordinator => &self.coordinator,
        }
    }
}

/// Validate that a profile's allowlist doesn't include obviously-dangerous
/// syscalls. Returns the list of *rejected* entries (empty = OK).
///
/// Lifecycle profiles need path access, and spawning profiles use an
/// argument-filtered clone. Only their built-in exceptions pass this audit.
pub fn audit_profile(profile: &SeccompProfile) -> Vec<String> {
    let deny = [
        "execve",
        "execveat",
        "fork",
        "vfork",
        "clone3",
        "ptrace",
        "mount",
        "umount2",
        "pivot_root",
        "chroot",
        "chdir",
        "creat",
        "symlink",
        "symlinkat",
        "mknod",
        "mknodat",
        "chown",
        "fchownat",
        "setuid",
        "setgid",
        "setreuid",
        "setregid",
        "setresuid",
        "setresgid",
        "setgroups",
        "keyctl",
        "add_key",
        "request_key",
        "perf_event_open",
        "bpf",
        "userfaultfd",
        "kexec_load",
        "reboot",
        "init_module",
        "finit_module",
        "delete_module",
    ];
    let lifecycle = matches!(profile.kind, ThreadKind::Vmm | ThreadKind::Coordinator);
    let spawns_threads = lifecycle || matches!(profile.kind, ThreadKind::Rpc | ThreadKind::Pty);
    profile
        .allow
        .iter()
        .filter(|s| match s.as_str() {
            "clone" => !spawns_threads,
            "open" | "openat" | "openat2" | "unlink" | "unlinkat" | "rename" | "renameat"
            | "renameat2" | "mkdir" | "mkdirat" | "rmdir" | "link" | "linkat" | "chmod"
            | "fchmodat" => {
                let teardown = matches!(profile.kind, ThreadKind::Rpc | ThreadKind::Signal)
                    && matches!(s.as_str(), "unlink" | "unlinkat" | "rmdir");
                !lifecycle && !teardown
            }
            name => deny.contains(&name),
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_profiles_are_nonempty() {
        let p = VmmSeccompProfiles::minimal();
        // On Linux the vcpu/device profiles carry real syscall allowlists;
        // on non-Linux they're empty stubs (seccomp is Linux-only).
        #[cfg(target_os = "linux")]
        {
            assert!(!p.vcpu.allow.is_empty());
            assert!(!p.device.allow.is_empty());
            assert!(!p.block.allow.is_empty());
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = p; // stub profiles are empty
        }
    }

    #[test]
    fn for_thread_dispatches_correctly() {
        let p = VmmSeccompProfiles::minimal();
        assert_eq!(p.for_thread(ThreadKind::Vcpu).kind, ThreadKind::Vcpu);
        assert_eq!(p.for_thread(ThreadKind::Device).kind, ThreadKind::Device);
        assert_eq!(p.for_thread(ThreadKind::Block).kind, ThreadKind::Block);
        assert_eq!(p.for_thread(ThreadKind::Vsock).kind, ThreadKind::Vsock);
    }

    #[test]
    fn audit_rejects_dangerous_syscalls() {
        let mut bad = SeccompProfile::vcpu();
        bad.allow.push("execve".into());
        bad.allow.push("ptrace".into());
        bad.allow.push("mount".into());
        let rejected = audit_profile(&bad);
        assert_eq!(rejected.len(), 3);
        assert!(rejected.contains(&"execve".to_string()));
        assert!(rejected.contains(&"ptrace".to_string()));
        assert!(rejected.contains(&"mount".to_string()));
    }

    #[test]
    fn audit_passes_clean_profile() {
        let p = VmmSeccompProfiles::minimal();
        for profile in [
            &p.vmm,
            &p.coordinator,
            &p.vcpu,
            &p.device,
            &p.block,
            &p.vsock,
            &p.uffd,
            &p.helper,
            &p.rpc,
            &p.pty,
            &p.signal,
            &p.irqfd,
            &p.boot_vcpu,
            &p.watchdog,
        ] {
            assert!(audit_profile(profile).is_empty(), "{:?}", profile.kind);
        }
    }

    #[test]
    fn profiles_serialize_round_trip() {
        let p = VmmSeccompProfiles::minimal();
        let s = serde_json::to_string(&p).unwrap();
        let back: VmmSeccompProfiles = serde_json::from_str(&s).unwrap();
        assert_eq!(back.vcpu.allow.len(), p.vcpu.allow.len());
    }
}
