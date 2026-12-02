#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::time::{Duration, Instant};

fn field<'a>(status: &'a str, name: &str) -> Option<&'a str> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .map(str::trim)
}

fn filter_count(status: &str) -> u32 {
    field(status, "Seccomp_filters:").unwrap().parse().unwrap()
}

fn is_user_worker(stat: &str) -> bool {
    const PF_USER_WORKER: u32 = 0x00004000;
    // Field 2 (comm) can contain spaces and ')'. Field 3 follows its final ')'.
    let (_, fields) = stat.rsplit_once(')').expect("missing comm in task stat");
    let flags: u32 = fields
        .split_ascii_whitespace()
        .nth(9 - 3)
        .expect("missing flags in task stat")
        .parse()
        .expect("invalid flags in task stat");
    flags & PF_USER_WORKER != 0
}

#[test]
fn identifies_user_workers_by_stat_flags() {
    assert!(is_user_worker("42 (a ) b) S 1 2 3 0 -1 16385 0"));
    assert!(!is_user_worker(
        "42 (kvm-nx-lpage-re) S 1 2 3 0 16384 1 16384"
    ));
}

fn read_task_file(path: std::path::PathBuf) -> Option<String> {
    match std::fs::read_to_string(&path) {
        Ok(contents) => Some(contents),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => None,
        Err(e) => panic!("read {}: {e}", path.display()),
    }
}

fn assert_threads_confined(pid: u32, main_depth: u32, expected: &[&str]) {
    let inherited = filter_count(&std::fs::read_to_string("/proc/thread-self/status").unwrap());
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let mut seen = Vec::new();
        let mut problems = Vec::new();
        for entry in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
            let task = entry.unwrap().path();
            let Some(stat) = read_task_file(task.join("stat")) else {
                continue;
            };
            if is_user_worker(&stat) {
                continue;
            }
            let Some(status) = read_task_file(task.join("status")) else {
                continue;
            };
            let name = field(&status, "Name:").unwrap();
            // Count only filters added by the VMM. A transient new thread
            // inherits its parent's filters before installing its own.
            let added = match name {
                "vmm" => main_depth,
                "vmm-shutdown" | "api-control" => 4,
                // baseline + RPC + PTY; an agent session uses the same profile
                "api-attach-pty" | "api-attach-agen" => 8,
                "pty-host-to-gue" | "pty-guest-to-ho" => 10,
                "virtio-net-io" | "virtio-blk-io" | "virtio-vsock-pu" | "uffd-restore"
                | "virtio-level-ir" | "vsock-exec-acce" | "kvm-irqfd" | "vcpu-watchdog" => 6,
                n if n.starts_with("vcpu ") => 6,
                _ => 0,
            };
            let actual = filter_count(&status);
            if added == 0 || field(&status, "Seccomp:") != Some("2") || actual != inherited + added
            {
                problems.push(format!("{name} has {actual} filters"));
            }
            seen.push(name.to_owned());
        }
        if problems.is_empty() && expected.iter().all(|name| seen.iter().any(|n| n == name)) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "expected {expected:?}, saw {seen:?}: {problems:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

struct KillOnDrop(std::process::Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "needs Linux/KVM and VMM_TEST_KERNEL"]
fn standalone_boot_confines_coordinator_vcpu_and_watchdog() {
    let child = KillOnDrop(
        std::process::Command::new(env!("CARGO_BIN_EXE_vmm"))
            .args(["run", "--full-boot", "--mem", "256", "--kernel"])
            .arg(std::env::var_os("VMM_TEST_KERNEL").expect("guest kernel"))
            .args(["--cmdline", "console=ttyS0 panic=0"])
            .env("VMM_BOOT_TIMEOUT", "60")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    // The main thread stacks the coordinator filter on the baseline.
    assert_threads_confined(child.0.id(), 4, &["vmm", "vcpu 0", "vcpu-watchdog"]);
}

#[test]
#[ignore = "needs privileged Linux/KVM, guest fixtures and /dev/userfaultfd"]
fn served_vmm_confines_every_thread() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use vmm_api::types::{ApiRequest, ApiResponse};

    let fixture = |name: &str| {
        std::env::var(name).unwrap_or_else(|_| panic!("{name} must point to a test fixture"))
    };
    let directory = tempfile::tempdir().unwrap();
    let overlay_dir =
        std::env::var_os("VMM_TEST_OVERLAY_DIR").map(|root| tempfile::tempdir_in(root).unwrap());
    for dir in [&directory].into_iter().chain(overlay_dir.iter()) {
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let overlay = |name: &str| {
        let directory = overlay_dir.as_ref().unwrap_or(&directory);
        directory.path().join(name).to_string_lossy().into_owned()
    };
    let socket = directory.path().join("vmm.sock");
    let socket = socket.to_str().unwrap();
    let call = |request: &ApiRequest| -> ApiResponse {
        let mut stream = UnixStream::connect(socket).unwrap();
        vmm_api::rpc::write_frame(&mut stream, &serde_json::to_vec(request).unwrap()).unwrap();
        let response =
            vmm_api::rpc::read_frame_with_timeout(&mut stream, Duration::from_secs(120)).unwrap();
        serde_json::from_slice(&response).unwrap()
    };
    let exec_until_ready = || {
        let started = Instant::now();
        loop {
            let response = call(&ApiRequest::Exec {
                command: "bash -c 'echo confined-ok'".into(),
                timeout_ms: 5_000,
            });
            match response {
                ApiResponse::Exec { stdout, .. } if stdout.contains("confined-ok") => return,
                other if started.elapsed() > Duration::from_secs(90) => {
                    panic!("guest exec never succeeded: {other:?}")
                }
                _ => std::thread::sleep(Duration::from_millis(250)),
            }
        }
    };

    let mut child = KillOnDrop(
        std::process::Command::new("unshare")
            .args([
                "--net",
                "--",
                env!("CARGO_BIN_EXE_vmm"),
                "serve",
                "--socket",
                socket,
            ])
            .env("TMPDIR", directory.path())
            .spawn()
            .unwrap(),
    );
    let pid = child.0.id();
    let started = Instant::now();
    while UnixStream::connect(socket).is_err() {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "VMM exited during startup"
        );
        assert!(started.elapsed() < Duration::from_secs(20), "no API socket");
        std::thread::sleep(Duration::from_millis(50));
    }

    // Boot and exec.
    let net = |tap: &str| vmm_core::config::NetConfig {
        tap: tap.into(),
        guest_mac: None,
        guest_ip: None,
        port_forwards: vec![],
    };
    let config = vmm_core::config::VmConfig {
        kernel: vmm_core::config::KernelConfig {
            path: fixture("VMM_TEST_KERNEL"),
            cmdline: "earlycon=uart8250,io,0x3f8,115200n8 console=ttyS0 quiet loglevel=4 \
                reboot=k panic=1 pci=off i8042.noaux random.trust_cpu=on nowatchdog nokaslr \
                root=/dev/vda rw init=/usr/sbin/vmm-agent"
                .into(),
            initramfs: None,
        },
        memory: vmm_core::config::MemoryConfig {
            size_mib: 256,
            boot_size_mib: None,
        },
        vcpus: vmm_core::config::VcpuConfig { count: 2 },
        volumes: vec![vmm_core::config::VolumeConfig {
            path: fixture("VMM_TEST_ROOTFS"),
            read_only: true,
            overlay: Some(overlay("create.cow")),
            inherited_fd: None,
        }],
        net: vec![net("tap-source")],
    };
    let created = call(&ApiRequest::Create(vmm_api::types::VmSpec { config }));
    assert!(matches!(created, ApiResponse::Ok), "{created:?}");
    exec_until_ready();

    // PTY: the session and its two relays live while the stream is open.
    let mut pty = UnixStream::connect(socket).unwrap();
    let attach = ApiRequest::AttachPty {
        cols: 80,
        rows: 24,
        shell: None,
    };
    vmm_api::rpc::write_frame(&mut pty, &serde_json::to_vec(&attach).unwrap()).unwrap();
    assert_threads_confined(
        pid,
        5, // baseline + RPC
        &[
            "virtio-net-io",
            "virtio-level-ir",
            "vcpu 0",
            "vcpu 1",
            "virtio-blk-io",
            "virtio-vsock-pu",
            "vsock-exec-acce",
            "api-control",
            "vmm-shutdown",
            "api-attach-pty",
            "pty-host-to-gue",
            "pty-guest-to-ho",
        ],
    );
    drop(pty);

    // Agent session: a command's stream is relayed the way a PTY's is. The
    // request is `tarit_proto::agent` framing, written out by hand: an OPEN
    // frame holding the exec op and one command field.
    let mut session = UnixStream::connect(socket).unwrap();
    session
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let attach = serde_json::to_vec(&ApiRequest::AttachAgent).unwrap();
    vmm_api::rpc::write_frame(&mut session, &attach).unwrap();
    let command = b"echo confined; sleep 30";
    let mut open = vec![1u8, 1]; // op Exec, field COMMAND
    open.extend_from_slice(&(command.len() as u32).to_be_bytes());
    open.extend_from_slice(command);
    let mut frame = vec![1u8]; // frame OPEN
    frame.extend_from_slice(&(open.len() as u32).to_be_bytes());
    frame.extend_from_slice(&open);
    std::io::Write::write_all(&mut session, &frame).unwrap();
    let mut started = [0u8; 9];
    std::io::Read::read_exact(&mut session, &mut started).unwrap();
    assert_eq!(started[0], 16, "expected a STARTED frame: {started:?}");
    assert_threads_confined(
        pid,
        5,
        &["api-attach-agen", "pty-host-to-gue", "pty-guest-to-ho"],
    );
    drop(session);

    // Snapshot, then a lazy restore, which starts the userfaultfd handler.
    let snapshot = call(&ApiRequest::Snapshot {
        diff: false,
        live: true,
        capture_disks: false,
        base: None,
        resume: false,
    });
    let ApiResponse::Snapshot {
        path,
        integrity_path: Some(manifest),
        overlay_path,
        ..
    } = snapshot
    else {
        panic!("live snapshot failed: {snapshot:?}");
    };
    let digest = Sha256::digest(std::fs::read(&manifest).unwrap());
    for artifact in [&path, &manifest].into_iter().chain(overlay_path.as_ref()) {
        let identity =
            vmm_core::gc::OwnedScratchFile::identity_for(std::path::Path::new(artifact)).unwrap();
        let released = call(&ApiRequest::ReleaseScratch {
            path: artifact.clone(),
            identity,
        });
        assert!(matches!(released, ApiResponse::Ok), "{released:?}");
    }
    let stopped = call(&ApiRequest::Stop);
    assert!(matches!(stopped, ApiResponse::Ok), "{stopped:?}");
    // Stop removes the VM's own overlay. Restore seeds from a preseeded target,
    // so put the snapshot's overlay copy in place, as taritd does.
    if let Some(snapshot_overlay) = &overlay_path {
        std::fs::rename(snapshot_overlay, overlay("restore.cow")).unwrap();
    }
    let restored = call(&ApiRequest::Restore {
        repair: None,
        target_memory_mib: None,
        snapshot_path: path,
        memory_integrity: Some(vmm_api::types::MemoryIntegrity {
            manifest_path: manifest,
            manifest_sha256: format!("sha256:{digest:x}"),
        }),
        overlay: Some(overlay("restore.cow")),
        net: Some(vec![net("tap-restored")]),
        volumes: None,
        memory_policy: vmm_api::types::RestoreMemoryPolicy::Auto,
    });
    assert!(matches!(restored, ApiResponse::Restored), "{restored:?}");
    exec_until_ready();
    assert_threads_confined(
        pid,
        5, // baseline + RPC
        &[
            "vcpu 0",
            "vcpu 1",
            "virtio-net-io",
            "virtio-blk-io",
            "virtio-vsock-pu",
            "uffd-restore",
        ],
    );

    // Exercise signal delivery and teardown with every role filter active.
    // SAFETY: the child is our live VMM process.
    assert_eq!(unsafe { libc::kill(pid as _, libc::SIGTERM) }, 0);
    let deadline = Instant::now() + Duration::from_secs(40);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "VMM hung during shutdown");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        status.success(),
        "VMM did not shut down cleanly: {status:?}"
    );
}
