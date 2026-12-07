//! Live migration in the situations production VMs are in: restored lazily
//! from a snapshot, writing their disk, hotplug memory, several busy vCPUs,
//! snapshotted after the move, and moved many times. Each test checks the
//! guest's own view (file contents read back past its page cache, clocks,
//! memory size) and the host's (descriptors, threads, who removes the disk).

#![cfg(all(target_os = "linux", target_arch = "x86_64", feature = "kvm"))]

use std::path::{Path, PathBuf};
use std::time::Duration;
use vmm_core::config::VmConfig;
use vmm_core::controller::VmmController;
use vmm_core::live_migrate::{MigrateOutOptions, MigrationReport};
use vmm_core::live_snapshot::LiveSnapshotConfig;
use vmm_core::state::VmState;

mod test_support;
use test_support::{agent_vm_config, guest_stdout, private_overlay_path};

fn socket_path(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vmm-migrate-s-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{label}.sock"));
    let _ = std::fs::remove_file(&path);
    path
}

fn gate() -> Duration {
    Duration::from_millis(
        std::env::var("VMM_MIGRATION_DOWNTIME_GATE_MS")
            .map(|raw| raw.parse().expect("whole milliseconds"))
            .unwrap_or(50),
    )
}

fn boot(config: VmConfig) -> VmmController {
    let controller = VmmController::new();
    controller.create_live(config).expect("create_live");
    guest_stdout(&controller, "true");
    controller
}

fn migrate(
    source: &VmmController,
    label: &str,
    options: &MigrateOutOptions,
) -> (VmmController, MigrationReport) {
    let path = socket_path(label);
    let dest_path = path.to_string_lossy().into_owned();
    let destination = std::thread::spawn(move || {
        let controller = VmmController::new();
        let report = controller.migrate_in(&dest_path, Duration::from_secs(60));
        (controller, report)
    });
    let report = source
        .migrate_out(&path.to_string_lossy(), options)
        .unwrap_or_else(|error| panic!("{label}: migrate_out: {error}"));
    let (controller, incoming) = destination.join().expect("destination thread");
    let incoming = incoming.unwrap_or_else(|error| panic!("{label}: migrate_in: {error}"));
    eprintln!(
        "{label}: downtime {:?}, {} rounds ({:?}), {} residual pages, {} MiB sent, build {:?}",
        report.downtime,
        report.rounds,
        report.termination,
        report.residual_pages,
        report.bytes_sent >> 20,
        incoming.build
    );
    assert_eq!(source.status().unwrap().state, VmState::Stopped, "{label}");
    assert_eq!(
        controller.status().unwrap().state,
        VmState::Running,
        "{label}"
    );
    (controller, report)
}

/// Digest of a guest file read from its disk, not its page cache.
fn disk_digest(controller: &VmmController, path: &str) -> String {
    guest_stdout(
        controller,
        &format!(
            "bash -c 'sync; echo 3 > /proc/sys/vm/drop_caches; sha256sum {path} | cut -d\" \" -f1'"
        ),
    )
    .trim()
    .to_string()
}

fn ram_digest(controller: &VmmController, path: &str) -> String {
    guest_stdout(
        controller,
        &format!("bash -c 'sha256sum {path} | cut -d\" \" -f1'"),
    )
    .trim()
    .to_string()
}

fn write_payloads(controller: &VmmController) -> (String, String) {
    guest_stdout(
        controller,
        "bash -c 'mkdir -p /run/m && (mountpoint -q /run/m || mount -t tmpfs -o size=96m tmpfs /run/m) && \
         dd if=/dev/urandom of=/run/m/ram bs=1M count=32 status=none && \
         dd if=/dev/urandom of=/root/disk bs=1M count=16 status=none && sync'",
    );
    (
        ram_digest(controller, "/run/m/ram"),
        disk_digest(controller, "/root/disk"),
    )
}

/// Every background loop started with `echo $! >> /run/loops` still runs.
fn assert_loops_alive(controller: &VmmController) {
    assert_eq!(
        guest_stdout(
            controller,
            "bash -c 'for p in $(cat /run/loops); do kill -0 $p || exit 1; done; echo alive'"
        )
        .trim(),
        "alive",
        "a guest loop died across the move"
    );
}

fn stop_loops(controller: &VmmController) {
    guest_stdout(
        controller,
        "bash -c 'kill $(cat /run/loops); sleep 0.3; sync; rm -f /run/loops'",
    );
}

fn assert_payloads(controller: &VmmController, expected: &(String, String), what: &str) {
    assert_eq!(
        ram_digest(controller, "/run/m/ram"),
        expected.0,
        "{what}: RAM payload"
    );
    assert_eq!(
        disk_digest(controller, "/root/disk"),
        expected.1,
        "{what}: disk file"
    );
}

/// Most VMs taritd runs were restored lazily from a snapshot, with a caller
/// placed disk upper. Untouched RAM then lives in the snapshot file, not in
/// guest memory, and the move must read it from there.
#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS"]
fn a_lazily_restored_vm_moves_and_keeps_its_ram_and_disk() {
    let original = boot(agent_vm_config(512));
    let before = write_payloads(&original);
    let snapshot = original
        .live_snapshot(LiveSnapshotConfig::default())
        .expect("live snapshot");
    let identity =
        vmm_core::gc::OwnedScratchFile::identity_for(Path::new(&snapshot.snapshot_path)).unwrap();
    original
        .release_scratch(&snapshot.snapshot_path, identity)
        .unwrap();
    // The restores below seed their uppers from the original's, which its
    // stop removes, so it runs until they have.

    for policy in [
        tarit_proto::RestoreMemoryPolicy::Lazy,
        tarit_proto::RestoreMemoryPolicy::Eager,
    ] {
        let restored = VmmController::new();
        restored
            .restore_with_overrides(
                &snapshot.snapshot_path,
                Some(
                    private_overlay_path("lazy-restore")
                        .to_string_lossy()
                        .into_owned(),
                ),
                None,
                policy,
            )
            .expect("restore");
        assert_payloads(&restored, &before, "restored");
        // Touch only part of RAM after the restore, so most stays untouched.
        guest_stdout(&restored, "bash -c 'echo touched > /run/m/after'");
        let (moved, _) = migrate(
            &restored,
            &format!("{policy:?}"),
            &MigrateOutOptions::default(),
        );
        assert_payloads(
            &moved,
            &before,
            &format!("moved after a {policy:?} restore"),
        );
        assert_eq!(guest_stdout(&moved, "cat /run/m/after").trim(), "touched");
        moved.stop().unwrap();
    }
    original.stop().unwrap();
    let _ = std::fs::remove_file(&snapshot.snapshot_path);
}

/// The guest appends a numbered line and syncs it, nonstop, across the move.
/// Every line the guest finished must be on the destination's disk, in order,
/// and the writer keeps going there.
#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS"]
fn disk_writes_in_flight_across_the_move_all_land_in_order() {
    let source = boot(agent_vm_config(256));
    guest_stdout(
        &source,
        "bash -c 'rm -f /root/seq; setsid bash -c \"i=0; while :; do echo \\$i >> /root/seq; \
         sync /root/seq; i=\\$((i+1)); done\" >/dev/null 2>&1 < /dev/null & echo $! >> /run/loops; \
         setsid bash -c \"while :; do dd if=/dev/urandom of=/root/bulk bs=1M count=8 \
         conv=fsync status=none; done\" >/dev/null 2>&1 < /dev/null & echo $! >> /run/loops; echo started'",
    );
    std::thread::sleep(Duration::from_secs(1));
    let lines_before: u64 = guest_stdout(&source, "wc -l < /root/seq")
        .trim()
        .parse()
        .unwrap();
    assert!(lines_before > 10, "the writer runs ({lines_before} lines)");

    let (moved, _) = migrate(&source, "disk-writes", &MigrateOutOptions::default());

    std::thread::sleep(Duration::from_secs(1));
    assert_loops_alive(&moved);
    stop_loops(&moved);
    // Read the log from the disk, past the guest's page cache.
    let log = guest_stdout(
        &moved,
        "bash -c 'sync; echo 3 > /proc/sys/vm/drop_caches; cat /root/seq'",
    );
    let numbers: Vec<u64> = log
        .lines()
        .map(|line| {
            line.parse()
                .unwrap_or_else(|_| panic!("corrupt line {line:?}"))
        })
        .collect();
    assert!(
        numbers.len() as u64 > lines_before,
        "the writer kept going after the move"
    );
    for (index, value) in numbers.iter().enumerate() {
        assert_eq!(*value, index as u64, "line {index} out of order or missing");
    }
    eprintln!(
        "disk log: {} lines in order, {lines_before} before the move",
        numbers.len()
    );
    // The filesystem is consistent on the destination's disk.
    guest_stdout(
        &moved,
        "bash -c 'sync && echo 3 > /proc/sys/vm/drop_caches && ls -la /root >/dev/null'",
    );
    moved.stop().unwrap();
}

/// A hotplug-ready VM with memory plugged moves, keeps its size, and can
/// still grow and shrink on the destination.
#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS with virtio-mem"]
fn a_hotplug_vm_moves_with_plugged_memory_and_still_resizes() {
    let mut config = agent_vm_config(2048);
    config.memory.boot_size_mib = Some(1024);
    config
        .kernel
        .cmdline
        .push_str(" memhp_default_state=online_movable");
    let source = boot(config);
    let grown = source.set_memory_hotplug(512, Some(30_000)).expect("grow");
    assert_eq!(grown.plugged_size_mib, 512);
    let before = write_payloads(&source);
    let total_before = guest_stdout(&source, "grep MemTotal /proc/meminfo");

    let (moved, _) = migrate(&source, "hotplug", &MigrateOutOptions::default());

    assert_payloads(&moved, &before, "hotplug move");
    assert_eq!(
        guest_stdout(&moved, "grep MemTotal /proc/meminfo"),
        total_before
    );
    let status = moved.memory_hotplug_status().unwrap();
    assert_eq!(
        (status.plugged_size_mib, status.requested_size_mib),
        (512, 512)
    );
    let grown = moved
        .set_memory_hotplug(1024, Some(30_000))
        .expect("grow after the move");
    assert_eq!(grown.plugged_size_mib, 1024);
    let shrunk = moved
        .set_memory_hotplug(0, Some(60_000))
        .expect("shrink after the move");
    assert_eq!(shrunk.plugged_size_mib, 0);
    assert_payloads(&moved, &before, "after resizing on the destination");
    moved.stop().unwrap();
}

/// A moved VM is an ordinary VM: its live and full snapshots restore.
#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS"]
fn snapshots_of_a_moved_vm_restore() {
    let source = boot(agent_vm_config(256));
    let before = write_payloads(&source);
    let (moved, _) = migrate(&source, "then-snapshot", &MigrateOutOptions::default());

    let live = moved
        .live_snapshot(LiveSnapshotConfig::default())
        .expect("live snapshot after the move");
    let identity =
        vmm_core::gc::OwnedScratchFile::identity_for(Path::new(&live.snapshot_path)).unwrap();
    moved
        .release_scratch(&live.snapshot_path, identity)
        .unwrap();
    let restored = VmmController::new();
    restored
        .restore(
            &live.snapshot_path,
            Some(
                private_overlay_path("after-move")
                    .to_string_lossy()
                    .into_owned(),
            ),
        )
        .expect("restore the moved VM's live snapshot");
    assert_payloads(
        &restored,
        &before,
        "restored from a snapshot taken after the move",
    );
    restored.stop().unwrap();
    // The moved VM kept running through its snapshot.
    assert_payloads(&moved, &before, "moved VM after its snapshot");
    // And it can move again after being snapshotted.
    let (again, _) = migrate(&moved, "after-snapshot", &MigrateOutOptions::default());
    assert_payloads(&again, &before, "moved again");
    again.stop().unwrap();
    let _ = std::fs::remove_file(&live.snapshot_path);
}

/// Four vCPUs each rewriting memory nonstop: the worst case for pre-copy.
#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS"]
fn four_busy_vcpus_move_quickly_or_not_at_all() {
    let mut config = agent_vm_config(1024);
    config.vcpus.count = 4;
    let source = boot(config);
    let before = write_payloads(&source);
    assert_eq!(guest_stdout(&source, "nproc").trim(), "4");
    guest_stdout(
        &source,
        "bash -c 'mkdir -p /run/c && mount -t tmpfs -o size=512m tmpfs /run/c; for n in 0 1 2 3; do \
         setsid bash -c \"while :; do dd if=/dev/zero of=/run/c/w\\$1 bs=1M count=96 status=none; done\" _ $n \
         >/dev/null 2>&1 < /dev/null & echo $! >> /run/loops; done; echo started'",
    );
    std::thread::sleep(Duration::from_secs(1));
    let mut options = MigrateOutOptions::default();
    options.precopy.timeout_secs = 5;
    // On a host whose CPUs are busy with other work the throttle may not
    // bring the rest under the default limit in time. Then the move must be
    // refused with the guest still running here: either way, no long stop.
    let path = socket_path("four-busy");
    let dest_path = path.to_string_lossy().into_owned();
    let destination = std::thread::spawn(move || {
        let controller = VmmController::new();
        let report = controller.migrate_in(&dest_path, Duration::from_secs(60));
        (controller, report)
    });
    let started = std::time::Instant::now();
    let outcome = source.migrate_out(&path.to_string_lossy(), &options);
    let (moved, incoming) = destination.join().expect("destination thread");
    let report = match outcome {
        Ok(report) => report,
        Err(vmm_core::live_migrate::MigrateOutError::Recovered(error)) => {
            eprintln!(
                "four busy vCPUs: refused after {:?}: {error}",
                started.elapsed()
            );
            assert!(incoming.is_err(), "the destination runs nothing");
            assert_eq!(source.status().unwrap().state, VmState::Running);
            assert_loops_alive(&source);
            stop_loops(&source);
            assert_payloads(&source, &before, "after a refused move");
            source.stop().unwrap();
            return;
        }
        Err(error) => panic!("four busy vCPUs: {error}"),
    };
    incoming.expect("migrate_in");
    assert_eq!(source.status().unwrap().state, VmState::Stopped);
    assert_payloads(&moved, &before, "four busy vCPUs");
    assert_loops_alive(&moved);
    eprintln!(
        "four busy vCPUs: {:?} downtime, {} residual pages, {:?}, throttle {}%",
        report.downtime, report.residual_pages, report.termination, report.throttle_percent
    );
    assert!(
        report.downtime <= gate(),
        "downtime {:?} over {:?}",
        report.downtime,
        gate()
    );
    moved.stop().unwrap();
}

/// The guest's clock keeps going forward across a move and stays close to
/// the host's.
#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS"]
fn the_guest_clock_stays_monotonic_and_close_to_the_host() {
    let source = boot(agent_vm_config(256));
    let host_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs_f64()
    };
    // The guest's time minus the host's, and its uncertainty: the guest read
    // its clock somewhere inside the round trip. The quickest of several
    // round trips bounds it best on a busy host.
    let offset = |controller: &VmmController| {
        (0..9)
            .map(|_| {
                let before = host_now();
                let guest: f64 = guest_stdout(controller, "bash -c 'echo $EPOCHREALTIME'")
                    .trim()
                    .parse()
                    .unwrap();
                let after = host_now();
                (guest - (before + after) / 2.0, (after - before) / 2.0)
            })
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .unwrap()
    };
    let offset_before = offset(&source);
    guest_stdout(
        &source,
        "bash -c 'mkdir -p /run/t && mount -t tmpfs tmpfs /run/t; setsid bash -c \
         \"while :; do cat /proc/uptime >> /run/t/up; sleep 0.002; done\" >/dev/null 2>&1 < /dev/null & echo $! >> /run/loops; echo ok'",
    );
    std::thread::sleep(Duration::from_millis(500));
    let (moved, report) = migrate(&source, "clock", &MigrateOutOptions::default());
    std::thread::sleep(Duration::from_millis(500));
    stop_loops(&moved);
    let uptimes: Vec<f64> = guest_stdout(&moved, "cat /run/t/up")
        .lines()
        .filter_map(|line| line.split_whitespace().next()?.parse().ok())
        .collect();
    assert!(uptimes.len() > 100, "{} samples", uptimes.len());
    let mut largest = 0.0f64;
    for pair in uptimes.windows(2) {
        assert!(pair[1] >= pair[0], "guest uptime went backwards: {pair:?}");
        largest = largest.max(pair[1] - pair[0]);
    }
    let (offset_after, error_after) = offset(&moved);
    let clocksource = guest_stdout(
        &moved,
        "cat /sys/devices/system/clocksource/clocksource0/current_clocksource",
    );
    let (offset_before, error_before) = offset_before;
    let moved_by = (offset_after - offset_before).abs();
    eprintln!(
        "clock: {} clocksource, largest guest uptime step {:.0} ms (downtime {:?}); \
         host-guest offset {:.1}±{:.1} ms before, {:.1}±{:.1} ms after",
        clocksource.trim(),
        largest * 1000.0,
        report.downtime,
        offset_before * 1000.0,
        error_before * 1000.0,
        offset_after * 1000.0,
        error_after * 1000.0
    );
    assert!(
        moved_by < 0.010 + error_before + error_after,
        "the guest clock moved {:.1} ms relative to the host (measurement error {:.1} ms)",
        moved_by * 1000.0,
        (error_before + error_after) * 1000.0
    );
    moved.stop().unwrap();
}

fn count_entries(dir: &str) -> usize {
    std::fs::read_dir(dir)
        .map(|entries| entries.count())
        .unwrap_or(0)
}

/// Thirty moves: nothing leaks, the disk upper survives every source's
/// stop, and only the final owner's stop removes it.
#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS"]
fn thirty_moves_leak_nothing_and_the_last_owner_removes_the_disk_upper() {
    let config = agent_vm_config(256);
    let upper = PathBuf::from(config.volumes[0].overlay.clone().expect("upper"));
    let mut current = boot(config);
    let before = write_payloads(&current);
    // Warm up once so lazily created process state is not counted as a leak.
    let (next, _) = migrate(&current, "warm", &MigrateOutOptions::default());
    drop(std::mem::replace(&mut current, next));
    let fds = count_entries("/proc/self/fd");
    let threads = count_entries("/proc/self/task");
    let mut worst = Duration::ZERO;
    for hop in 0..30 {
        let (next, report) = migrate(
            &current,
            &format!("soak{hop}"),
            &MigrateOutOptions::default(),
        );
        drop(std::mem::replace(&mut current, next));
        assert!(
            upper.exists(),
            "hop {hop}: a stopped source removed the disk upper"
        );
        worst = worst.max(report.downtime);
    }
    assert_payloads(&current, &before, "after 30 moves");
    let (fds_after, threads_after) = (
        count_entries("/proc/self/fd"),
        count_entries("/proc/self/task"),
    );
    eprintln!("30 moves: worst downtime {worst:?}; fds {fds} -> {fds_after}; threads {threads} -> {threads_after}");
    assert!(
        fds_after <= fds + 2,
        "descriptors leak: {fds} -> {fds_after}"
    );
    assert!(
        threads_after <= threads + 1,
        "threads leak: {threads} -> {threads_after}"
    );
    assert!(worst <= gate(), "worst downtime {worst:?}");
    current.stop().unwrap();
    drop(current);
    assert!(
        !upper.exists(),
        "the last owner removes the disk upper when its VM stops"
    );
}

/// A command running in the guest when the VM moves ends instead of hanging,
/// and commands work on the destination right away.
#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS"]
fn a_command_running_during_the_move_ends_and_the_destination_takes_new_ones() {
    let source = std::sync::Arc::new(boot(agent_vm_config(256)));
    let running = {
        let source = source.clone();
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let result = source.exec("bash -c 'sleep 4; echo finished'", 20_000);
            (
                result.map(|(code, out, _, _)| (code, out)),
                started.elapsed(),
            )
        })
    };
    std::thread::sleep(Duration::from_millis(500));
    let (moved, _) = migrate(&source, "exec-during", &MigrateOutOptions::default());
    let started = std::time::Instant::now();
    guest_stdout(&moved, "true");
    let first_command = started.elapsed();
    let (result, took) = running.join().unwrap();
    eprintln!("command across the move: {result:?} after {took:?}; first command on the destination after {first_command:?}");
    assert!(took < Duration::from_secs(20), "the command hung");
    assert!(
        first_command < Duration::from_secs(10),
        "the destination took {first_command:?} to run a command"
    );
    moved.stop().unwrap();
}

/// A caller that will not accept a long stop gets a failed migration and a
/// VM still running on the source, never a long blackout.
#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS"]
fn a_move_that_cannot_meet_the_downtime_limit_leaves_the_vm_running() {
    let source = boot(agent_vm_config(256));
    let before = write_payloads(&source);
    guest_stdout(
        &source,
        "bash -c 'setsid bash -c \"while :; do dd if=/dev/zero of=/run/m/churn bs=1M count=48 \
         status=none; done\" >/dev/null 2>&1 < /dev/null & echo $! >> /run/loops; echo started'",
    );
    let path = socket_path("limit");
    let dest_path = path.to_string_lossy().into_owned();
    let destination = std::thread::spawn(move || {
        VmmController::new().migrate_in(&dest_path, Duration::from_secs(30))
    });
    let mut options = MigrateOutOptions {
        max_downtime: Some(Duration::from_micros(1)),
        ..MigrateOutOptions::default()
    };
    // A target nothing can meet, and few rounds: pre-copy cannot converge.
    options.precopy.target_downtime_us = 1;
    options.precopy.max_rounds = 4;
    let error = source
        .migrate_out(&path.to_string_lossy(), &options)
        .expect_err("the limit cannot be met");
    eprintln!("limit: {error}");
    assert!(
        matches!(error, vmm_core::live_migrate::MigrateOutError::Recovered(_)),
        "{error}"
    );
    assert!(error.to_string().contains("did not converge"), "{error}");
    assert!(
        destination.join().unwrap().is_err(),
        "the destination runs nothing"
    );
    assert_eq!(source.status().unwrap().state, VmState::Running);
    assert_loops_alive(&source);
    stop_loops(&source);
    assert_payloads(&source, &before, "after a refused move");
    source.stop().unwrap();
}
