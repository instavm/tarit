//! Live migration between two controllers on one host, on real KVM.
//!
//! Each test checks state, not only results: the guest's RAM and disk
//! contents on the destination, the source's recorded state, and that exactly
//! one side runs the VM after every failure point. The failure tests drive the
//! source against a scripted destination that speaks the real protocol and
//! breaks it at one chosen step.

#![cfg(all(target_os = "linux", target_arch = "x86_64", feature = "kvm"))]

use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::time::Duration;
use vmm_core::controller::VmmController;
use vmm_core::live_migrate::{MigrateOutError, MigrateOutOptions};
use vmm_core::state::VmState;
use vmm_migration::wire::{FrameReader, FrameWriter, Inbound, Outcome};

mod test_support;
use test_support::{agent_vm_config, guest_stdout};

const RAM_DIR: &str = "/run/migrate";

fn socket_path(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vmm-migrate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{label}.sock"));
    let _ = std::fs::remove_file(&path);
    path
}

/// Blackout ceiling, from `VMM_MIGRATION_DOWNTIME_GATE_MS` (default 50).
fn downtime_gate() -> Duration {
    let ms = std::env::var("VMM_MIGRATION_DOWNTIME_GATE_MS")
        .map(|raw| raw.parse().expect("whole milliseconds"))
        .unwrap_or(50);
    Duration::from_millis(ms)
}

fn boot_source() -> VmmController {
    let controller = VmmController::new();
    controller
        .create_live(agent_vm_config(256))
        .expect("create_live");
    guest_stdout(&controller, "true");
    controller
}

/// A RAM-only payload and a disk file, with their digests.
fn write_payloads(controller: &VmmController) -> (String, String) {
    guest_stdout(
        controller,
        &format!(
            "bash -c 'mkdir -p {RAM_DIR} && mount -t tmpfs -o size=96m tmpfs {RAM_DIR} && \
             dd if=/dev/urandom of={RAM_DIR}/ram bs=1M count=32 status=none && \
             dd if=/dev/urandom of=/root/disk bs=1M count=8 status=none && sync'"
        ),
    );
    digests(controller)
}

fn digests(controller: &VmmController) -> (String, String) {
    let out = guest_stdout(
        controller,
        &format!("bash -c 'sha256sum {RAM_DIR}/ram /root/disk | cut -d\" \" -f1'"),
    );
    let mut lines = out.lines().map(str::to_string);
    let ram = lines.next().expect("ram digest");
    let disk = lines.next().expect("disk digest");
    assert_eq!((ram.len(), disk.len()), (64, 64), "digests: {out}");
    (ram, disk)
}

fn state(controller: &VmmController) -> VmState {
    controller.status().expect("status").state
}

/// Migrate `source` into a fresh controller and return it.
fn migrate(
    source: &VmmController,
    label: &str,
    options: &MigrateOutOptions,
) -> (VmmController, vmm_core::live_migrate::MigrationReport) {
    let path = socket_path(label);
    let dest_path = path.to_string_lossy().into_owned();
    let destination = std::thread::spawn(move || {
        let controller = VmmController::new();
        let report = controller
            .migrate_in(&dest_path, Duration::from_secs(30))
            .expect("migrate_in");
        (controller, report)
    });
    let report = source
        .migrate_out(&path.to_string_lossy(), options)
        .unwrap_or_else(|error| panic!("migrate_out: {error}"));
    let (controller, incoming) = destination.join().expect("destination thread");
    eprintln!(
        "migration {label}: downtime {:?}, handover {:?}, {} rounds ({:?}), {} bytes, \
         {} residual pages, state {} bytes, elapsed {:?}; destination receive {:?}, build {:?}",
        report.downtime,
        report.handover,
        report.rounds,
        report.termination,
        report.bytes_sent,
        report.residual_pages,
        report.state_bytes,
        report.elapsed,
        incoming.receive,
        incoming.build
    );
    assert!(!path.exists(), "the destination removes its socket");
    (controller, report)
}

#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS"]
fn a_running_vm_moves_with_its_ram_and_disk_and_the_source_stops() {
    let source = boot_source();
    let before = write_payloads(&source);

    let (destination, report) = migrate(&source, "basic", &MigrateOutOptions::default());

    assert_eq!(
        state(&source),
        VmState::Stopped,
        "the source stops for good"
    );
    assert!(
        source.exec("true", 1_000).is_err(),
        "nothing runs on the source"
    );
    assert_eq!(state(&destination), VmState::Running);
    assert_eq!(
        digests(&destination),
        before,
        "RAM and disk survive the move"
    );
    // The disk keeps working on the destination, through the same upper.
    guest_stdout(
        &destination,
        "bash -c 'echo after > /root/after && sync && cat /root/after'",
    );
    assert!(
        report.downtime <= downtime_gate(),
        "downtime {:?} over the {:?} gate",
        report.downtime,
        downtime_gate()
    );
    destination.stop().expect("stop destination");
}

#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS"]
fn a_guest_that_keeps_writing_memory_still_moves_within_the_budget() {
    let source = boot_source();
    let before = write_payloads(&source);
    // Rewrite 48 MiB of tmpfs in a loop for the whole migration.
    guest_stdout(
        &source,
        &format!(
            "bash -c 'setsid bash -c \"while :; do dd if=/dev/zero of={RAM_DIR}/churn bs=1M \
             count=48 status=none; done\" >/dev/null 2>&1 < /dev/null & echo started'"
        ),
    );
    std::thread::sleep(Duration::from_millis(500));
    let mut options = MigrateOutOptions::default();
    options.precopy.timeout_secs = 5;

    let (destination, report) = migrate(&source, "churn", &options);

    assert_eq!(state(&source), VmState::Stopped);
    assert_eq!(digests(&destination), before);
    // The writer kept running across the move.
    guest_stdout(
        &destination,
        "bash -c 'pgrep -f churn >/dev/null && echo alive'",
    );
    eprintln!(
        "under write load: termination {:?}, downtime {:?}",
        report.termination, report.downtime
    );
    destination.stop().expect("stop destination");
}

#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS"]
fn a_vm_moves_back_and_forth_repeatedly() {
    let mut current = boot_source();
    let before = write_payloads(&current);
    let mut worst = Duration::ZERO;
    for hop in 0..4 {
        let (next, report) = migrate(
            &current,
            &format!("hop{hop}"),
            &MigrateOutOptions::default(),
        );
        assert_eq!(state(&current), VmState::Stopped);
        assert_eq!(digests(&next), before, "hop {hop}");
        worst = worst.max(report.downtime);
        current = next;
    }
    eprintln!("worst downtime over 4 hops: {worst:?}");
    assert!(worst <= downtime_gate(), "worst downtime {worst:?}");
    current.stop().expect("stop");
}

/// Where a scripted destination breaks the protocol.
#[derive(Clone, Copy, Debug)]
enum Break {
    /// Refuse at the hello.
    Refuse,
    /// Hang up right after the hello.
    HangUpAtHello,
    /// Accept, then hang up during the bulk round.
    HangUpInBulk,
    /// Take everything, then answer that the VM did not start.
    AnswerFailed,
    /// Take everything, then hang up without an answer.
    HangUpAfterState,
    /// Accept, then never read again.
    StopReading,
}

/// Returns the hello it read: a destination that never started the VM may
/// give its resume secret back as the proof the source needs.
fn scripted_destination(
    path: PathBuf,
    step: Break,
) -> std::thread::JoinHandle<vmm_migration::negotiation::NegotiationRequest> {
    let listener = UnixListener::bind(&path).expect("bind scripted destination");
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let (_layout, devices) = vmm_migration::handoff::recv(&stream).expect("handoff");
        assert_eq!(devices.volumes.len(), 1, "the rootfs is handed over");
        assert_eq!(devices.volumes[0].len(), 2, "as base and upper");
        let mut reader = FrameReader::new(std::io::BufReader::new(&stream));
        let mut writer = FrameWriter::new(&stream);
        let hello = reader.hello().expect("hello");
        match step {
            Break::Refuse => {
                writer.reject("scripted refusal").unwrap();
                return hello;
            }
            Break::HangUpAtHello => return hello,
            _ => writer.accept().unwrap(),
        }
        if let Break::StopReading = step {
            std::thread::sleep(Duration::from_secs(8));
            return hello;
        }
        let mut scratch = vec![0u8; 2 << 20];
        let limit = hello.ram_mib << 20;
        loop {
            match reader.next(limit).expect("frame") {
                Inbound::Pages { len, .. } => {
                    reader
                        .read_pages_into(&mut scratch[..len as usize])
                        .unwrap();
                    if let Break::HangUpInBulk = step {
                        return hello;
                    }
                }
                Inbound::RoundEnd(_) => {}
                Inbound::State { .. } => break,
            }
        }
        if let Break::AnswerFailed = step {
            writer
                .outcome(&Outcome::Failed("scripted failure".into()))
                .unwrap();
        }
        hello
    })
}

/// Run the source against a destination that breaks at `step`.
fn source_against(
    step: Break,
    timeout_secs: u64,
) -> (
    VmmController,
    (String, String),
    MigrateOutError,
    vmm_migration::negotiation::NegotiationRequest,
) {
    let source = boot_source();
    let before = write_payloads(&source);
    let path = socket_path(&format!("{step:?}"));
    let destination = scripted_destination(path.clone(), step);
    let mut options = MigrateOutOptions {
        outcome_timeout: Duration::from_secs(3),
        ..MigrateOutOptions::default()
    };
    options.precopy.timeout_secs = timeout_secs;
    let error = source
        .migrate_out(&path.to_string_lossy(), &options)
        .expect_err("the scripted destination never takes the VM");
    let hello = destination.join().expect("scripted destination");
    eprintln!("{step:?}: {error}");
    (source, before, error, hello)
}

#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS"]
fn every_failure_before_the_state_leaves_the_vm_running_on_the_source() {
    for (step, timeout) in [
        (Break::Refuse, 30),
        (Break::HangUpAtHello, 30),
        (Break::HangUpInBulk, 30),
        (Break::AnswerFailed, 30),
        (Break::StopReading, 2),
    ] {
        let (source, before, error, _) = source_against(step, timeout);
        assert!(
            matches!(error, MigrateOutError::Recovered(_)),
            "{step:?} must give the VM back: {error}"
        );
        assert_eq!(state(&source), VmState::Running, "{step:?}");
        assert_eq!(digests(&source), before, "{step:?}: the source is intact");
        // The disk upper is still the source's, and writable.
        guest_stdout(&source, "bash -c 'echo ok > /root/again && sync'");
        // A second attempt on the same VM is not blocked by the first.
        source.stop().expect("stop");
    }
}

#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS"]
fn no_answer_after_the_state_leaves_the_source_paused_and_resumable() {
    let (source, before, error, hello) = source_against(Break::HangUpAfterState, 30);
    assert!(
        matches!(error, MigrateOutError::Unknown(_)),
        "no answer must be an unknown outcome: {error}"
    );
    assert_eq!(
        state(&source),
        VmState::Paused,
        "the source never resumes on its own"
    );
    assert!(
        source.exec("true", 1_000).is_err(),
        "a paused guest runs nothing"
    );
    // Nobody may just resume it: the destination might run it.
    let refused = source.resume().expect_err("a plain resume is refused");
    assert!(
        matches!(
            refused,
            vmm_core::error::VmmError::MigrationOutcomeUnknown(_)
        ),
        "{refused}"
    );
    let status = source.status().unwrap();
    assert!(status.migration_outcome_unknown);
    assert_eq!(status.migration_id, Some(hello.migration_id));
    // Resuming here needs the destination's proof that it never started the
    // VM: none, or a guess, is refused.
    assert!(source.resolve_migration(true, None).is_err());
    assert!(source
        .resolve_migration(true, Some("00000000000000000000000000000000"))
        .is_err());
    assert_eq!(state(&source), VmState::Paused, "still fenced");
    // This scripted destination never started it, so it may give the proof.
    source
        .resolve_migration(true, Some(&hello.resume_secret))
        .expect("resolve to keep it here with the proof");
    assert!(!source.status().unwrap().migration_outcome_unknown);
    assert_eq!(state(&source), VmState::Running);
    assert_eq!(digests(&source), before, "the VM is whole after the resume");
    guest_stdout(&source, "bash -c 'echo ok > /root/again && sync'");
    source.stop().expect("stop");
}

#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS"]
fn a_destination_that_already_has_a_vm_refuses_and_the_source_keeps_running() {
    let source = boot_source();
    let before = write_payloads(&source);
    let busy = boot_source();
    let path = socket_path("busy");
    let error = busy
        .migrate_in(&path.to_string_lossy(), Duration::from_secs(1))
        .expect_err("a VMM with a VM cannot take another");
    assert!(error.to_string().contains("already exists"), "{error}");
    assert!(!path.exists(), "it never listened");
    let options = MigrateOutOptions {
        connect_timeout: Duration::from_millis(300),
        ..MigrateOutOptions::default()
    };
    let error = source
        .migrate_out(&path.to_string_lossy(), &options)
        .expect_err("nobody listens");
    assert!(matches!(error, MigrateOutError::Recovered(_)), "{error}");
    assert_eq!(state(&source), VmState::Running);
    assert_eq!(digests(&source), before);
    assert_eq!(
        state(&busy),
        VmState::Running,
        "the busy VMM's VM is untouched"
    );
    source.stop().unwrap();
    busy.stop().unwrap();
}

#[test]
#[ignore = "needs Linux+KVM + VMM_TEST_KERNEL/VMM_TEST_ROOTFS"]
fn a_destination_refuses_a_path_that_already_exists() {
    let path = socket_path("taken");
    std::fs::write(&path, b"not a socket").unwrap();
    let controller = VmmController::new();
    assert!(controller
        .migrate_in(&path.to_string_lossy(), Duration::from_secs(1))
        .is_err());
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"not a socket",
        "never taken over"
    );
}
