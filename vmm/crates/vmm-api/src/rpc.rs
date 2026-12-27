//! RPC dispatch over a Unix Domain Socket (1:1 model — no VM ids).
//!
//! The control socket is hardened before the accept loop starts: a socket
//! parent directory created by this process is mode `0700`, the socket node is
//! mode `0600`, and Linux clients must authenticate as root or the server's
//! own effective UID via peer credentials.

use crate::types::{ApiRequest, ApiResponse};
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use vmm_core::controller::VmmController;
use vmm_jailer::seccomp::SeccompProfile;

/// Maximum accepted length-prefixed JSON frame size.
///
/// This is the single control-plane cap defined once in `tarit-proto`
/// (`MAX_API_FRAME_LEN`, 16 MiB). The VMM server, the orchestrator client, and
/// the integration docs all use it so the wire contract cannot drift.
pub const MAX_FRAME_BYTES: usize = tarit_proto::MAX_API_FRAME_LEN;
const SOCKET_DIR_MODE: u32 = 0o700;
const SOCKET_FILE_MODE: u32 = 0o600;
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// A framed request: 4-byte big-endian length + JSON body.
pub fn read_frame(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    read_frame_with_timeout(stream, CONTROL_IO_TIMEOUT)
}

/// Read a response frame with no absolute deadline. Client-side only: exec,
/// snapshot, restore, and resume legitimately outlive the control-plane I/O
/// timeout, so the CLI blocks until its own VMM answers. The frame size cap
/// still applies.
pub fn read_frame_unbounded(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    match stream.set_read_timeout(None) {
        // macOS rejects socket options once the peer has closed its end, which
        // a VMM does right after writing a fast reply. The reply is still
        // buffered, and the reads below return it or report EOF.
        Err(error) if cfg!(target_os = "macos") && error.raw_os_error() == Some(libc::EINVAL) => {}
        result => result?,
    }
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = validated_frame_len(len_buf)?;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    Ok(body)
}

/// Read a size-limited frame before the given deadline.
pub fn read_frame_with_timeout(
    stream: &mut UnixStream,
    timeout: Duration,
) -> std::io::Result<Vec<u8>> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "timeout overflow"))?;
    let mut len_buf = [0u8; 4];
    read_exact_before(stream, &mut len_buf, deadline)?;
    let len = validated_frame_len(len_buf)?;
    let mut body = vec![0u8; len];
    read_exact_before(stream, &mut body, deadline)?;
    Ok(body)
}

fn validated_frame_len(len_buf: [u8; 4]) -> std::io::Result<usize> {
    let declared_len = u32::from_be_bytes(len_buf);
    let len = usize::try_from(declared_len).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame length does not fit usize",
        )
    })?;
    if len > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    Ok(len)
}

/// Write a framed JSON body.
pub fn write_frame(stream: &mut UnixStream, body: &[u8]) -> std::io::Result<()> {
    write_frame_with_timeout(stream, body, CONTROL_IO_TIMEOUT)
}

fn write_frame_with_timeout(
    stream: &mut UnixStream,
    body: &[u8],
    timeout: Duration,
) -> std::io::Result<()> {
    if body.len() > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "frame too large",
        ));
    }
    let len = u32::try_from(body.len()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "frame length does not fit u32",
        )
    })?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "timeout overflow"))?;
    write_all_before(stream, &len.to_be_bytes(), deadline)?;
    write_all_before(stream, body, deadline)?;
    Ok(())
}

fn read_exact_before(
    stream: &mut UnixStream,
    mut buf: &mut [u8],
    deadline: Instant,
) -> std::io::Result<()> {
    while !buf.is_empty() {
        let remaining = remaining_before(deadline, "read frame deadline exceeded")?;
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(buf) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "peer closed during frame",
                ))
            }
            Ok(read) => buf = &mut buf[read..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_all_before(
    stream: &mut UnixStream,
    mut buf: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    while !buf.is_empty() {
        let remaining = remaining_before(deadline, "write frame deadline exceeded")?;
        stream.set_write_timeout(Some(remaining))?;
        match stream.write(buf) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "peer stopped accepting frame",
                ))
            }
            Ok(written) => buf = &buf[written..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn remaining_before(deadline: Instant, message: &'static str) -> std::io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err(std::io::Error::new(std::io::ErrorKind::TimedOut, message))
    } else {
        Ok(remaining)
    }
}

fn clear_control_timeouts(stream: &UnixStream) -> std::io::Result<()> {
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)
}

/// Report a controller error, marking the ones that left the VM unchanged
/// so the orchestrator can ask its caller to retry instead of failing hard.
fn error_response(error: vmm_core::error::VmmError) -> ApiResponse {
    if error.is_retryable() {
        ApiResponse::retryable_err(error)
    } else {
        use tarit_proto::api::ApiErrorCode;
        use vmm_core::error::VmmError;
        let code = match &error {
            VmmError::ReflinkRequired(_) => Some(ApiErrorCode::ReflinkRequired),
            VmmError::MigrationInProgress(_) => Some(ApiErrorCode::MigrationInProgress),
            VmmError::MigrationRanHere(_) => Some(ApiErrorCode::MigratedVmRanHere),
            VmmError::MigrationOutcomeUnknown(_) => Some(ApiErrorCode::MigrationOutcomeUnknown),
            _ => None,
        };
        ApiResponse::Err {
            code,
            msg: error.to_string(),
        }
    }
}

/// Dispatch a single `ApiRequest` using the VMM controller.
pub fn dispatch(req: ApiRequest, controller: &VmmController) -> ApiResponse {
    match req {
        ApiRequest::Create(spec) => match controller.create_live(spec.config) {
            Ok(()) => ApiResponse::Ok,
            Err(e) => error_response(e),
        },
        ApiRequest::Pause => match controller.pause() {
            Ok(()) => ApiResponse::Ok,
            Err(e) => error_response(e),
        },
        ApiRequest::Suspend => match controller.suspend() {
            Ok(()) => ApiResponse::Ok,
            Err(e) => error_response(e),
        },
        ApiRequest::Resume => match controller.resume() {
            Ok(()) => ApiResponse::Ok,
            Err(e) => error_response(e),
        },
        ApiRequest::Snapshot {
            diff,
            live,
            capture_disks,
            base,
            resume,
        } => {
            let result = if live && diff {
                Err(vmm_core::error::VmmError::Snapshot(
                    "live diff snapshots are not supported".into(),
                ))
            } else if live {
                #[cfg(all(feature = "boot", target_arch = "x86_64", target_os = "linux"))]
                {
                    controller
                        .live_snapshot(vmm_core::LiveSnapshotConfig::default())
                        .map(|result| {
                            let termination = live_termination(result.termination);
                            let live_stats = tarit_proto::LiveSnapshotStats {
                                rounds: result.rounds,
                                pages_copied: result.pages_copied,
                                final_dirty_pages: result.final_dirty_pages,
                                elapsed_us: result
                                    .elapsed
                                    .as_micros()
                                    .try_into()
                                    .unwrap_or(u64::MAX),
                                downtime_us: result
                                    .downtime
                                    .as_micros()
                                    .try_into()
                                    .unwrap_or(u64::MAX),
                                termination,
                            };
                            (
                                result.snapshot_path,
                                result.overlay_path,
                                Vec::new(),
                                result.integrity_path,
                                Some(live_stats),
                            )
                        })
                }
                #[cfg(not(all(feature = "boot", target_arch = "x86_64", target_os = "linux")))]
                {
                    Err(vmm_core::error::VmmError::Snapshot(
                        "live snapshots require the Linux x86_64 boot feature".into(),
                    ))
                }
            } else {
                controller
                    .snapshot_with_options(diff, capture_disks, base.as_deref(), resume)
                    .map(|(path, volume_paths)| (path, None, volume_paths, None, None))
            };
            match result {
                Ok((path, overlay_path, volume_paths, integrity_path, live_stats)) => {
                    ApiResponse::Snapshot {
                        path,
                        overlay_path,
                        volume_paths,
                        integrity_path,
                        live_stats,
                    }
                }
                Err(e) => error_response(e),
            }
        }
        ApiRequest::ReleaseScratch { path, identity } => {
            match controller.release_scratch(&path, identity) {
                Ok(()) => ApiResponse::Ok,
                Err(e) => error_response(e),
            }
        }
        ApiRequest::Restore {
            repair,
            target_memory_mib,
            snapshot_path,
            memory_integrity,
            overlay,
            net,
            volumes,
            memory_policy,
        } => match controller.restore_with_repair_policy(
            &snapshot_path,
            overlay,
            net,
            volumes,
            memory_policy,
            memory_integrity,
            target_memory_mib,
            repair,
        ) {
            Ok(clone_id) => match repair {
                Some(policy) => ApiResponse::CloneRepaired { policy, clone_id },
                None => ApiResponse::Restored,
            },
            Err(e) => error_response(e),
        },
        ApiRequest::MigrateOut {
            socket,
            target_downtime_us,
            max_rounds,
            timeout_secs,
            max_downtime_us,
        } => migrate_out(
            controller,
            &socket,
            target_downtime_us,
            max_rounds,
            timeout_secs,
            max_downtime_us,
        ),
        ApiRequest::MigrateIn {
            socket,
            accept_timeout_ms,
        } => migrate_in(controller, &socket, accept_timeout_ms),
        ApiRequest::ResolveMigration { keep_here, proof } => {
            resolve_migration(controller, keep_here, proof.as_deref())
        }
        ApiRequest::FenceMigration { migration_id } => {
            match controller.fence_migration(migration_id) {
                Ok(proof) => ApiResponse::MigrationFenced { proof },
                Err(error) => error_response(error),
            }
        }
        ApiRequest::RepairGuestNetwork { network } => {
            match controller.repair_guest_network(network) {
                Ok(()) => ApiResponse::GuestNetworkRepaired,
                Err(e) => error_response(e),
            }
        }
        ApiRequest::Stop => match controller.stop() {
            Ok(()) => ApiResponse::Ok,
            Err(e) => error_response(e),
        },
        ApiRequest::Exec {
            command,
            timeout_ms,
        } => match controller.exec(&command, timeout_ms) {
            Ok((exit_code, stdout, stderr, duration_ms)) => ApiResponse::Exec {
                exit_code,
                stdout,
                stderr,
                duration_ms,
            },
            Err(e) => error_response(e),
        },
        ApiRequest::AttachPty { .. } => ApiResponse::Err {
            msg: "AttachPty is a streaming request".into(),
            code: None,
        },
        ApiRequest::AttachAgent => ApiResponse::Err {
            msg: "AttachAgent is a streaming request".into(),
            code: None,
        },
        ApiRequest::UpdateEgress {
            allowlist,
            allow_existing,
        } => {
            use vmm_net::egress::EgressPolicy;
            use vmm_net::live_egress::{compile_egress_update, EgressUpdate};

            let rules = match parse_egress_allowlist(&allowlist) {
                Ok(rules) => rules,
                Err(msg) => return ApiResponse::Err { msg, code: None },
            };

            let update = EgressUpdate {
                vm_id: String::new(),
                policy: EgressPolicy { rules },
                allow_existing,
            };
            // Compile-only clients use the rule count. An enforcement request
            // must report an error if the VMM cannot apply it.
            let enforce = std::env::var("VMM_EGRESS_ENFORCE").as_deref() == Ok("1");
            if enforce {
                // The jailed VMM has dropped CAP_NET_ADMIN. taritd applies
                // policy on the host; attempting to spawn nft here is fatal.
                ApiResponse::Err {
                    msg: "apply egress through the orchestrator; the jailed VMM cannot run nft"
                        .into(),
                    code: None,
                }
            } else {
                let result = compile_egress_update(&update);
                log::warn!(
                    "egress: validated {} rules but did NOT enforce them: this VMM is not \
                     confined to a per-VM network namespace (serve --jail --netns), so the \
                     guest's traffic is unrestricted unless the caller enforces the policy",
                    result.rules_applied
                );
                ApiResponse::EgressUpdated {
                    rules_applied: result.rules_applied,
                    enforced: false,
                }
            }
        }
        ApiRequest::SetBalloon { target_mib } => {
            match controller.set_balloon_target_mib(target_mib) {
                Ok((target_pages, actual_pages)) => balloon_response(target_pages, actual_pages),
                Err(error) => ApiResponse::Err {
                    code: None,
                    msg: error.to_string(),
                },
            }
        }
        ApiRequest::Balloon => match controller.balloon_state() {
            Ok((target_pages, actual_pages)) => balloon_response(target_pages, actual_pages),
            Err(error) => ApiResponse::Err {
                code: None,
                msg: error.to_string(),
            },
        },
        ApiRequest::MemoryHotplugStatus => match controller.memory_hotplug_status() {
            Ok(status) => ApiResponse::MemoryHotplug(status),
            Err(error) => ApiResponse::Err {
                code: None,
                msg: error.to_string(),
            },
        },
        ApiRequest::SetMemoryHotplug {
            requested_size_mib,
            wait_timeout_ms,
        } => match controller.set_memory_hotplug(requested_size_mib, wait_timeout_ms) {
            Ok(status) => ApiResponse::MemoryHotplug(status),
            Err(error) => ApiResponse::Err {
                code: None,
                msg: error.to_string(),
            },
        },
        ApiRequest::Status => match controller.status() {
            Ok(status) => ApiResponse::Status(status),
            Err(e) => error_response(e),
        },
    }
}

#[cfg(all(feature = "boot", target_arch = "x86_64", target_os = "linux"))]
fn micros(duration: Duration) -> u64 {
    duration.as_micros().try_into().unwrap_or(u64::MAX)
}

#[cfg(all(feature = "boot", target_arch = "x86_64", target_os = "linux"))]
fn migrate_out(
    controller: &VmmController,
    socket: &str,
    target_downtime_us: Option<u64>,
    max_rounds: Option<u32>,
    timeout_secs: Option<u64>,
    max_downtime_us: Option<u64>,
) -> ApiResponse {
    use vmm_core::live_migrate::{MigrateOutError, MigrateOutOptions};
    let mut options = MigrateOutOptions::default();
    if let Some(limit) = max_downtime_us {
        options.max_downtime = Some(Duration::from_micros(limit));
    }
    if let Some(target) = target_downtime_us {
        options.precopy.target_downtime_us = target;
    }
    if let Some(rounds) = max_rounds {
        options.precopy.max_rounds = rounds;
    }
    if let Some(secs) = timeout_secs {
        options.precopy.timeout_secs = secs;
    }
    match controller.migrate_out(socket, &options) {
        Ok(report) => ApiResponse::MigratedOut {
            stats: tarit_proto::MigrationStats {
                rounds: report.rounds,
                termination: live_termination(report.termination),
                bytes_sent: report.bytes_sent,
                residual_pages: report.residual_pages,
                state_bytes: report.state_bytes,
                downtime_us: micros(report.downtime),
                handover_us: micros(report.handover),
                elapsed_us: micros(report.elapsed),
                throttle_percent: report.throttle_percent,
            },
        },
        Err(MigrateOutError::Recovered(error)) => error_response(error),
        Err(error @ MigrateOutError::Unknown(_)) => ApiResponse::Err {
            msg: error.to_string(),
            code: Some(tarit_proto::api::ApiErrorCode::MigrationOutcomeUnknown),
        },
    }
}

#[cfg(all(feature = "boot", target_arch = "x86_64", target_os = "linux"))]
fn migrate_in(
    controller: &VmmController,
    socket: &str,
    accept_timeout_ms: Option<u64>,
) -> ApiResponse {
    let timeout = Duration::from_millis(accept_timeout_ms.unwrap_or(30_000));
    match controller.migrate_in(socket, timeout) {
        Ok(report) => ApiResponse::MigratedIn {
            stats: tarit_proto::MigrationInStats {
                rounds: report.rounds,
                bytes_received: report.bytes_received,
                receive_us: micros(report.receive),
                build_us: micros(report.build),
            },
        },
        Err(error) => error_response(error),
    }
}

#[cfg(all(feature = "boot", target_arch = "x86_64", target_os = "linux"))]
fn resolve_migration(
    controller: &VmmController,
    keep_here: bool,
    proof: Option<&str>,
) -> ApiResponse {
    match controller.resolve_migration(keep_here, proof) {
        Ok(()) => ApiResponse::Ok,
        Err(error) => error_response(error),
    }
}

#[cfg(not(all(feature = "boot", target_arch = "x86_64", target_os = "linux")))]
fn resolve_migration(
    _controller: &VmmController,
    _keep_here: bool,
    _proof: Option<&str>,
) -> ApiResponse {
    ApiResponse::Err {
        msg: "live migration requires the Linux x86_64 boot feature".into(),
        code: None,
    }
}

#[cfg(not(all(feature = "boot", target_arch = "x86_64", target_os = "linux")))]
fn migrate_out(
    _controller: &VmmController,
    _socket: &str,
    _target_downtime_us: Option<u64>,
    _max_rounds: Option<u32>,
    _timeout_secs: Option<u64>,
    _max_downtime_us: Option<u64>,
) -> ApiResponse {
    ApiResponse::Err {
        msg: "live migration requires the Linux x86_64 boot feature".into(),
        code: None,
    }
}

#[cfg(not(all(feature = "boot", target_arch = "x86_64", target_os = "linux")))]
fn migrate_in(
    _controller: &VmmController,
    _socket: &str,
    _accept_timeout_ms: Option<u64>,
) -> ApiResponse {
    ApiResponse::Err {
        msg: "live migration requires the Linux x86_64 boot feature".into(),
        code: None,
    }
}

#[cfg(all(feature = "boot", target_arch = "x86_64", target_os = "linux"))]
fn live_termination(
    termination: vmm_core::LiveSnapshotTermination,
) -> tarit_proto::LiveSnapshotTermination {
    match termination {
        vmm_core::LiveSnapshotTermination::Converged => {
            tarit_proto::LiveSnapshotTermination::Converged
        }
        vmm_core::LiveSnapshotTermination::Diverging => {
            tarit_proto::LiveSnapshotTermination::Diverging
        }
        vmm_core::LiveSnapshotTermination::Timeout => tarit_proto::LiveSnapshotTermination::Timeout,
        vmm_core::LiveSnapshotTermination::MaxRounds => {
            tarit_proto::LiveSnapshotTermination::MaxRounds
        }
    }
}

fn balloon_response(target_pages: u32, actual_pages: u32) -> ApiResponse {
    const PAGES_PER_MIB: u64 = 1024 * 1024 / 4096;
    ApiResponse::Balloon {
        target_mib: u64::from(target_pages) / PAGES_PER_MIB,
        actual_mib: u64::from(actual_pages) / PAGES_PER_MIB,
        target_pages,
        actual_pages,
    }
}

/// Run the API server on `socket_path`. Blocks the calling thread.
pub fn serve(socket_path: &str) -> std::io::Result<()> {
    let controller = VmmController::new();
    serve_with_controller(socket_path, controller)
}

/// Run the API server with a pre-existing controller.
pub fn serve_with_controller(socket_path: &str, controller: VmmController) -> std::io::Result<()> {
    serve_shared(socket_path, std::sync::Arc::new(controller), None)
}

/// Run the API server for a VM restored while `waiter` was already watching
/// for shutdown signals.
pub fn serve_restored(
    socket_path: &str,
    controller: std::sync::Arc<VmmController>,
    waiter: ShutdownWaiter,
) -> std::io::Result<()> {
    serve_shared(socket_path, controller, Some(waiter))
}

fn serve_shared(
    socket_path: &str,
    controller: std::sync::Arc<VmmController>,
    waiter: Option<ShutdownWaiter>,
) -> std::io::Result<()> {
    remove_stale_socket(socket_path)?;
    ensure_socket_parent(socket_path)?;
    if let Some(waiter) = &waiter {
        // From here on a signal stops the VM and unlinks the socket.
        waiter.serving.store(true, Ordering::Release);
    }
    let listener = UnixListener::bind(socket_path)?;
    harden_socket_permissions(socket_path)?;
    // Handle SIGTERM/SIGINT: on shutdown, stop the VM cleanly (vCPU threads,
    // net loops, fds) and unlink the socket, so the orchestrator never leaves
    // an orphaned guest or a stale socket behind.
    if waiter.is_none() {
        install_shutdown_handler(controller.clone(), socket_path.to_string())?;
    }
    // Keep mutations ordered, with at most one complete frame waiting in memory.
    // Guest exec can block this worker for the full guest command timeout.
    let (control_tx, control_rx) = std::sync::mpsc::sync_channel(1);
    let control_controller = controller.clone();
    std::thread::Builder::new()
        .name("api-control".into())
        .spawn(move || {
            SeccompProfile::coordinator().install_or_exit();
            for (stream, request) in control_rx {
                serve_request(stream, request, &control_controller);
            }
        })?;
    log::info!("api listening on {socket_path}");
    SeccompProfile::rpc()
        .install()
        .map_err(std::io::Error::other)?;
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(e) => {
                log::warn!("accept: {e}");
                continue;
            }
        };
        if let Err(e) = authorize_peer(&stream) {
            log::warn!("rejecting unauthorized api peer: {e}");
            continue;
        }
        let req_body = match read_frame(&mut stream) {
            Ok(b) => b,
            Err(e) => {
                log::warn!("read_frame: {e}");
                continue;
            }
        };
        let req: ApiRequest = match serde_json::from_slice(&req_body) {
            Ok(r) => r,
            Err(e) => {
                let resp = ApiResponse::Err {
                    msg: format!("bad request: {e}"),
                    code: None,
                };
                let _ = write_frame(&mut stream, &encode_response(&resp));
                continue;
            }
        };
        if let ApiRequest::AttachPty { cols, rows, shell } = req {
            // PTY sessions are intentionally long-lived. The absolute framing
            // deadline protects only their initial authenticated request.
            if let Err(e) = clear_control_timeouts(&stream) {
                log::warn!("clear AttachPty control timeout: {e}");
                continue;
            }
            let controller = controller.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("api-attach-pty".into())
                .spawn(move || {
                    SeccompProfile::pty().install_or_exit();
                    serve_attach_pty(stream, controller, cols, rows, shell)
                })
            {
                log::warn!("attach_pty thread spawn: {e}");
            }
            continue;
        }
        if matches!(req, ApiRequest::AttachAgent) {
            // A session lasts as long as its command or transfer. The
            // absolute framing deadline covers only the request above.
            if let Err(e) = clear_control_timeouts(&stream) {
                log::warn!("clear AttachAgent control timeout: {e}");
                continue;
            }
            let controller = controller.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("api-attach-agent".into())
                .spawn(move || {
                    SeccompProfile::pty().install_or_exit();
                    serve_attach_agent(stream, controller)
                })
            {
                log::warn!("attach_agent thread spawn: {e}");
            }
            continue;
        }
        // A fence must answer while the control worker is busy receiving
        // the very migration it fences.
        if matches!(req, ApiRequest::Status | ApiRequest::FenceMigration { .. }) {
            serve_request(stream, req, &controller);
            continue;
        }
        match control_tx.try_send((stream, req)) {
            Ok(()) => {}
            Err(std::sync::mpsc::TrySendError::Full((mut stream, _))) => {
                let response = ApiResponse::Err {
                    msg: "VMM control queue is full".into(),
                    code: None,
                };
                write_frame(&mut stream, &encode_response(&response)).unwrap_or_else(|error| {
                    log::warn!("write busy response: {error}");
                });
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                return Err(std::io::Error::other("VMM control worker stopped"));
            }
        }
    }
    Ok(())
}

fn serve_request(mut stream: UnixStream, req: ApiRequest, controller: &VmmController) {
    // Isolate handler panics: a panic in dispatch must not crash the whole
    // `vmm serve` process (which would orphan the VM before the orchestrator
    // can stop it cleanly). Catch it and return a framed error instead.
    let resp = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dispatch(req, controller)))
        .unwrap_or_else(|payload| {
            let msg = payload
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".to_string());
            log::error!("request handler panicked: {msg}");
            ApiResponse::Err {
                msg: format!("internal error: {msg}"),
                code: None,
            }
        });
    if let Err(e) = write_frame(&mut stream, &encode_response_for_frame(&resp)) {
        log::warn!("write_frame: {e}");
    }
}

fn serve_attach_pty(
    stream: UnixStream,
    controller: std::sync::Arc<VmmController>,
    cols: u16,
    rows: u16,
    shell: Option<String>,
) {
    let mut error_stream = stream.try_clone().ok();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        controller.attach_pty(stream, cols, rows, shell)
    }))
    .unwrap_or_else(|payload| {
        let msg = payload
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "unknown panic".to_string());
        log::error!("attach_pty handler panicked: {msg}");
        Err(vmm_core::error::VmmError::Device(format!(
            "internal error: {msg}"
        )))
    });

    if let Err(e) = result {
        if let Some(stream) = error_stream.as_mut() {
            let _ = vmm_core::pty_stream::write_error_frame(stream, &format!("{e}"));
            let _ = stream.flush();
        }
    }
}

fn serve_attach_agent(stream: UnixStream, controller: std::sync::Arc<VmmController>) {
    let mut error_stream = stream.try_clone().ok();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        controller.attach_agent(stream)
    }))
    .unwrap_or_else(|payload| {
        let msg = payload
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "unknown panic".to_string());
        log::error!("attach_agent handler panicked: {msg}");
        Err(vmm_core::error::VmmError::Device(format!(
            "internal error: {msg}"
        )))
    });

    if let Err(e) = result {
        if let Some(stream) = error_stream.as_mut() {
            use tarit_proto::agent::{
                write_session_frame, SessionError, ERRNO_VM_NOT_RUNNING, FRAME_ERROR,
            };
            let errno = match &e {
                vmm_core::error::VmmError::NotRunning(_) => ERRNO_VM_NOT_RUNNING,
                _ => 0,
            };
            let payload = SessionError::encode(errno, &e.to_string());
            let _ = write_session_frame(stream, FRAME_ERROR, &payload);
            let _ = stream.flush();
        }
    }
}

fn parse_egress_allowlist(
    allowlist: &[String],
) -> Result<Vec<vmm_net::egress::EgressRule>, String> {
    allowlist
        .iter()
        .map(|rule| parse_egress_rule(rule))
        .collect()
}

fn parse_egress_rule(rule: &str) -> Result<vmm_net::egress::EgressRule, String> {
    use vmm_net::egress::{EgressRule, Proto};

    if rule.is_empty() {
        return Err("bad egress allowlist rule \"\": empty rule".into());
    }

    let (cidr, port_proto) = match rule.split_once(':') {
        Some((cidr, rest)) => {
            if cidr.is_empty() {
                return Err(format!("bad egress allowlist rule {rule:?}: missing CIDR"));
            }
            (cidr, Some(rest))
        }
        None => (rule, None),
    };

    if cidr.is_empty() {
        return Err(format!("bad egress allowlist rule {rule:?}: missing CIDR"));
    }

    let Some(port_proto) = port_proto else {
        return Ok(EgressRule {
            cidr: cidr.into(),
            port: 0,
            proto: Proto::Any,
        });
    };

    let (port, proto) = if let Some((port, proto)) = port_proto.split_once('/') {
        let proto = match proto {
            "tcp" => Proto::Tcp,
            "udp" => Proto::Udp,
            _ => {
                return Err(format!(
                    "bad egress allowlist rule {rule:?}: unknown proto {proto:?}"
                ))
            }
        };
        (parse_egress_port(rule, port)?, proto)
    } else {
        (parse_egress_port(rule, port_proto)?, Proto::Tcp)
    };

    Ok(EgressRule {
        cidr: cidr.into(),
        port,
        proto,
    })
}

fn parse_egress_port(rule: &str, port: &str) -> Result<u16, String> {
    if port.is_empty() {
        return Err(format!("bad egress allowlist rule {rule:?}: missing port"));
    }
    port.parse::<u16>()
        .map_err(|e| format!("bad egress allowlist rule {rule:?}: invalid port {port:?}: {e}"))
}

fn remove_stale_socket(socket_path: &str) -> std::io::Result<()> {
    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(socket_path),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("refusing to remove non-socket path {socket_path}"),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn ensure_socket_parent(socket_path: &str) -> std::io::Result<()> {
    let Some(parent) = Path::new(socket_path)
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(());
    };

    match std::fs::metadata(parent) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("socket parent is not a directory: {}", parent.display()),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(parent)?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(SOCKET_DIR_MODE))
        }
        Err(e) => Err(e),
    }
}

fn harden_socket_permissions(socket_path: &str) -> std::io::Result<()> {
    std::fs::set_permissions(
        socket_path,
        std::fs::Permissions::from_mode(SOCKET_FILE_MODE),
    )
}

#[cfg(target_os = "linux")]
fn authorize_peer(stream: &UnixStream) -> std::io::Result<()> {
    let peer = peer_credentials(stream)?;
    // SAFETY: `geteuid` has no preconditions and only returns the effective UID
    // of the current process.
    let server_uid = unsafe { libc::geteuid() };
    if peer_uid_is_authorized(peer.uid, server_uid) {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "peer uid {} is not authorized for server euid {}",
                peer.uid, server_uid
            ),
        ))
    }
}

#[cfg(not(target_os = "linux"))]
fn authorize_peer(_stream: &UnixStream) -> std::io::Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn peer_uid_is_authorized(peer_uid: libc::uid_t, server_uid: libc::uid_t) -> bool {
    peer_uid == server_uid || peer_uid == 0
}

#[cfg(target_os = "linux")]
fn peer_credentials(stream: &UnixStream) -> std::io::Result<libc::ucred> {
    // SAFETY: `ucred` is plain old data and is immediately initialized by
    // `getsockopt` before any fields are read.
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `stream.as_raw_fd()` is a valid connected Unix socket fd while
    // `stream` is borrowed, `credentials` and `len` are valid writable output
    // pointers, and their sizes match the `SO_PEERCRED` contract.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if len != std::mem::size_of::<libc::ucred>() as libc::socklen_t {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "short SO_PEERCRED response",
        ));
    }
    Ok(credentials)
}

/// Block shutdown signals before starting any VM threads. The signal waiter
/// consumes them with sigwait, including during standalone restore.
fn block_shutdown_signals() -> std::io::Result<()> {
    let set = shutdown_signal_set()?;
    // SAFETY: set is initialized and the previous mask is not needed.
    let rc = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(rc));
    }
    Ok(())
}

/// The shutdown signal waiter of a standalone restore, started before the
/// restore so that SIGTERM/SIGINT still end the process while it runs.
pub struct ShutdownWaiter {
    serving: std::sync::Arc<AtomicBool>,
}

/// Block SIGTERM/SIGINT and start the waiter before a standalone restore
/// spawns VM threads. Until [`serve_restored`] takes over, a signal exits the
/// process at once with status 128 + signal, as the default action did: the
/// restore cannot be interrupted and there is no socket to remove yet.
pub fn start_shutdown_waiter(
    controller: std::sync::Arc<VmmController>,
    socket_path: String,
) -> std::io::Result<ShutdownWaiter> {
    let serving = std::sync::Arc::new(AtomicBool::new(false));
    spawn_shutdown_waiter(controller, socket_path, serving.clone())?;
    Ok(ShutdownWaiter { serving })
}

fn install_shutdown_handler(
    controller: std::sync::Arc<VmmController>,
    socket_path: String,
) -> std::io::Result<()> {
    spawn_shutdown_waiter(
        controller,
        socket_path,
        std::sync::Arc::new(AtomicBool::new(true)),
    )
}

fn spawn_shutdown_waiter(
    controller: std::sync::Arc<VmmController>,
    socket_path: String,
    serving: std::sync::Arc<AtomicBool>,
) -> std::io::Result<()> {
    block_shutdown_signals()?;
    let wait_set = shutdown_signal_set()?;
    std::thread::Builder::new()
        .name("vmm-shutdown".into())
        .spawn(move || {
            SeccompProfile::signal().install_or_exit();
            let mut sig: libc::c_int = 0;
            // SAFETY: `wait_set` is a valid initialized signal set, and `sig`
            // is a valid out-pointer for the signal number returned by sigwait.
            let rc = unsafe { libc::sigwait(&wait_set, &mut sig) };
            if rc == 0 {
                if !serving.load(Ordering::Acquire) {
                    log::info!("received signal {sig} during restore; exiting");
                    std::process::exit(128 + sig);
                }
                log::info!("received signal {sig}; shutting down VM cleanly");
            } else {
                log::warn!("sigwait: {}", std::io::Error::from_raw_os_error(rc));
            }
            graceful_teardown(&controller, &socket_path);
            std::process::exit(0);
        })?;
    Ok(())
}

fn shutdown_signal_set() -> std::io::Result<libc::sigset_t> {
    // SAFETY: `sigset_t` is immediately initialized with `sigemptyset` before
    // it is used by any other libc call.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: `set` is a valid mutable pointer to sigset_t storage.
    if unsafe { libc::sigemptyset(&mut set) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `set` is initialized, and SIGTERM is a valid signal constant.
    if unsafe { libc::sigaddset(&mut set, libc::SIGTERM) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `set` is initialized, and SIGINT is a valid signal constant.
    if unsafe { libc::sigaddset(&mut set, libc::SIGINT) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(set)
}

/// Stop the VM cleanly and remove the socket file. Split out from the signal
/// thread so it is unit-testable without raising a real signal.
fn graceful_teardown(controller: &VmmController, socket_path: &str) {
    const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

    if let Err(e) = remove_stale_socket(socket_path) {
        log::warn!("shutdown: socket cleanup returned: {e}");
    }
    let deadline = Instant::now() + SHUTDOWN_GRACE;
    loop {
        match controller.stop() {
            Ok(()) => break,
            Err(vmm_core::error::VmmError::InvalidConfig(message))
                if message.starts_with("lifecycle operation already in progress:") =>
            {
                if Instant::now() >= deadline {
                    log::error!(
                        "shutdown: lifecycle operation did not finish within {:?}",
                        SHUTDOWN_GRACE
                    );
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                log::warn!("shutdown: stop returned: {e}");
                break;
            }
        }
    }
}

/// Serialize a response, falling back to a minimal error frame if (impossibly)
/// serialization fails — the serve loop must never panic on the response path.
fn encode_response(resp: &ApiResponse) -> Vec<u8> {
    serde_json::to_vec(resp).unwrap_or_else(|_| b"{\"status\":\"err\",\"msg\":\"encode\"}".to_vec())
}

fn encode_response_for_frame(resp: &ApiResponse) -> Vec<u8> {
    let encoded = encode_response(resp);
    if encoded.len() <= MAX_FRAME_BYTES {
        return encoded;
    }
    if let ApiResponse::Exec {
        exit_code,
        stdout,
        stderr,
        duration_ms,
    } = resp
    {
        let mut budget = MAX_FRAME_BYTES / 2;
        while budget > 0 {
            let truncated = ApiResponse::Exec {
                exit_code: *exit_code,
                stdout: output_tail(stdout, budget),
                stderr: output_tail(stderr, budget),
                duration_ms: *duration_ms,
            };
            let encoded = encode_response(&truncated);
            if encoded.len() <= MAX_FRAME_BYTES {
                return encoded;
            }
            budget /= 2;
        }
    }
    encode_response(&ApiResponse::Err {
        msg: format!(
            "response exceeds {} MiB control-frame limit",
            MAX_FRAME_BYTES / (1024 * 1024)
        ),
        code: None,
    })
}

fn output_tail(output: &str, max_bytes: usize) -> String {
    const MARKER: &str = "[output truncated]\n";
    if output.len() <= max_bytes {
        return output.to_owned();
    }
    let tail_budget = max_bytes.saturating_sub(MARKER.len());
    let mut start = output.len().saturating_sub(tail_budget);
    while start < output.len() && !output.is_char_boundary(start) {
        start += 1;
    }
    format!("{MARKER}{}", &output[start..])
}

#[cfg(test)]
mod tests {
    #[test]
    fn reflink_error_has_code_without_changing_message_or_other_failures() {
        let error = vmm_core::error::VmmError::ReflinkRequired("new wording".into());
        let expected = error.to_string();
        assert!(
            matches!(error_response(error), ApiResponse::Err { msg, code: Some(tarit_proto::ApiErrorCode::ReflinkRequired) } if msg == expected)
        );
        assert!(matches!(
            error_response(vmm_core::error::VmmError::Snapshot(
                "requires reflink/FICLONE".into()
            )),
            ApiResponse::Err { code: None, .. }
        ));
    }

    use super::*;
    use vmm_core::config::{KernelConfig, MemoryConfig, VcpuConfig, VmConfig};

    fn cfg() -> VmConfig {
        VmConfig {
            kernel: KernelConfig {
                path: "/k".into(),
                cmdline: "console=ttyS0".into(),
                initramfs: None,
            },
            memory: MemoryConfig {
                size_mib: 64,
                boot_size_mib: None,
            },
            vcpus: VcpuConfig { count: 1 },
            volumes: vec![],
            net: vec![],
        }
    }

    #[test]
    fn dispatch_create_returns_ok_or_err() {
        let controller = VmmController::new();
        let req = ApiRequest::Create(crate::types::VmSpec { config: cfg() });
        let resp = dispatch(req, &controller);
        assert!(matches!(resp, ApiResponse::Ok | ApiResponse::Err { .. }));
    }

    #[test]
    fn dispatch_pause_without_vm_returns_err() {
        let controller = VmmController::new();
        let resp = dispatch(ApiRequest::Pause, &controller);
        assert!(matches!(resp, ApiResponse::Err { .. }));
    }

    #[test]
    fn dispatch_suspend_without_vm_returns_err() {
        let controller = VmmController::new();
        let resp = dispatch(ApiRequest::Suspend, &controller);
        assert!(matches!(resp, ApiResponse::Err { .. }));
    }

    #[test]
    fn dispatch_live_snapshot_without_vm_returns_err() {
        let controller = VmmController::new();
        let resp = dispatch(
            ApiRequest::Snapshot {
                diff: false,
                live: true,
                capture_disks: false,
                base: None,
                resume: false,
            },
            &controller,
        );
        assert!(matches!(resp, ApiResponse::Err { .. }));
    }

    #[test]
    fn dispatch_snapshot_with_base_and_resume_without_vm_returns_no_vm_err() {
        let controller = VmmController::new();
        let req: ApiRequest = serde_json::from_str(
            r#"{"op":"snapshot","diff":false,"capture_disks":true,"base":"/snapshots/prev.snap","resume":true}"#,
        )
        .unwrap();
        assert!(matches!(
            &req,
            ApiRequest::Snapshot { base: Some(b), resume: true, .. } if b == "/snapshots/prev.snap"
        ));
        match dispatch(req, &controller) {
            ApiResponse::Err { msg, .. } => {
                assert!(msg.contains("no VM"), "unexpected error: {msg}");
                assert!(!msg.contains("bad request"), "unexpected error: {msg}");
            }
            other => panic!("expected no-VM error, got {other:?}"),
        }
    }

    #[test]
    fn dispatch_snapshot_base_and_resume_do_not_change_no_vm_error() {
        let snapshot = |base: Option<String>, resume: bool| {
            let controller = VmmController::new();
            match dispatch(
                ApiRequest::Snapshot {
                    diff: false,
                    live: false,
                    capture_disks: false,
                    base,
                    resume,
                },
                &controller,
            ) {
                ApiResponse::Err { msg, .. } => msg,
                other => panic!("expected no-VM error, got {other:?}"),
            }
        };
        let plain = snapshot(None, false);
        assert!(plain.contains("no VM"), "unexpected error: {plain}");
        assert_eq!(snapshot(Some("/b.snap".into()), false), plain);
        assert_eq!(snapshot(None, true), plain);
        assert_eq!(snapshot(Some("/b.snap".into()), true), plain);
    }

    #[test]
    fn dispatch_stop_without_vm_returns_ok() {
        let controller = VmmController::new();
        let resp = dispatch(ApiRequest::Stop, &controller);
        assert!(matches!(resp, ApiResponse::Ok));
    }

    #[test]
    fn oversized_exec_response_is_truncated_to_a_frame() {
        let encoded = encode_response_for_frame(&ApiResponse::Exec {
            exit_code: 0,
            stdout: "x".repeat(MAX_FRAME_BYTES),
            stderr: String::new(),
            duration_ms: 1,
        });
        assert!(encoded.len() <= MAX_FRAME_BYTES);
        let response: ApiResponse = serde_json::from_slice(&encoded).unwrap();
        assert!(matches!(
            response,
            ApiResponse::Exec { stdout, .. } if stdout.starts_with("[output truncated]")
        ));
    }

    #[test]
    fn dispatch_memory_hotplug_without_vm_returns_err() {
        let controller = VmmController::new();
        for request in [
            ApiRequest::MemoryHotplugStatus,
            ApiRequest::SetMemoryHotplug {
                requested_size_mib: 128,
                wait_timeout_ms: Some(1_000),
            },
        ] {
            assert!(matches!(
                dispatch(request, &controller),
                ApiResponse::Err { .. }
            ));
        }
    }

    #[test]
    fn dispatch_status_without_vm_returns_err() {
        let controller = VmmController::new();
        let resp = dispatch(ApiRequest::Status, &controller);
        assert!(matches!(resp, ApiResponse::Err { .. }));
    }

    #[test]
    fn dispatch_status_after_create_reports_config() {
        let controller = VmmController::new();
        // Non-boot builds set state=Created without loading a kernel. Under the
        // `boot` feature create() actually boots and needs a real bootable
        // kernel, which this unit test does not provide, so skip it there.
        if controller.create(cfg()).is_err() {
            return;
        }
        let resp = dispatch(ApiRequest::Status, &controller);
        match resp {
            ApiResponse::Status(s) => {
                assert_eq!(s.mem_mib, 64);
                assert_eq!(s.vcpus, 1);
            }
            other => panic!("expected Status, got {other:?}"),
        }
    }

    #[test]
    fn release_scratch_requires_the_vmm_owned_identity() {
        let controller = VmmController::new();
        if controller.create(cfg()).is_err() {
            return;
        }
        let path = controller.snapshot(false).expect("create snapshot");
        let identity = vmm_core::gc::OwnedScratchFile::identity_for(Path::new(&path))
            .expect("snapshot identity");
        let mut wrong_identity = identity.clone();
        wrong_identity.inode = wrong_identity.inode.saturating_add(1);

        assert!(matches!(
            dispatch(
                ApiRequest::ReleaseScratch {
                    path: path.clone(),
                    identity: wrong_identity,
                },
                &controller
            ),
            ApiResponse::Err { .. }
        ));
        assert!(matches!(
            dispatch(
                ApiRequest::ReleaseScratch {
                    path: path.clone(),
                    identity
                },
                &controller
            ),
            ApiResponse::Ok
        ));

        controller.stop().expect("stop VM");
        assert!(
            Path::new(&path).exists(),
            "released snapshot survives VM stop"
        );
        std::fs::remove_file(path).expect("clean up released snapshot");
    }

    /// SIGTERM during a standalone restore ends the process promptly with
    /// 128 + signal instead of waiting for the restore to finish.
    #[test]
    fn signal_during_restore_exits_promptly() {
        use std::os::unix::process::CommandExt as _;
        const CHILD: &str = "VMM_TEST_SIGNAL_DURING_RESTORE";
        if std::env::var_os(CHILD).is_some() {
            let _waiter = start_shutdown_waiter(
                std::sync::Arc::new(VmmController::new()),
                "unused-restore.sock".into(),
            )
            .unwrap();
            // Stand in for a restore that does not finish.
            std::thread::sleep(Duration::from_secs(120));
            return;
        }
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "rpc::tests::signal_during_restore_exits_promptly",
            ])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::null());
        // The test harness's own threads must not take the signal with its
        // default action, so the child starts with it blocked, as the VMM's
        // threads have it blocked once the waiter starts.
        // SAFETY: the closure only calls async-signal-safe signal-mask functions.
        unsafe { command.pre_exec(block_shutdown_signals) };
        let mut child = command.spawn().unwrap();
        // SAFETY: `child` is a live process spawned above.
        assert_eq!(unsafe { libc::kill(child.id() as _, libc::SIGTERM) }, 0);
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("SIGTERM did not end the restore");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(status.code(), Some(128 + libc::SIGTERM), "{status:?}");
    }

    #[test]
    fn graceful_teardown_stops_vm_and_removes_socket() {
        let controller = VmmController::new();
        // See dispatch_status_after_create_reports_config: create() only
        // completes without a real kernel on the non-boot path.
        if controller.create(cfg()).is_err() {
            return;
        }
        assert!(controller.status().is_ok());

        let sock = std::env::temp_dir().join(format!(".vmm-teardown-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        assert!(sock.exists());

        graceful_teardown(&controller, sock.to_str().unwrap());

        // VM is stopped (status now errors) and the socket file is gone.
        assert!(controller.status().is_err());
        assert!(!sock.exists());
        drop(listener);
    }

    #[test]
    fn remove_stale_socket_refuses_regular_file() {
        let path = std::env::current_dir()
            .unwrap()
            .join(format!(".vmm-not-socket-{}", std::process::id()));
        std::fs::write(&path, b"x").unwrap();

        let err = remove_stale_socket(path.to_str().unwrap()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(path.exists());

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn ensure_socket_parent_creates_missing_parent_with_private_mode() {
        let dir = std::env::current_dir()
            .unwrap()
            .join(format!(".vmm-api-sockdir-{}", std::process::id()));
        let sock = dir.join("api.sock");
        let _ = std::fs::remove_file(&sock);
        let _ = std::fs::remove_dir(&dir);

        ensure_socket_parent(sock.to_str().unwrap()).unwrap();

        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, SOCKET_DIR_MODE);

        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn harden_socket_permissions_sets_socket_mode_0600() {
        let sock = std::env::temp_dir().join(format!(".vmm-api-perms-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        harden_socket_permissions(sock.to_str().unwrap()).unwrap();

        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, SOCKET_FILE_MODE);

        drop(listener);
        std::fs::remove_file(sock).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn peer_uid_authorization_allows_same_user_and_root_only() {
        assert!(peer_uid_is_authorized(1000, 1000));
        assert!(peer_uid_is_authorized(0, 1000));
        assert!(!peer_uid_is_authorized(1001, 1000));
    }

    #[test]
    fn authorize_peer_allows_current_process_peer() {
        let (stream, _peer) = UnixStream::pair().unwrap();

        authorize_peer(&stream).unwrap();
    }

    #[test]
    fn read_frame_rejects_declared_size_over_cap() {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        let too_large = u32::try_from(MAX_FRAME_BYTES + 1).unwrap();
        writer.write_all(&too_large.to_be_bytes()).unwrap();

        let err = read_frame(&mut reader).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn read_frame_unbounded_enforces_cap_and_reads_slow_responses() {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        let too_large = u32::try_from(MAX_FRAME_BYTES + 1).unwrap();
        writer.write_all(&too_large.to_be_bytes()).unwrap();
        let err = read_frame_unbounded(&mut reader).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        let handle = std::thread::spawn(move || {
            writer.write_all(&4u32.to_be_bytes()).unwrap();
            writer.write_all(b"sl").unwrap();
            std::thread::sleep(Duration::from_millis(50));
            writer.write_all(b"ow").unwrap();
        });
        assert_eq!(read_frame_unbounded(&mut reader).unwrap(), b"slow");
        handle.join().unwrap();
    }

    #[test]
    fn read_frame_unbounded_reads_a_reply_from_a_closed_peer() {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        write_frame(&mut writer, b"done").unwrap();
        drop(writer);
        assert_eq!(read_frame_unbounded(&mut reader).unwrap(), b"done");
    }

    #[test]
    fn read_frame_has_an_absolute_deadline_for_partial_bodies() {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        writer.write_all(&8u32.to_be_bytes()).unwrap();
        writer.write_all(b"x").unwrap();

        let started = Instant::now();
        let error = read_frame_with_timeout(&mut reader, Duration::from_millis(25)).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn write_frame_has_an_absolute_deadline_when_peer_does_not_drain() {
        let (mut writer, _reader) = UnixStream::pair().unwrap();
        let body = vec![0u8; 4 * 1024 * 1024];

        let started = Instant::now();
        let error =
            write_frame_with_timeout(&mut writer, &body, Duration::from_millis(25)).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn parse_egress_allowlist_rejects_bad_port_and_proto() {
        let bad_port = parse_egress_rule("10.0.0.0/8:not-a-port");
        assert!(bad_port.unwrap_err().contains("invalid port"));

        let bad_proto = parse_egress_rule("10.0.0.0/8:443/icmp");
        assert!(bad_proto.unwrap_err().contains("unknown proto"));
    }

    #[test]
    fn parse_egress_allowlist_preserves_valid_rules() {
        use vmm_net::egress::Proto;

        let cidr_only = parse_egress_rule("10.0.0.0/8").unwrap();
        assert_eq!(cidr_only.port, 0);
        assert_eq!(cidr_only.proto, Proto::Any);

        let tcp_default = parse_egress_rule("10.0.0.0/8:443").unwrap();
        assert_eq!(tcp_default.port, 443);
        assert_eq!(tcp_default.proto, Proto::Tcp);

        let udp = parse_egress_rule("10.0.0.0/8:53/udp").unwrap();
        assert_eq!(udp.port, 53);
        assert_eq!(udp.proto, Proto::Udp);
    }
}
