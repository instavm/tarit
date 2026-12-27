//! Request / response types for the control plane (1:1 model — no VM ids).

use crate::config::{NetConfig, VmConfig, VolumeConfig};
use crate::state::VmStatus;
use serde::{Deserialize, Serialize};

/// Maximum accepted length-prefixed control-plane JSON frame size (16 MiB).
///
/// Every `[4-byte big-endian length][JSON body]` control frame on the VMM Unix
/// socket must be at or below this cap. The VMM server, the orchestrator client,
/// and the integration docs all reference this single constant so the wire
/// contract cannot drift between them.
pub const MAX_API_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Upper bound for `SetMemoryHotplug::wait_timeout_ms`. The VMM serves one
/// control request at a time, so a wait holds the socket for its duration.
pub const MAX_MEMORY_HOTPLUG_WAIT_MS: u64 = 60_000;

/// Live virtio-mem sizes of a hotplug-ready VM, in MiB.
///
/// Hotplug sizes exclude boot RAM. Guest-visible RAM is
/// `boot_memory_mib + plugged_size_mib`; the host reservation is
/// `boot_memory_mib + total_size_mib`. While the guest converges, plugged may
/// be above (shrinking) or below (growing) requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryHotplugStatus {
    /// Size of the hotplug aperture (maximum RAM minus boot RAM).
    pub total_size_mib: u64,
    /// Plug/unplug granularity; requested sizes must be multiples of it.
    pub block_size_mib: u64,
    /// Memory the guest driver currently has plugged.
    pub plugged_size_mib: u64,
    /// Hotplug size the host last requested.
    pub requested_size_mib: u64,
    /// Fixed RAM below the MMIO gap, outside the hotplug aperture.
    pub boot_memory_mib: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreMemoryPolicy {
    #[default]
    Auto,
    Eager,
    Lazy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmSpec {
    pub config: VmConfig,
}

/// Stable Unix file identity used to transfer ownership of VMM scratch files.
///
/// The receiver must verify this identity before disarming cleanup; a path on
/// its own is never proof that it still names the artifact originally created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScratchIdentity {
    pub device: u64,
    pub inode: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_nanos: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestNetworkRepair {
    pub addr: String,
    pub prefix: u8,
    pub gateway: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<String>,
}

/// Trusted control-plane anchor for the private chunk manifest copied into the
/// VMM namespace. The manifest is small and verified eagerly; RAM bytes are
/// verified chunk-by-chunk as UFFD faults them in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryIntegrity {
    pub manifest_path: String,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ApiRequest {
    /// Boot the single VM with the given config.
    Create(VmSpec),
    Pause,
    Suspend,
    Resume,
    Snapshot {
        diff: bool,
        /// Take a live (pre-copy) snapshot: the guest keeps running and only
        /// blacks out for a sub-millisecond final stop. Defaults to false so
        /// older clients' requests still parse.
        #[serde(default)]
        live: bool,
        /// For a regular (non-live) snapshot, also capture every writable
        /// disk in the same pause, so the snapshot can be restored or forked
        /// after the source VM is gone. Callers that manage disks themselves
        /// leave this false.
        #[serde(default)]
        capture_disks: bool,
        /// A full snapshot file the caller kept from this VM's previous
        /// checkpoint. If it is exactly the snapshot the VM's dirty log counts
        /// from, the pause covers only pages dirtied since; otherwise this is
        /// an ordinary full snapshot. Ignored for diff and live snapshots.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base: Option<String>,
        /// The caller paused this VM so it can capture other state (a disk
        /// upper) in the same pause: resume it as soon as RAM is captured,
        /// before the rest of the file is copied. Ignored unless the VM is
        /// Paused, and for live snapshots.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        resume: bool,
    },
    /// Transfer one exact VMM-owned scratch file to the caller.
    ReleaseScratch {
        path: String,
        identity: ScratchIdentity,
    },
    Restore {
        /// Managed restores require an explicit, live guest repair acknowledgement.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repair: Option<CloneRepairPolicy>,
        /// Grow guest-visible RAM to this total MiB within its reserved maximum.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_memory_mib: Option<u64>,
        snapshot_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        memory_integrity: Option<MemoryIntegrity>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        overlay: Option<String>,
        /// Explicit replacement for snapshot-saved host network bindings.
        /// `Some([])` is valid only for a networkless snapshot. NIC addition or
        /// removal is unsupported because restored MMIO topology must match.
        /// `None` is accepted only when the snapshot itself has no NIC,
        /// preventing stale tap/IP reuse.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        net: Option<Vec<NetConfig>>,
        /// Replacement descriptors for every snapshot-saved inherited block
        /// device, in saved-device order. The VMM never reuses serialized raw
        /// descriptor numbers across processes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        volumes: Option<Vec<VolumeConfig>>,
        /// Restore memory backend policy. `auto` prefers UFFD-lazy restore for
        /// full snapshots and falls back to eager replay when needed; `eager`
        /// and `lazy` require that exact behavior.
        #[serde(default, skip_serializing_if = "is_default_restore_memory_policy")]
        memory_policy: RestoreMemoryPolicy,
    },
    RepairGuestNetwork {
        network: GuestNetworkRepair,
    },
    /// Move the running VM to another VMM process on this host, which waits
    /// at `socket` with `MigrateIn`. Answers once the move has ended:
    /// `MigratedOut` when the VM runs there (this VM is then stopped), an
    /// error when it stayed here, and an error with code
    /// `migration_outcome_unknown` when the VM state was sent and no answer
    /// came. The VM is then paused here; resume it only once the destination
    /// is known not to run it.
    MigrateOut {
        socket: String,
        /// Pre-copy stops once the rest fits this blackout estimate.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_downtime_us: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_rounds: Option<u32>,
        /// Budget for pre-copy before the final stop is forced.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u64>,
        /// Refuse a move whose estimated blackout exceeds this limit, with
        /// a final check after pausing even if pre-copy converged. On refusal
        /// the VM keeps (or resumes) running on the source. 50 ms when absent.
        /// This is not a hard guarantee on observed downtime.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_downtime_us: Option<u64>,
    },
    /// Settle a source whose migration ended with `migration_outcome_unknown`.
    /// `keep_here` resumes it here and needs `proof`, the answer of
    /// `fence_migration` on the destination: the destination gives it only
    /// for a migration that never started there. Otherwise the VM is stopped
    /// here. A plain `resume` is refused until then.
    ResolveMigration {
        keep_here: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proof: Option<String>,
    },
    /// On a migration destination: make sure migration `migration_id` never
    /// starts here, and answer `migration_fenced` with the proof its source
    /// needs to resume in place. Refused with `migrated_vm_ran_here` when the
    /// VM started here, and refused when this VMM has no record of the
    /// migration. Answered even while the migration is being received.
    FenceMigration {
        migration_id: u64,
    },
    /// Listen at `socket`, which must not exist, for one VM migrating from
    /// another VMM process on this host, and run it here. This VMM must have
    /// no VM. Answers `MigratedIn` once the VM runs here.
    MigrateIn {
        socket: String,
        /// How long to wait for the source to connect.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        accept_timeout_ms: Option<u64>,
    },
    Stop,
    /// Execute a command in the guest.
    Exec {
        command: String,
        #[serde(default)]
        timeout_ms: u64,
    },
    /// Attach an interactive PTY stream in the guest. This switches the UDS
    /// connection to PTY stream framing and does not produce an ApiResponse.
    AttachPty {
        cols: u16,
        rows: u16,
        shell: Option<String>,
    },
    /// Open a guest agent session (see [`crate::agent`]). This switches the
    /// UDS connection to a byte relay to the agent's session listener and
    /// does not produce an ApiResponse. A failure of the VMM itself arrives
    /// as one session `ERROR` frame.
    AttachAgent,
    /// Update egress policy on a running VM (live, no restart).
    UpdateEgress {
        allowlist: Vec<String>,
        #[serde(default)]
        allow_existing: bool,
    },
    /// Set the traditional virtio-balloon target. This is best-effort reclaim,
    /// not a hard host memory limit.
    SetBalloon {
        target_mib: u64,
    },
    /// Read target/actual balloon state reported through virtio config space.
    Balloon,
    /// Read the live virtio-mem sizes (`ApiResponse::MemoryHotplug`).
    MemoryHotplugStatus,
    /// Set the requested virtio-mem hotplug size of a running VM, in MiB,
    /// EXCLUDING boot RAM (Firecracker's `requested_size_mib`). Grows or
    /// shrinks; `0` asks the guest to unplug all hotplugged memory. Must be a
    /// multiple of `block_size_mib` and at most `total_size_mib`. Without
    /// `wait_timeout_ms` the call returns immediately after notifying the
    /// guest. With it, the call returns once the device's plugged size equals
    /// the request, or fails when the deadline passes (the request stays
    /// applied and the guest keeps converging). Capped at
    /// [`MAX_MEMORY_HOTPLUG_WAIT_MS`].
    SetMemoryHotplug {
        requested_size_mib: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_timeout_ms: Option<u64>,
    },
    /// Return a cheap health/info snapshot of the VM (state, uptime, config).
    Status,
}

fn is_default_restore_memory_policy(policy: &RestoreMemoryPolicy) -> bool {
    *policy == RestoreMemoryPolicy::Auto
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloneRepairPolicy {
    Identity,
    RequireHook,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveSnapshotTermination {
    Converged,
    Diverging,
    Timeout,
    MaxRounds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveSnapshotStats {
    pub rounds: u32,
    pub pages_copied: u64,
    pub final_dirty_pages: u64,
    pub elapsed_us: u64,
    pub downtime_us: u64,
    pub termination: LiveSnapshotTermination,
}

/// What a completed live migration measured, on the source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationStats {
    pub rounds: u32,
    pub termination: LiveSnapshotTermination,
    pub bytes_sent: u64,
    pub residual_pages: u64,
    pub state_bytes: u64,
    /// The guest's blackout: source pause to destination resume.
    pub downtime_us: u64,
    /// Source pause to the destination's answer.
    pub handover_us: u64,
    pub elapsed_us: u64,
    /// The largest share of time the guest's vCPUs were held so pre-copy
    /// could catch up; 0 when the guest was never slowed.
    pub throttle_percent: u32,
}

/// What a completed live migration measured, on the destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationInStats {
    pub rounds: u32,
    pub bytes_received: u64,
    /// From the source connecting to the VM state arriving.
    pub receive_us: u64,
    /// From the VM state arriving to the vCPUs running.
    pub build_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ApiResponse {
    Ok,
    Snapshot {
        path: String,
        /// Disk upper captured at the same atomic boundary as a live memory
        /// snapshot. Absent for memory-only and legacy snapshots.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        overlay_path: Option<String>,
        /// Further disks captured by a `capture_disks` snapshot, beyond
        /// `overlay_path`. Each is a VMM-owned scratch file until released.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        volume_paths: Vec<String>,
        /// VMM-generated chunk hashes for the exact live RAM snapshot.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        integrity_path: Option<String>,
        /// Structured pre-copy outcome. Present only for live snapshots.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        live_stats: Option<LiveSnapshotStats>,
    },
    Restored,
    MigratedOut {
        stats: MigrationStats,
    },
    MigratedIn {
        stats: MigrationInStats,
    },
    /// The migration never started here and now never will.
    MigrationFenced {
        proof: String,
    },
    CloneRepaired {
        policy: CloneRepairPolicy,
        /// The clone id the VMM made for this restore and the guest
        /// acknowledged. Absent from older VMMs.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clone_id: Option<String>,
    },
    GuestNetworkRepaired,
    Exec {
        exit_code: i32,
        stdout: String,
        stderr: String,
        duration_ms: u64,
    },
    EgressUpdated {
        rules_applied: usize,
        /// Whether the rules were programmed into netfilter. A VMM that is not
        /// confined to a per-VM network namespace only validates the policy;
        /// enforcement is then the caller's job. Absent from older VMMs.
        #[serde(default)]
        enforced: bool,
    },
    Balloon {
        target_mib: u64,
        actual_mib: u64,
        target_pages: u32,
        actual_pages: u32,
    },
    /// Health/info snapshot (response to `Status`).
    #[serde(rename = "vm_status")]
    Status(VmStatus),
    /// Response to `MemoryHotplugStatus` and `SetMemoryHotplug`.
    MemoryHotplug(MemoryHotplugStatus),
    Err {
        msg: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "lenient_error_code"
        )]
        code: Option<ApiErrorCode>,
    },
}

/// A `code` this version cannot read (another JSON type) is an unknown code,
/// so the frame still decodes and its message is handled as before.
fn lenient_error_code<'de, D>(deserializer: D) -> Result<Option<ApiErrorCode>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value.map(|value| serde_json::from_value(value).unwrap_or(ApiErrorCode::Unknown)))
}

/// Optional machine classification. Unknown future codes remain ordinary failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiErrorCode {
    ReflinkRequired,
    /// A live migration sent the VM state and got no answer: the VM is paused
    /// on the source and may be running on the destination.
    MigrationOutcomeUnknown,
    /// A VM is migrating into this VMM and none of its vCPUs has run here.
    MigrationInProgress,
    /// A migrated VM's vCPUs were released on this VMM: it ran here even if
    /// it no longer does.
    MigratedVmRanHere,
    #[serde(other)]
    Unknown,
}

/// Start of an [`ApiResponse::Err`] message for a request that failed
/// without changing the VM and can be sent again later, for example a
/// snapshot whose block I/O did not settle in time on an overloaded host.
/// Older peers see it as part of an ordinary error message.
pub const RETRYABLE_ERROR_PREFIX: &str = "retryable: ";

impl ApiResponse {
    /// An error the caller may retry; see [`RETRYABLE_ERROR_PREFIX`].
    pub fn retryable_err(msg: impl std::fmt::Display) -> Self {
        Self::Err {
            msg: format!("{RETRYABLE_ERROR_PREFIX}{msg}"),
            code: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{KernelConfig, MemoryConfig, VcpuConfig, VmConfig, VolumeConfig};

    fn cfg() -> VmConfig {
        VmConfig {
            kernel: KernelConfig {
                path: "/k".into(),
                cmdline: "console=ttyS0".into(),
                initramfs: None,
            },
            memory: MemoryConfig {
                size_mib: 256,
                boot_size_mib: None,
            },
            vcpus: VcpuConfig { count: 1 },
            volumes: vec![],
            net: vec![],
        }
    }

    #[test]
    fn request_create_round_trips() {
        let r = ApiRequest::Create(VmSpec { config: cfg() });
        let s = serde_json::to_string(&r).unwrap();
        let back: ApiRequest = serde_json::from_str(&s).unwrap();
        assert!(matches!(back, ApiRequest::Create(_)));
    }

    #[test]
    fn request_create_accepts_volume_without_overlay() {
        let json = r#"{"op":"create","config":{"kernel":{"path":"/k","cmdline":"","initramfs":null},"memory":{"size_mib":64},"vcpus":{"count":1},"volumes":[{"path":"/base.img","read_only":true}],"net":[]}}"#;
        let back: ApiRequest = serde_json::from_str(json).unwrap();
        match back {
            ApiRequest::Create(spec) => assert_eq!(spec.config.volumes[0].overlay, None),
            _ => panic!("expected create"),
        }
    }

    #[test]
    fn request_create_round_trips_volume_overlay() {
        let mut config = cfg();
        config.volumes.push(VolumeConfig {
            path: "/base.img".into(),
            read_only: true,
            overlay: Some("/overlay.cow".into()),
            inherited_fd: None,
        });
        let r = ApiRequest::Create(VmSpec { config });
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains("\"overlay\":\"/overlay.cow\""));
        let back: ApiRequest = serde_json::from_str(&s).unwrap();
        match back {
            ApiRequest::Create(spec) => {
                assert_eq!(
                    spec.config.volumes[0].overlay.as_deref(),
                    Some("/overlay.cow")
                );
            }
            _ => panic!("expected create"),
        }
    }

    #[test]
    fn memory_hotplug_requests_use_stable_wire_names() {
        let status: ApiRequest = serde_json::from_str(r#"{"op":"memory_hotplug_status"}"#).unwrap();
        assert!(matches!(status, ApiRequest::MemoryHotplugStatus));

        let set: ApiRequest =
            serde_json::from_str(r#"{"op":"set_memory_hotplug","requested_size_mib":2048}"#)
                .unwrap();
        assert!(matches!(
            set,
            ApiRequest::SetMemoryHotplug {
                requested_size_mib: 2048,
                wait_timeout_ms: None
            }
        ));
        let encoded = serde_json::to_string(&set).unwrap();
        assert!(!encoded.contains("wait_timeout_ms"));

        let waiting = ApiRequest::SetMemoryHotplug {
            requested_size_mib: 0,
            wait_timeout_ms: Some(5_000),
        };
        let encoded = serde_json::to_string(&waiting).unwrap();
        assert!(encoded.contains(r#""op":"set_memory_hotplug""#));
        assert!(encoded.contains(r#""wait_timeout_ms":5000"#));
        assert!(matches!(
            serde_json::from_str::<ApiRequest>(&encoded).unwrap(),
            ApiRequest::SetMemoryHotplug {
                requested_size_mib: 0,
                wait_timeout_ms: Some(5_000)
            }
        ));
    }

    #[test]
    fn memory_hotplug_response_round_trips() {
        let response = ApiResponse::MemoryHotplug(MemoryHotplugStatus {
            total_size_mib: 7168,
            block_size_mib: 128,
            plugged_size_mib: 1024,
            requested_size_mib: 2048,
            boot_memory_mib: 1024,
        });
        let encoded = serde_json::to_value(&response).unwrap();
        assert_eq!(
            encoded,
            serde_json::json!({
                "status": "memory_hotplug",
                "total_size_mib": 7168,
                "block_size_mib": 128,
                "plugged_size_mib": 1024,
                "requested_size_mib": 2048,
                "boot_memory_mib": 1024
            })
        );
        let back: ApiResponse = serde_json::from_value(encoded).unwrap();
        assert!(matches!(
            back,
            ApiResponse::MemoryHotplug(MemoryHotplugStatus {
                plugged_size_mib: 1024,
                ..
            })
        ));
    }

    #[test]
    fn request_stop_round_trips() {
        let r = ApiRequest::Stop;
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains("\"op\":\"stop\""));
        let back: ApiRequest = serde_json::from_str(&s).unwrap();
        assert!(matches!(back, ApiRequest::Stop));
    }

    #[test]
    fn request_status_round_trips() {
        let r = ApiRequest::Status;
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains("\"op\":\"status\""));
        let back: ApiRequest = serde_json::from_str(&s).unwrap();
        assert!(matches!(back, ApiRequest::Status));
    }

    #[test]
    fn request_suspend_round_trips() {
        let r = ApiRequest::Suspend;
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains("\"op\":\"suspend\""));
        let back: ApiRequest = serde_json::from_str(&s).unwrap();
        assert!(matches!(back, ApiRequest::Suspend));
    }

    #[test]
    fn request_attach_pty_round_trips() {
        let r = ApiRequest::AttachPty {
            cols: 100,
            rows: 30,
            shell: Some("/bin/sh".into()),
        };
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains("\"op\":\"attach_pty\""));
        let back: ApiRequest = serde_json::from_str(&s).unwrap();
        assert!(matches!(
            back,
            ApiRequest::AttachPty {
                cols: 100,
                rows: 30,
                shell: Some(_)
            }
        ));
    }

    #[test]
    fn response_status_round_trips() {
        use crate::state::{VmState, VmStatus};
        let st = VmStatus {
            state: VmState::Running,
            uptime_ms: 1234,
            vcpus: 2,
            mem_mib: 512,
            volumes: 1,
            nets: 1,
            kernel: "/vmlinux".into(),
            vcpu_alive: true,
            migration_outcome_unknown: false,
            migration_id: None,
        };
        let r = ApiResponse::Status(st.clone());
        let s = serde_json::to_string(&r).unwrap();
        // Internally-tagged: the tag key is "status" and the Status variant is
        // renamed to "vm_status" (avoiding the awkward {"status":"status"}),
        // with VmStatus's fields flattened alongside.
        assert!(s.contains("\"status\":\"vm_status\""));
        assert!(s.contains("\"state\":\"running\""));
        let back: ApiResponse = serde_json::from_str(&s).unwrap();
        assert!(matches!(back, ApiResponse::Status(b) if b == st));
    }

    #[test]
    fn request_snapshot_round_trips_with_diff_flag() {
        let r = ApiRequest::Snapshot {
            diff: true,
            live: false,
            capture_disks: false,
            base: None,
            resume: false,
        };
        let s = serde_json::to_string(&r).unwrap();
        let back: ApiRequest = serde_json::from_str(&s).unwrap();
        assert!(matches!(back, ApiRequest::Snapshot { diff, live, .. } if diff && !live));
    }

    #[test]
    fn request_snapshot_live_round_trips() {
        let r = ApiRequest::Snapshot {
            diff: false,
            live: true,
            capture_disks: false,
            base: None,
            resume: false,
        };
        let s = serde_json::to_string(&r).unwrap();
        let back: ApiRequest = serde_json::from_str(&s).unwrap();
        assert!(matches!(back, ApiRequest::Snapshot { diff, live, .. } if !diff && live));
    }

    #[test]
    fn request_snapshot_without_live_field_still_parses() {
        // Wire compat: requests from clients predating the `live` flag.
        let back: ApiRequest = serde_json::from_str(r#"{"op":"snapshot","diff":true}"#).unwrap();
        assert!(matches!(back, ApiRequest::Snapshot { diff, live, .. } if diff && !live));
    }

    #[test]
    fn snapshot_disk_capture_is_opt_in_and_round_trips() {
        // Clients predating `capture_disks` keep memory-only snapshots.
        let back: ApiRequest = serde_json::from_str(r#"{"op":"snapshot","diff":false}"#).unwrap();
        assert!(matches!(
            back,
            ApiRequest::Snapshot {
                capture_disks: false,
                ..
            }
        ));
        let r = ApiRequest::Snapshot {
            diff: true,
            live: false,
            capture_disks: true,
            base: None,
            resume: false,
        };
        let back: ApiRequest = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert!(matches!(
            back,
            ApiRequest::Snapshot {
                capture_disks: true,
                ..
            }
        ));

        // An empty volume list stays off the wire; a populated one survives.
        let none = ApiResponse::Snapshot {
            path: "/s".into(),
            overlay_path: None,
            volume_paths: Vec::new(),
            integrity_path: None,
            live_stats: None,
        };
        assert!(!serde_json::to_string(&none)
            .unwrap()
            .contains("volume_paths"));
        let some = ApiResponse::Snapshot {
            path: "/s".into(),
            overlay_path: Some("/root.cow".into()),
            volume_paths: vec!["/data.cow".into()],
            integrity_path: None,
            live_stats: None,
        };
        let back: ApiResponse =
            serde_json::from_str(&serde_json::to_string(&some).unwrap()).unwrap();
        assert!(
            matches!(back, ApiResponse::Snapshot { volume_paths, .. } if volume_paths == ["/data.cow"])
        );
    }

    #[test]
    fn snapshot_without_base_or_resume_still_parses() {
        // Clients predating `base` and `resume` get an ordinary full snapshot.
        let json = r#"{"op":"snapshot","diff":false,"live":false,"capture_disks":true}"#;
        match serde_json::from_str::<ApiRequest>(json).unwrap() {
            ApiRequest::Snapshot {
                diff,
                live,
                capture_disks,
                base,
                resume,
            } => {
                assert!(!diff);
                assert!(!live);
                assert!(capture_disks);
                assert_eq!(base, None);
                assert!(!resume);
            }
            _ => panic!("expected snapshot"),
        }
    }

    #[test]
    fn snapshot_base_and_resume_round_trip() {
        let r = ApiRequest::Snapshot {
            diff: false,
            live: false,
            capture_disks: true,
            base: Some("/snapshots/prev.snap".into()),
            resume: true,
        };
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains(r#""base":"/snapshots/prev.snap""#));
        assert!(s.contains(r#""resume":true"#));
        match serde_json::from_str::<ApiRequest>(&s).unwrap() {
            ApiRequest::Snapshot {
                diff,
                live,
                capture_disks,
                base,
                resume,
            } => {
                assert!(!diff);
                assert!(!live);
                assert!(capture_disks);
                assert_eq!(base.as_deref(), Some("/snapshots/prev.snap"));
                assert!(resume);
            }
            _ => panic!("expected snapshot"),
        }

        let base_only = ApiRequest::Snapshot {
            diff: false,
            live: false,
            capture_disks: false,
            base: Some("/b.snap".into()),
            resume: false,
        };
        assert_eq!(
            serde_json::to_string(&base_only).unwrap(),
            r#"{"op":"snapshot","diff":false,"live":false,"capture_disks":false,"base":"/b.snap"}"#
        );
    }

    #[test]
    fn snapshot_omits_unset_base_and_resume_on_the_wire() {
        // A request that uses neither option serializes exactly as it did
        // before they existed, so an older VMM sees no new fields.
        let r = ApiRequest::Snapshot {
            diff: true,
            live: false,
            capture_disks: false,
            base: None,
            resume: false,
        };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"op":"snapshot","diff":true,"live":false,"capture_disks":false}"#
        );
    }

    #[test]
    fn snapshot_request_ignores_unknown_fields() {
        // ApiRequest does not deny unknown fields: a VMM built from this
        // revision accepts snapshot options added by a newer client.
        let json = r#"{"op":"snapshot","diff":false,"base":"/b.snap","future_option":7}"#;
        assert!(matches!(
            serde_json::from_str::<ApiRequest>(json).unwrap(),
            ApiRequest::Snapshot { base: Some(b), resume: false, .. } if b == "/b.snap"
        ));
    }

    #[test]
    fn request_release_scratch_round_trips_with_exact_identity() {
        let r = ApiRequest::ReleaseScratch {
            path: "/snapshots/vmm-snap-1-2.snap".into(),
            identity: ScratchIdentity {
                device: 1,
                inode: 2,
                created_secs: Some(3),
                created_nanos: Some(4),
            },
        };
        let s = serde_json::to_string(&r).unwrap();
        let back: ApiRequest = serde_json::from_str(&s).unwrap();
        assert!(matches!(
            back,
            ApiRequest::ReleaseScratch { path, identity }
                if path == "/snapshots/vmm-snap-1-2.snap"
                    && identity.device == 1
                    && identity.inode == 2
        ));
    }

    #[test]
    fn request_restore_accepts_old_json_without_overlay() {
        let json = r#"{"op":"restore","snapshot_path":"/golden.snap"}"#;
        let back: ApiRequest = serde_json::from_str(json).unwrap();
        match back {
            ApiRequest::Restore {
                repair: None,
                target_memory_mib: None,
                snapshot_path,
                memory_integrity,
                overlay,
                net,
                volumes,
                memory_policy,
            } => {
                assert_eq!(snapshot_path, "/golden.snap");
                assert!(memory_integrity.is_none());
                assert_eq!(overlay, None);
                assert!(net.is_none());
                assert!(volumes.is_none());
                assert_eq!(memory_policy, RestoreMemoryPolicy::Auto);
            }
            _ => panic!("expected restore"),
        }
    }

    #[test]
    fn request_restore_round_trips_with_overlay() {
        let r = ApiRequest::Restore {
            repair: None,
            target_memory_mib: None,
            snapshot_path: "/golden.snap".into(),
            memory_integrity: None,
            overlay: Some("/clones/a.cow".into()),
            net: None,
            volumes: None,
            memory_policy: RestoreMemoryPolicy::Auto,
        };
        let s = serde_json::to_string(&r).unwrap();
        assert_eq!(
            s,
            r#"{"op":"restore","snapshot_path":"/golden.snap","overlay":"/clones/a.cow"}"#
        );
        let back: ApiRequest = serde_json::from_str(&s).unwrap();
        assert!(matches!(
            back,
            ApiRequest::Restore {
                repair: None,
                target_memory_mib: None,
                snapshot_path,
                memory_integrity: None,
                overlay: Some(overlay),
                net: None,
                volumes: None,
                memory_policy: RestoreMemoryPolicy::Auto,
            } if snapshot_path == "/golden.snap" && overlay == "/clones/a.cow"
        ));
    }

    #[test]
    fn request_restore_round_trips_with_explicit_network_rebind() {
        let r = ApiRequest::Restore {
            repair: None,
            target_memory_mib: None,
            snapshot_path: "/golden.snap".into(),
            memory_integrity: None,
            overlay: None,
            net: Some(vec![NetConfig {
                tap: "tap-new".into(),
                guest_mac: Some("02:00:00:00:00:02".into()),
                guest_ip: Some("10.0.0.3".into()),
                port_forwards: Vec::new(),
            }]),
            volumes: None,
            memory_policy: RestoreMemoryPolicy::Auto,
        };
        let json = serde_json::to_string(&r).unwrap();
        let back: ApiRequest = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            back,
            ApiRequest::Restore {
                repair: None,
                net: Some(net),
                memory_policy: RestoreMemoryPolicy::Auto,
                ..
            }
                if net.len() == 1 && net[0].tap == "tap-new"
        ));
    }

    #[test]
    fn request_restore_round_trips_non_default_memory_policy() {
        let r = ApiRequest::Restore {
            repair: None,
            target_memory_mib: None,
            snapshot_path: "/golden.snap".into(),
            memory_integrity: None,
            overlay: None,
            net: None,
            volumes: None,
            memory_policy: RestoreMemoryPolicy::Lazy,
        };
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains(r#""memory_policy":"lazy""#));
        let back: ApiRequest = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            back,
            ApiRequest::Restore {
                repair: None,
                memory_policy: RestoreMemoryPolicy::Lazy,
                ..
            }
        ));
    }

    #[test]
    fn request_guest_network_repair_round_trips() {
        let request = ApiRequest::RepairGuestNetwork {
            network: GuestNetworkRepair {
                addr: "10.0.0.2".into(),
                prefix: 30,
                gateway: "10.0.0.1".into(),
                dns_servers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            },
        };
        let json = serde_json::to_string(&request).unwrap();
        let back: ApiRequest = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            back,
            ApiRequest::RepairGuestNetwork { network }
                if network.addr == "10.0.0.2"
                    && network.prefix == 30
                    && network.gateway == "10.0.0.1"
                    && network.dns_servers.len() == 2
        ));
    }

    #[test]
    fn response_variants_round_trip() {
        for r in [
            ApiResponse::Ok,
            ApiResponse::Snapshot {
                path: "/p".into(),
                overlay_path: None,
                volume_paths: Vec::new(),
                integrity_path: None,
                live_stats: None,
            },
            ApiResponse::Restored,
            ApiResponse::GuestNetworkRepaired,
            ApiResponse::Err {
                msg: "bad".into(),
                code: None,
            },
        ] {
            let s = serde_json::to_string(&r).unwrap();
            let back: ApiResponse = serde_json::from_str(&s).unwrap();
            let _ = back;
        }
    }

    #[test]
    fn migration_requests_keep_their_wire_names_and_defaults() {
        let out: ApiRequest =
            serde_json::from_str(r#"{"op":"migrate_out","socket":"/run/m.sock"}"#).unwrap();
        assert!(matches!(
            out,
            ApiRequest::MigrateOut {
                ref socket,
                target_downtime_us: None,
                max_rounds: None,
                timeout_secs: None,
                max_downtime_us: None,
            } if socket == "/run/m.sock"
        ));
        let back = serde_json::to_string(&out).unwrap();
        assert_eq!(back, r#"{"op":"migrate_out","socket":"/run/m.sock"}"#);

        let incoming: ApiRequest = serde_json::from_str(
            r#"{"op":"migrate_in","socket":"/run/m.sock","accept_timeout_ms":5000}"#,
        )
        .unwrap();
        assert!(matches!(
            incoming,
            ApiRequest::MigrateIn {
                accept_timeout_ms: Some(5000),
                ..
            }
        ));
    }

    #[test]
    fn migration_responses_round_trip_and_old_readers_see_an_unknown_outcome_as_an_error() {
        let stats = MigrationStats {
            rounds: 4,
            termination: LiveSnapshotTermination::Converged,
            bytes_sent: 300 << 20,
            residual_pages: 41,
            state_bytes: 90_000,
            downtime_us: 18_500,
            handover_us: 19_000,
            elapsed_us: 900_000,
            throttle_percent: 50,
        };
        let json = serde_json::to_string(&ApiResponse::MigratedOut {
            stats: stats.clone(),
        })
        .unwrap();
        assert!(json.contains(r#""status":"migrated_out""#), "{json}");
        let back: ApiResponse = serde_json::from_str(&json).unwrap();
        assert!(matches!(back, ApiResponse::MigratedOut { stats: actual } if actual == stats));

        let incoming = MigrationInStats {
            rounds: 4,
            bytes_received: 300 << 20,
            receive_us: 880_000,
            build_us: 9_000,
        };
        let json = serde_json::to_string(&ApiResponse::MigratedIn {
            stats: incoming.clone(),
        })
        .unwrap();
        let back: ApiResponse = serde_json::from_str(&json).unwrap();
        assert!(matches!(back, ApiResponse::MigratedIn { stats: actual } if actual == incoming));

        let unknown = ApiResponse::Err {
            msg: "migration outcome unknown".into(),
            code: Some(ApiErrorCode::MigrationOutcomeUnknown),
        };
        let json = serde_json::to_string(&unknown).unwrap();
        assert!(
            json.contains(r#""code":"migration_outcome_unknown""#),
            "{json}"
        );
        // A reader that predates the code still gets the error and its text.
        let older = json.replace("migration_outcome_unknown", "some_future_code");
        assert!(matches!(
            serde_json::from_str::<ApiResponse>(&older).unwrap(),
            ApiResponse::Err {
                code: Some(ApiErrorCode::Unknown),
                ..
            }
        ));
    }

    #[test]
    fn live_snapshot_response_round_trips_structured_stats() {
        let stats = LiveSnapshotStats {
            rounds: 7,
            pages_copied: 123_456,
            final_dirty_pages: 32_768,
            elapsed_us: 30_125_000,
            downtime_us: 357_000,
            termination: LiveSnapshotTermination::Timeout,
        };
        let response = ApiResponse::Snapshot {
            path: "/snapshots/live.snap".into(),
            overlay_path: Some("/snapshots/live.overlay".into()),
            volume_paths: Vec::new(),
            integrity_path: Some("/snapshots/live.integrity".into()),
            live_stats: Some(stats.clone()),
        };

        let json = serde_json::to_string(&response).unwrap();
        let back: ApiResponse = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            back,
            ApiResponse::Snapshot {
                live_stats: Some(actual),
                ..
            } if actual == stats
        ));
    }

    #[test]
    fn error_codes_accept_legacy_and_future_peers() {
        let legacy: ApiResponse =
            serde_json::from_str(r#"{"status":"err","msg":"legacy"}"#).unwrap();
        assert!(matches!(legacy, ApiResponse::Err { code: None, .. }));
        let future: ApiResponse =
            serde_json::from_str(r#"{"status":"err","msg":"future","code":"future_reason"}"#)
                .unwrap();
        assert!(matches!(
            future,
            ApiResponse::Err {
                code: Some(ApiErrorCode::Unknown),
                ..
            }
        ));
        // Main decoded any `code` value by ignoring it; a non-string one
        // must still decode, keeping the message.
        for code in ["503", "null", "{}"] {
            let frame = format!(r#"{{"status":"err","msg":"retryable: busy","code":{code}}}"#);
            let ApiResponse::Err { msg, .. } = serde_json::from_str(&frame).unwrap() else {
                panic!("not an error frame");
            };
            assert_eq!(msg, "retryable: busy");
        }
        let coded = ApiResponse::Err {
            msg: "wording can change".into(),
            code: Some(ApiErrorCode::ReflinkRequired),
        };
        #[derive(Deserialize)]
        #[serde(tag = "status", rename_all = "snake_case")]
        enum LegacyResponse {
            Err { msg: String },
        }
        let LegacyResponse::Err { msg } =
            serde_json::from_value(serde_json::to_value(coded).unwrap()).unwrap();
        assert_eq!(msg, "wording can change");
    }

    #[test]
    fn response_err_has_msg_field() {
        let r = ApiResponse::Err {
            msg: "nope".into(),
            code: None,
        };
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains("\"msg\":\"nope\""));
        assert!(s.contains("\"status\":\"err\""));
    }
}
