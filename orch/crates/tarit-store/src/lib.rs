//! SQLite persistence for VM and execution records.

use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tarit_types::Timestamp;
use tarit_types::{
    ArtifactKind, ArtifactRecord, ArtifactReplicaRecord, ArtifactReplicaStatus,
    ArtifactReplicationState, ArtifactStatus, AuditEvent, BranchRecord, EgressPolicyRecord,
    ExecutionRecord, ExecutionStatus, ForkOperationRecord, ForkOperationStatus, ShareRecord,
    ShareVisibility, SshKeyRecord, UsageEvent, UsageFilter, UsageKind, UsageSummary, VmRecord,
    VmRuntimeLayout, VmStartupPath, VmStatus, VmVolumeAttachmentRecord, VolumeAttachmentMode,
    VolumeCapabilities, VolumeRecord, VolumeStatus, VolumeStorageClass,
};
use uuid::Uuid;

/// Cluster roster entry for one orchestrator host.
#[derive(Debug, Clone)]
pub struct HostRecord {
    pub host_id: String,
    /// Unique identity of the currently running taritd process on this host.
    /// Peer requests are fenced against it so a process from an earlier boot
    /// cannot keep acting after a replacement heartbeat is published.
    pub boot_session_id: Option<Uuid>,
    /// SHA-256 of the peer TLS leaf certificate for this process. Fleet peers
    /// compare it with the certificate presented on the live TLS connection,
    /// preventing one CA-trusted host from impersonating another host id.
    pub peer_certificate_sha256: Option<String>,
    pub rpc_addr: Option<String>,
    pub sandbox_count: usize,
    pub free_vcpus: u64,
    pub free_memory_mib: u64,
    pub healthy: bool,
    pub last_heartbeat: Timestamp,
    /// Whether this process serves the owner routes v0.2.0 lacks
    /// (`/internal/sandbox/*` and `/internal/v1/pty/*`). The fleet store
    /// reports it only for the process that wrote it, so a v0.2.0 worker
    /// reads as false. Not kept in the local SQLite roster.
    pub serves_sandbox_routes: bool,
}

/// Registered immutable rootfs image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRecord {
    pub name: String,
    pub tag: String,
    pub rootfs_path: String,
    pub created_at: Timestamp,
    pub size_bytes: u64,
    pub source_ref: String,
    /// Registry manifest digest resolved exactly once at admission. Legacy
    /// rows have no digest and must not be admitted as trusted images.
    pub source_digest: Option<String>,
    /// Digest of the exact ext4 bytes published on this host.
    pub rootfs_digest: Option<String>,
    /// Digest of the guest agent injected into the admitted rootfs.
    pub agent_digest: Option<String>,
    /// SHA-256 of the trusted cosign public key used for verification.
    pub provenance_key_digest: Option<String>,
    pub provenance_verified_at: Option<Timestamp>,
    /// Only the operator image builder may designate a cross-tenant base.
    pub operator_base: bool,
    pub golden_snapshot_path: Option<String>,
    /// Command a warm golden VM of this image runs before its snapshot, so
    /// clones start with the image's runtime already read in.
    pub prewarm: Option<String>,
}

/// Ownership record for a node-local snapshot file, so restore can verify that
/// the caller owns the snapshot before its path is handed to the VMM (R-006).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRecord {
    /// Opaque public identity; the backing path and host never cross the public API.
    pub snapshot_id: Uuid,
    pub path: String,
    /// Snapshot-owned copy of the VM's private CoW overlay. This must never
    /// point at the live VM overlay: deleting the source VM must not invalidate
    /// a snapshot, and separate restores must not share a writable upper.
    pub overlay_path: Option<String>,
    pub host_id: String,
    pub owner_key: Option<String>,
    pub api_key_id: Option<String>,
    pub vm_id: Uuid,
    /// VM whose private live-fork or hibernation transition retains this
    /// snapshot. Ordinary user-created snapshots leave this unset.
    pub ephemeral_owner_vm_id: Option<Uuid>,
    /// Resource shape and boot inputs captured with the snapshot ownership row.
    /// These are optional only for rows created before the metadata migration;
    /// production restore must fail closed when they are absent.
    pub memory_mib: Option<u64>,
    pub vcpus: Option<u8>,
    pub kernel_path: Option<String>,
    pub rootfs_path: Option<String>,
    pub rootfs_read_only: Option<bool>,
    pub cmdline: Option<String>,
    /// Digest over the ordered RAM and optional disk artifacts, computed from
    /// exact open inodes before publication. Absent only on legacy rows.
    pub content_digest: Option<String>,
    pub size_bytes: Option<u64>,
    /// Space the same files take on this node's disk, measured once when the
    /// snapshot was complete. Absent on older rows, and when the file system
    /// did not say.
    pub allocated_bytes: Option<u64>,
    pub created_at: Timestamp,
}

/// Where a user snapshot sits in its tenant's snapshot tree: the snapshot its
/// source VM was last restored from or checkpointed at when it was taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotLineage {
    pub snapshot_id: Uuid,
    pub owner_key: String,
    pub parent_snapshot_id: Option<Uuid>,
    pub name: Option<String>,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HibernationRecord {
    pub vm_id: Uuid,
    pub owner_key: String,
    pub snapshot_path: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("not found")]
    NotFound,

    #[error("conflict: {0}")]
    Conflict(String),
    #[error("conflict: {0}")]
    ShareCollision(String),
    #[error("conflict: share target VM changed or is not running")]
    ShareTargetChanged,
}

pub struct Store {
    conn: Connection,
}

/// An encrypted value: AEAD nonce and ciphertext with its tag.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedValue {
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl std::fmt::Debug for SealedValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedValue")
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

/// Where and how a secret is sent. Stored in the clear: it is policy, not
/// the secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretSpec {
    pub hosts: Vec<String>,
    pub header: String,
    pub format: String,
}

/// A tenant's secret as stored.
#[derive(Debug, Clone)]
pub struct StoredSecret {
    pub owner_key: String,
    pub name: String,
    pub version: u64,
    pub sealed: SealedValue,
    pub spec: SecretSpec,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// One status a tenant's VM took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmEvent {
    pub cursor: u64,
    pub owner_key: String,
    pub vm_id: Uuid,
    pub status: String,
    /// `None` for the first status the tenant sees.
    pub previous_status: Option<String>,
    pub at: Timestamp,
}

/// One recording of activity in a VM. The content is a file taritd keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingRecord {
    pub id: Uuid,
    pub vm_id: Uuid,
    pub owner_key: String,
    /// `exec`, `pty` or `file`.
    pub kind: String,
    /// The command, shell or file operation, for listings.
    pub summary: String,
    pub started_at: Timestamp,
    pub ended_at: Option<Timestamp>,
    pub bytes: u64,
    /// Content past the size limit was dropped.
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmQuotaReservationOutcome {
    Reserved,
    QuotaExceeded,
    IdConflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkOperationClaimOutcome {
    New,
    Resumed,
    InProgress,
    Committed,
    QuotaExceeded,
}

pub struct VolumeTransition<'a> {
    pub expected_status: VolumeStatus,
    pub expected_revision: u64,
    /// The incarnation the caller holds: a row with another key, or a
    /// keyed row when this is `None`, does not match.
    pub expected_backing_key: Option<Uuid>,
    pub status: VolumeStatus,
    pub last_error: Option<&'a str>,
    pub updated_at: Timestamp,
}

const UNBOUND_HIBERNATION_SNAPSHOTS_QUERY: &str = "SELECT path, overlay_path, host_id, owner_key, api_key_id, vm_id, ephemeral_owner_vm_id, memory_mib, vcpus,
                    kernel_path, rootfs_path, rootfs_read_only, cmdline, content_digest,
                    size_bytes, created_at, snapshot_id, allocated_bytes
             FROM snapshots s
             WHERE ephemeral_owner_vm_id = ?1 AND vm_id = ?1
               AND NOT EXISTS (SELECT 1 FROM hibernations h WHERE h.snapshot_path = s.path)";

/// Pages in the write-ahead log worth a background checkpoint: SQLite's own
/// default for checkpointing inline.
const CHECKPOINT_PAGES: i64 = 1000;
/// How many prepared statements a store keeps for reuse.
const STATEMENT_CACHE_CAPACITY: usize = 64;
/// Pages in the log at which a commit checkpoints it after all (64 MiB).
const CHECKPOINT_BACKSTOP_PAGES: i64 = 16_384;

/// Checkpoints a store's write-ahead log over its own connection. Its syncs
/// then hold no lock that readers or writers of the store need.
pub struct Checkpointer {
    conn: Connection,
}

impl Checkpointer {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA synchronous = NORMAL; PRAGMA wal_autocheckpoint = 0;")?;
        Ok(Self { conn })
    }

    /// Move the log into the database if enough has gathered. Returns whether
    /// it did.
    pub fn run_if_due(&self) -> Result<bool, StoreError> {
        let pages = |mode: &str| {
            self.conn
                .query_row(&format!("PRAGMA wal_checkpoint({mode})"), [], |row| {
                    Ok((row.get::<_, i64>(1)?, row.get::<_, i64>(2)?))
                })
        };
        let (logged, checkpointed) = pages("NOOP")?;
        if logged - checkpointed < CHECKPOINT_PAGES {
            return Ok(false);
        }
        // Passive: works alongside readers and writers and waits for neither.
        pages("PASSIVE")?;
        Ok(true)
    }
}

/// The write-ahead log of a store. A commit is only in the page cache of the
/// host until the log is synced: it outlives the process, but a host that
/// loses power or is reset within the next seconds forgets it.
pub struct CommitLog {
    path: PathBuf,
}

impl CommitLog {
    /// Put everything the store has committed so far on disk. Holds no lock of
    /// the store, so readers and writers go on meanwhile.
    ///
    /// The log is opened by itself, which is safe: SQLite keeps no file locks
    /// on it. A commit no longer in it was moved to the database by a
    /// checkpoint, which syncs the database before the log is used again.
    pub fn sync(&self) -> std::io::Result<()> {
        match std::fs::File::open(&self.path) {
            Ok(log) => log.sync_all()?,
            // No log: a store that fell back to a rollback journal, whose
            // commits sync the database themselves.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        // The names of the files, for a store created moments ago.
        if let Some(directory) = self.path.parent() {
            std::fs::File::open(directory)?.sync_all()?;
        }
        Ok(())
    }
}

impl Store {
    /// Test hook: hand each SQL statement this connection runs to `sink`
    /// when it finishes, or stop with `None`.
    #[cfg(feature = "statement-trace")]
    pub fn trace_statements(
        &mut self,
        sink: Option<std::sync::Arc<std::sync::Mutex<Vec<String>>>>,
    ) -> Result<(), StoreError> {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        let Some(sink) = sink else {
            self.conn
                .trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)?;
            return Ok(());
        };
        self.conn.trace_v2(
            TraceEventCodes::SQLITE_TRACE_PROFILE,
            Some(move |event: TraceEvent<'_>| {
                if let TraceEvent::Profile(statement, _) = event {
                    if let Ok(mut sink) = sink.lock() {
                        sink.push(statement.sql().into_owned());
                    }
                }
            }),
        )?;
        Ok(())
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        if let Some(parent) = path.as_ref().parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let conn = Connection::open(path)?;
        // More than the statements a create repeats, so that they stay
        // prepared (rusqlite keeps 16 by default).
        conn.set_prepared_statement_cache_capacity(STATEMENT_CACHE_CAPACITY);
        // WAL + NORMAL sync turns each write from an fsync-per-statement (rollback
        // journal, ~5-70ms) into an appended WAL frame (~100us), and busy_timeout
        // lets a blocked reader/writer wait instead of erroring. This is what lets
        // the single shared connection sustain a 200-wide burst (create + exec +
        // 15ms status polling) without serializing on fsync.
        conn.busy_timeout(Duration::from_secs(5))?;
        // A 64 MiB page cache (SQLite's default is 2 MiB) holds the working
        // set of a host's records, so a create under memory pressure does not
        // read pages back from disk while holding the store.
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA cache_size = -65536;
             PRAGMA temp_store = MEMORY;
             CREATE TABLE IF NOT EXISTS vms (
               id TEXT PRIMARY KEY NOT NULL,
               host_id TEXT NOT NULL,
               owner_key TEXT,
               api_key_id TEXT,
               status TEXT NOT NULL,
               revision INTEGER NOT NULL DEFAULT 1,
               startup_path TEXT,
               memory_mib INTEGER NOT NULL,
               vcpus INTEGER NOT NULL,
               kernel_path TEXT NOT NULL,
               rootfs_path TEXT,
               rootfs_read_only INTEGER NOT NULL DEFAULT 0,
               cmdline TEXT NOT NULL,
               runtime_overlay_path TEXT,
               runtime_jail_path TEXT,
               runtime_artifact_paths TEXT,
               socket_path TEXT,
               pid INTEGER,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS executions (
               id TEXT PRIMARY KEY NOT NULL,
               vm_id TEXT NOT NULL,
               command TEXT NOT NULL,
               timeout_ms INTEGER NOT NULL,
               status TEXT NOT NULL,
               exit_code INTEGER,
               stdout TEXT,
               stderr TEXT,
               duration_ms INTEGER,
               error TEXT,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS vm_fork_operations (
               child_vm_id TEXT PRIMARY KEY NOT NULL,
               source_vm_id TEXT NOT NULL,
               owner_key TEXT NOT NULL,
               source_host_id TEXT NOT NULL,
               target_host_id TEXT NOT NULL,
               target_boot_session_id TEXT,
               status TEXT NOT NULL DEFAULT 'preparing' CHECK (status IN ('preparing','committed','failed')),
               child_created_at TEXT,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS vm_fork_operations_source
               ON vm_fork_operations(owner_key, source_vm_id);
             CREATE TABLE IF NOT EXISTS hosts (
               host_id TEXT PRIMARY KEY NOT NULL,
               boot_session_id TEXT,
               peer_certificate_sha256 TEXT,
               rpc_addr TEXT,
               sandbox_count INTEGER NOT NULL DEFAULT 0,
               free_vcpus INTEGER NOT NULL DEFAULT 0,
               free_memory_mib INTEGER NOT NULL DEFAULT 0,
               healthy INTEGER NOT NULL DEFAULT 1,
               last_heartbeat TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS ssh_keys (
               id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               fingerprint TEXT NOT NULL,
               public_key TEXT NOT NULL,
               key_type TEXT NOT NULL,
               created_at TEXT NOT NULL,
               is_active INTEGER NOT NULL DEFAULT 1
             );
             CREATE TABLE IF NOT EXISTS images (
               name TEXT NOT NULL,
               tag TEXT NOT NULL,
               rootfs_path TEXT NOT NULL,
               created_at TEXT NOT NULL,
               size_bytes INTEGER NOT NULL,
               source_ref TEXT NOT NULL,
               source_digest TEXT,
               rootfs_digest TEXT,
               agent_digest TEXT,
               provenance_key_digest TEXT,
               provenance_verified_at TEXT,
               golden_snapshot_path TEXT,
               prewarm TEXT,
               operator_base INTEGER NOT NULL DEFAULT 0,
               PRIMARY KEY (name, tag)
             );
             CREATE TABLE IF NOT EXISTS volumes (
               id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               name TEXT NOT NULL,
               provider TEXT NOT NULL,
               storage_class TEXT NOT NULL,
               size_bytes INTEGER NOT NULL,
               status TEXT NOT NULL,
               read_only_many INTEGER NOT NULL,
               read_write_once INTEGER NOT NULL,
               read_write_many INTEGER NOT NULL,
               snapshots INTEGER NOT NULL,
               clones INTEGER NOT NULL,
               host_id TEXT,
               region TEXT,
               zone TEXT,
               generation INTEGER NOT NULL,
               revision INTEGER NOT NULL,
               last_error TEXT,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL,
               UNIQUE(owner_key, name)
             );
             CREATE INDEX IF NOT EXISTS idx_volumes_owner_created
               ON volumes(owner_key, created_at DESC);
             CREATE TABLE IF NOT EXISTS vm_volume_attachments (
               vm_id TEXT NOT NULL,
               volume_id TEXT NOT NULL,
               device_index INTEGER NOT NULL,
               owner_key TEXT NOT NULL,
               mode TEXT NOT NULL,
               volume_generation INTEGER NOT NULL,
               created_at TEXT NOT NULL,
               PRIMARY KEY (vm_id, volume_id),
               UNIQUE (vm_id, device_index),
               FOREIGN KEY (vm_id) REFERENCES vms(id) ON DELETE CASCADE,
               FOREIGN KEY (volume_id) REFERENCES volumes(id) ON DELETE RESTRICT
             );
             DROP INDEX IF EXISTS idx_volume_single_writer;
             CREATE INDEX IF NOT EXISTS idx_volume_writer_lookup
               ON vm_volume_attachments(volume_id) WHERE mode = 'read_write';
             CREATE TABLE IF NOT EXISTS usage_outbox (
               id TEXT PRIMARY KEY,
               api_key_id TEXT NOT NULL,
               owner_key TEXT NOT NULL,
               host_id TEXT NOT NULL,
               vm_id TEXT NOT NULL,
               kind TEXT NOT NULL,
               seconds REAL,
               duration_ms INTEGER,
               window_start TEXT NOT NULL,
               window_end TEXT NOT NULL,
               created_at TEXT NOT NULL,
               sent INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS audit_outbox (
               id TEXT PRIMARY KEY,
               api_key_id TEXT NOT NULL,
               owner_key TEXT NOT NULL,
               host_id TEXT NOT NULL,
               vm_id TEXT,
               action TEXT NOT NULL,
               outcome TEXT NOT NULL,
               detail TEXT,
               created_at TEXT NOT NULL,
               sent INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS billing_watermark (
               vm_id TEXT PRIMARY KEY,
               last_billed_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS billing_runtime_end (
               vm_id TEXT PRIMARY KEY,
               ended_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS snapshots (
               path TEXT PRIMARY KEY NOT NULL,
               snapshot_id TEXT UNIQUE,
               overlay_path TEXT,
               host_id TEXT NOT NULL,
               owner_key TEXT,
               api_key_id TEXT,
               vm_id TEXT NOT NULL,
               ephemeral_owner_vm_id TEXT,
               memory_mib INTEGER,
               vcpus INTEGER,
               kernel_path TEXT,
               rootfs_path TEXT,
               rootfs_read_only INTEGER,
               cmdline TEXT,
               content_digest TEXT,
               size_bytes INTEGER,
               created_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS vm_quota_reservations (
               id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               expires_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS shares (
               id TEXT PRIMARY KEY NOT NULL,
               slug TEXT NOT NULL UNIQUE,
               owner_key TEXT NOT NULL,
               vm_id TEXT NOT NULL,
               guest_port INTEGER NOT NULL CHECK (guest_port BETWEEN 1 AND 65535),
               visibility TEXT NOT NULL CHECK (visibility IN ('public', 'private')),
               token_version INTEGER NOT NULL DEFAULT 0,
               revoked_at TEXT,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS artifacts (
               artifact_id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               host_id TEXT NOT NULL,
               storage_locator TEXT NOT NULL UNIQUE,
               kind TEXT NOT NULL CHECK (kind IN ('vm_snapshot','memory','disk','kernel','rootfs','agent')),
               status TEXT NOT NULL CHECK (status IN ('staging','available','deleting','corrupt')),
               content_digest TEXT NOT NULL,
               size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
               immutable_image_digest TEXT NOT NULL,
               agent_digest TEXT NOT NULL,
               boot_manifest_digest TEXT NOT NULL,
               parent_artifact_id TEXT REFERENCES artifacts(artifact_id) ON DELETE RESTRICT,
               source_vm_id TEXT,
               creation_revision INTEGER NOT NULL CHECK (creation_revision > 0),
               integrity_manifest_digest TEXT NOT NULL,
               chunk_size_bytes INTEGER NOT NULL CHECK (chunk_size_bytes > 0),
               chunk_count INTEGER NOT NULL CHECK (chunk_count > 0),
               replication_state TEXT NOT NULL CHECK (replication_state IN ('pending','ready','degraded')),
               reference_count INTEGER NOT NULL DEFAULT 0 CHECK (reference_count >= 0),
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS artifact_replicas (
               artifact_id TEXT NOT NULL,
               owner_key TEXT NOT NULL,
               host_id TEXT NOT NULL,
               failure_domain TEXT NOT NULL,
               storage_locator TEXT NOT NULL UNIQUE,
               status TEXT NOT NULL CHECK (status IN ('staging','available','corrupt','deleting')),
               content_digest TEXT NOT NULL,
               size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
               integrity_manifest_digest TEXT NOT NULL,
               verified_at TEXT,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL,
               PRIMARY KEY (artifact_id, host_id),
               FOREIGN KEY (artifact_id) REFERENCES artifacts(artifact_id) ON DELETE CASCADE
             );
             CREATE TABLE IF NOT EXISTS branches (
               branch_id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               name TEXT NOT NULL,
               head_artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id) ON DELETE RESTRICT,
               source_vm_id TEXT,
               source_branch_id TEXT REFERENCES branches(branch_id) ON DELETE SET NULL,
               revision INTEGER NOT NULL CHECK (revision > 0),
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL,
               UNIQUE(owner_key, name)
             );
             CREATE TABLE IF NOT EXISTS hibernations (
               vm_id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               snapshot_path TEXT NOT NULL REFERENCES snapshots(path) ON DELETE RESTRICT,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS vm_egress_policies (
               vm_id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               revision INTEGER NOT NULL CHECK (revision > 0),
               allowlist_json TEXT NOT NULL,
               allow_existing INTEGER NOT NULL DEFAULT 0,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS vm_idle_policies (
               vm_id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               idle_timeout_secs INTEGER NOT NULL CHECK (idle_timeout_secs > 0),
               updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS snapshot_lineage (
               snapshot_id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               parent_snapshot_id TEXT,
               name TEXT,
               created_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS vm_snapshot_heads (
               vm_id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               snapshot_id TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS snapshot_lineage_parent
               ON snapshot_lineage(parent_snapshot_id);
             CREATE INDEX IF NOT EXISTS vm_snapshot_heads_snapshot
               ON vm_snapshot_heads(snapshot_id);
             CREATE INDEX IF NOT EXISTS usage_outbox_unsent ON usage_outbox(sent);
             CREATE INDEX IF NOT EXISTS audit_outbox_unsent ON audit_outbox(sent);
             CREATE INDEX IF NOT EXISTS usage_outbox_window_end ON usage_outbox(window_end);
             CREATE INDEX IF NOT EXISTS audit_outbox_created_at ON audit_outbox(created_at);
             CREATE INDEX IF NOT EXISTS shares_owner ON shares(owner_key, created_at DESC);
             CREATE INDEX IF NOT EXISTS shares_vm ON shares(vm_id);
             CREATE INDEX IF NOT EXISTS artifacts_owner_created
               ON artifacts(owner_key, created_at DESC);
             CREATE INDEX IF NOT EXISTS artifacts_parent ON artifacts(parent_artifact_id);
             CREATE INDEX IF NOT EXISTS artifact_replicas_artifact_status
               ON artifact_replicas(artifact_id, status);
             CREATE INDEX IF NOT EXISTS artifact_replicas_failure_domain
               ON artifact_replicas(failure_domain, status);
             CREATE INDEX IF NOT EXISTS branches_owner_created
               ON branches(owner_key, created_at DESC);
             CREATE INDEX IF NOT EXISTS branches_head ON branches(head_artifact_id);
             CREATE INDEX IF NOT EXISTS hibernations_snapshot_path
               ON hibernations(snapshot_path);
             CREATE INDEX IF NOT EXISTS hibernations_owner
               ON hibernations(owner_key, updated_at DESC);
             CREATE INDEX IF NOT EXISTS vm_egress_policies_owner
               ON vm_egress_policies(owner_key, updated_at DESC);
             CREATE INDEX IF NOT EXISTS vm_quota_reservations_owner_expiry
               ON vm_quota_reservations(owner_key, expires_at);",
        )?;
        ensure_column(&conn, "executions", "owner_key", "TEXT")?;
        ensure_column(&conn, "executions", "vm_created_at", "TEXT")?;
        ensure_column(&conn, "vms", "owner_key", "TEXT")?;
        ensure_column(&conn, "vms", "api_key_id", "TEXT")?;
        ensure_column(&conn, "vms", "revision", "INTEGER NOT NULL DEFAULT 1")?;
        ensure_column(&conn, "vms", "startup_path", "TEXT")?;
        ensure_column(
            &conn,
            "vms",
            "rootfs_read_only",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(&conn, "vms", "runtime_overlay_path", "TEXT")?;
        ensure_column(&conn, "vms", "runtime_jail_path", "TEXT")?;
        ensure_column(&conn, "vms", "runtime_artifact_paths", "TEXT")?;
        ensure_column(&conn, "snapshots", "memory_mib", "INTEGER")?;
        ensure_column(&conn, "snapshots", "overlay_path", "TEXT")?;
        ensure_column(&conn, "images", "prewarm", "TEXT")?;
        ensure_column(&conn, "volumes", "init_fingerprint", "TEXT")?;
        ensure_column(&conn, "volumes", "backing_key", "TEXT")?;
        ensure_column(&conn, "vm_volume_attachments", "backing_key", "TEXT")?;
        // Before this column, only the operator image builder and peer
        // localization registered images; peer localization always writes
        // `peer-<artifact id>:immutable` under `peer-boot-inputs/`. Carry the
        // builder's rows forward once, in the same transaction that adds the
        // column, and leave anything with either peer marker unmarked.
        if !has_column(&conn, "images", "operator_base")? {
            let tx = conn.unchecked_transaction()?;
            tx.execute(
                "ALTER TABLE images ADD COLUMN operator_base INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
            tx.execute(
                "UPDATE images SET operator_base = 1
                  WHERE name NOT LIKE 'peer-%'
                    AND rootfs_path NOT LIKE '%peer-boot-inputs%'",
                [],
            )?;
            tx.commit()?;
        }
        // Every create counts its tenant's active VMs; without this the count
        // read the whole table, deleted VMs included, under the store lock.
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS vms_owner_status ON vms(owner_key, status);
             CREATE INDEX IF NOT EXISTS executions_vm_created ON executions(vm_id, created_at);
             CREATE INDEX IF NOT EXISTS executions_updated ON executions(updated_at);",
        )?;
        ensure_column(&conn, "snapshots", "vcpus", "INTEGER")?;
        ensure_column(&conn, "snapshots", "kernel_path", "TEXT")?;
        ensure_column(&conn, "snapshots", "rootfs_path", "TEXT")?;
        ensure_column(&conn, "snapshots", "rootfs_read_only", "INTEGER")?;
        ensure_column(&conn, "snapshots", "cmdline", "TEXT")?;
        ensure_column(&conn, "snapshots", "content_digest", "TEXT")?;
        ensure_column(&conn, "snapshots", "snapshot_id", "TEXT")?;
        ensure_column(&conn, "hosts", "boot_session_id", "TEXT")?;
        ensure_column(&conn, "hosts", "peer_certificate_sha256", "TEXT")?;
        ensure_column(&conn, "snapshots", "size_bytes", "INTEGER")?;
        ensure_column(&conn, "snapshots", "allocated_bytes", "INTEGER")?;
        ensure_column(&conn, "snapshots", "ephemeral_owner_vm_id", "TEXT")?;
        ensure_column(
            &conn,
            "vm_fork_operations",
            "target_boot_session_id",
            "TEXT",
        )?;
        migrate_fork_operations(&conn)?;
        // Retention pruning walks deleted VMs oldest first and checks that no
        // lease still points at each one.
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS vms_status_updated ON vms(status, updated_at);
             CREATE INDEX IF NOT EXISTS snapshots_ephemeral_owner
               ON snapshots(ephemeral_owner_vm_id) WHERE ephemeral_owner_vm_id IS NOT NULL;
             CREATE INDEX IF NOT EXISTS vm_fork_operations_updated
               ON vm_fork_operations(status, updated_at);",
        )?;
        ensure_column(&conn, "images", "source_digest", "TEXT")?;
        ensure_column(&conn, "images", "rootfs_digest", "TEXT")?;
        ensure_column(&conn, "images", "agent_digest", "TEXT")?;
        ensure_column(&conn, "images", "provenance_key_digest", "TEXT")?;
        ensure_column(&conn, "images", "provenance_verified_at", "TEXT")?;
        // Existing records predate authenticated boot metadata. The empty
        // sentinel is intentionally unusable by restore and forces a fresh
        // snapshot rather than inventing trust during migration.
        ensure_column(
            &conn,
            "artifacts",
            "boot_manifest_digest",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        {
            let mut statement =
                conn.prepare("SELECT path FROM snapshots WHERE snapshot_id IS NULL")?;
            let legacy_paths = statement
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            drop(statement);
            for path in legacy_paths {
                conn.execute(
                    "UPDATE snapshots SET snapshot_id = ?1 WHERE path = ?2 AND snapshot_id IS NULL",
                    params![Uuid::new_v4().to_string(), path],
                )?;
            }
        }
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS snapshots_public_id ON snapshots(snapshot_id)",
            [],
        )?;
        conn.execute(
            "UPDATE snapshots SET rootfs_read_only = 1 WHERE rootfs_read_only IS NULL",
            [],
        )?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ssh_keys_fingerprint_active ON ssh_keys (fingerprint, is_active)",
            [],
        )?;
        // Revocation is part of the same SQLite statement as terminal state or
        // UUID release, including retention deletes and explicit rollback deletes.
        conn.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS revoke_shares_on_vm_delete
             BEFORE DELETE ON vms BEGIN
               UPDATE shares SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
                                 updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                WHERE vm_id = OLD.id AND revoked_at IS NULL;
             END;
             CREATE TRIGGER IF NOT EXISTS delete_policy_on_terminal_vm
             AFTER UPDATE OF status ON vms WHEN NEW.status IN ('stopped','error') BEGIN
               DELETE FROM vm_egress_policies WHERE vm_id = NEW.id AND owner_key = OLD.owner_key;
             END;
             CREATE TRIGGER IF NOT EXISTS delete_policy_on_vm_removal
             AFTER DELETE ON vms BEGIN
               DELETE FROM vm_egress_policies WHERE vm_id = OLD.id AND owner_key = OLD.owner_key;
             END;
             CREATE TRIGGER IF NOT EXISTS revoke_shares_on_vm_stop
             AFTER UPDATE OF status ON vms WHEN NEW.status = 'stopped' BEGIN
               UPDATE shares SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
                                 updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                WHERE vm_id = NEW.id AND revoked_at IS NULL;
             END;",
        )?;
        // Secret values are stored only as AES-256-GCM ciphertext under a key
        // that is never in this database; see taritd's vault module.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS secrets (
               owner_key TEXT NOT NULL,
               name TEXT NOT NULL,
               version INTEGER NOT NULL CHECK (version > 0),
               nonce BLOB NOT NULL,
               ciphertext BLOB NOT NULL,
               hosts_json TEXT NOT NULL,
               header TEXT NOT NULL,
               format TEXT NOT NULL,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL,
               PRIMARY KEY (owner_key, name)
             );
             CREATE TABLE IF NOT EXISTS vm_credentials (
               vm_id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               secrets_json TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS egress_ca (
               id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
               cert_pem TEXT NOT NULL,
               nonce BLOB NOT NULL,
               key_ciphertext BLOB NOT NULL,
               created_at TEXT NOT NULL
             );
             CREATE TRIGGER IF NOT EXISTS delete_credentials_on_terminal_vm
             AFTER UPDATE OF status ON vms WHEN NEW.status IN ('stopped','error') BEGIN
               DELETE FROM vm_credentials WHERE vm_id = NEW.id AND owner_key = OLD.owner_key;
             END;
             CREATE TRIGGER IF NOT EXISTS delete_credentials_on_vm_removal
             AFTER DELETE ON vms BEGIN
               DELETE FROM vm_credentials WHERE vm_id = OLD.id AND owner_key = OLD.owner_key;
             END;",
        )?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vm_egress_exit (
               vm_id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               exit TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE TRIGGER IF NOT EXISTS delete_exit_on_terminal_vm
             AFTER UPDATE OF status ON vms WHEN NEW.status IN ('stopped','error') BEGIN
               DELETE FROM vm_egress_exit WHERE vm_id = NEW.id;
             END;
             CREATE TRIGGER IF NOT EXISTS delete_exit_on_vm_removal
             AFTER DELETE ON vms BEGIN
               DELETE FROM vm_egress_exit WHERE vm_id = OLD.id;
             END;",
        )?;
        // Creates whose VM may exist without the settings they asked for: a
        // row from before the VM boots until its setup is done or the VM is
        // removed. One left by a crash names a VM to remove at startup.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS create_operations (
               vm_id TEXT PRIMARY KEY NOT NULL,
               started_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS batch_fork_captures (
               snapshot_id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL
             );",
        )?;
        // Guests given the egress proxy's hosts entries and CA, until they are
        // removed again: what to clean in a guest that lost its bindings
        // while it was not running, across restarts.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vm_proxy_guest_setup (
               vm_id TEXT PRIMARY KEY NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE TRIGGER IF NOT EXISTS delete_proxy_guest_setup_on_terminal_vm
             AFTER UPDATE OF status ON vms WHEN NEW.status IN ('stopped','error') BEGIN
               DELETE FROM vm_proxy_guest_setup WHERE vm_id = NEW.id;
             END;
             CREATE TRIGGER IF NOT EXISTS delete_proxy_guest_setup_on_vm_removal
             AFTER DELETE ON vms BEGIN
               DELETE FROM vm_proxy_guest_setup WHERE vm_id = OLD.id;
             END;",
        )?;
        // Every status a tenant's VM takes is recorded in the same statement
        // that writes it, so the event feed cannot miss or invent a change.
        // A warm VM appears to its tenant when it is claimed.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vm_events (
               seq INTEGER PRIMARY KEY AUTOINCREMENT,
               owner_key TEXT NOT NULL,
               vm_id TEXT NOT NULL,
               status TEXT NOT NULL,
               previous_status TEXT,
               at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS vm_events_owner_seq ON vm_events(owner_key, seq);
             CREATE TRIGGER IF NOT EXISTS record_vm_created
             AFTER INSERT ON vms WHEN NEW.owner_key IS NOT NULL BEGIN
               INSERT INTO vm_events (owner_key, vm_id, status, previous_status, at)
               VALUES (NEW.owner_key, NEW.id, NEW.status, NULL, NEW.updated_at);
             END;
             CREATE TRIGGER IF NOT EXISTS record_vm_status
             AFTER UPDATE OF status, owner_key ON vms
             WHEN NEW.owner_key IS NOT NULL
              AND (OLD.status IS NOT NEW.status OR OLD.owner_key IS NOT NEW.owner_key) BEGIN
               INSERT INTO vm_events (owner_key, vm_id, status, previous_status, at)
               VALUES (NEW.owner_key, NEW.id, NEW.status,
                       CASE WHEN OLD.owner_key IS NEW.owner_key THEN OLD.status END,
                       NEW.updated_at);
             END;",
        )?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vm_env (
               vm_id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               env_json TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE TRIGGER IF NOT EXISTS delete_env_on_terminal_vm
             AFTER UPDATE OF status ON vms WHEN NEW.status IN ('stopped','error') BEGIN
               DELETE FROM vm_env WHERE vm_id = NEW.id AND owner_key = OLD.owner_key;
             END;
             CREATE TRIGGER IF NOT EXISTS delete_env_on_vm_removal
             AFTER DELETE ON vms BEGIN
               DELETE FROM vm_env WHERE vm_id = OLD.id AND owner_key = OLD.owner_key;
             END;",
        )?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vm_labels (
               vm_id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               labels_json TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS vm_labels_owner ON vm_labels(owner_key);
             CREATE TRIGGER IF NOT EXISTS delete_labels_on_vm_removal
             AFTER DELETE ON vms BEGIN
               DELETE FROM vm_labels WHERE vm_id = OLD.id AND owner_key = OLD.owner_key;
             END;",
        )?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vm_recording (
               vm_id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               pty_input INTEGER NOT NULL DEFAULT 0,
               updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS recordings (
               id TEXT PRIMARY KEY NOT NULL,
               vm_id TEXT NOT NULL,
               owner_key TEXT NOT NULL,
               kind TEXT NOT NULL,
               summary TEXT NOT NULL,
               started_at TEXT NOT NULL,
               ended_at TEXT,
               bytes INTEGER NOT NULL DEFAULT 0,
               truncated INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS recordings_vm_started ON recordings(vm_id, started_at DESC);
             CREATE TRIGGER IF NOT EXISTS stop_recording_on_terminal_vm
             AFTER UPDATE OF status ON vms WHEN NEW.status IN ('stopped','error') BEGIN
               DELETE FROM vm_recording WHERE vm_id = NEW.id;
             END;",
        )?;
        ensure_column(
            &conn,
            "vm_recording",
            "pty_input",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        // A watermark represents an open live-runtime interval, not VM age.
        // Triggers couple its creation to the durable status publication, across
        // all writers and retries. Paused/suspended VMMs retain their interval.
        // Inactive transitions atomically settle any unconsumed interval before
        // clearing it, including startup recovery and administrative writers.
        // A previously frozen death boundary wins over the observation time.
        // The shape a runtime window was billed at; the triggers below write it.
        ensure_column(&conn, "usage_outbox", "memory_mib", "INTEGER")?;
        ensure_column(&conn, "usage_outbox", "vcpus", "INTEGER")?;
        conn.execute_batch(
            "SAVEPOINT migrate_runtime_triggers;
             CREATE TRIGGER IF NOT EXISTS start_runtime_on_vm_insert
             AFTER INSERT ON vms WHEN NEW.status IN ('running','paused','suspended') BEGIN
               INSERT OR REPLACE INTO billing_watermark VALUES (NEW.id, NEW.updated_at);
             END;
             CREATE TRIGGER IF NOT EXISTS start_runtime_on_vm_activation
             AFTER UPDATE OF status ON vms
             WHEN NEW.status IN ('running','paused','suspended')
              AND OLD.status NOT IN ('running','paused','suspended') BEGIN
               INSERT OR REPLACE INTO billing_watermark VALUES (NEW.id, NEW.updated_at);
             END;
             DROP TRIGGER IF EXISTS clear_runtime_end_on_watermark_delete;
             CREATE TRIGGER clear_runtime_end_on_watermark_delete
             AFTER DELETE ON billing_watermark
             WHEN NOT EXISTS (SELECT 1 FROM vms WHERE id = OLD.vm_id
                              AND status IN ('running','paused','suspended')) BEGIN
               DELETE FROM billing_runtime_end WHERE vm_id = OLD.vm_id;
             END;
             DROP TRIGGER IF EXISTS clear_runtime_on_vm_inactive;
             DROP TRIGGER IF EXISTS clear_runtime_on_vm_delete;
             DROP TRIGGER IF EXISTS finalize_runtime_on_vm_inactive;
             CREATE TRIGGER finalize_runtime_on_vm_inactive
             AFTER UPDATE OF status ON vms
             WHEN NEW.status NOT IN ('running','paused','suspended') BEGIN
               INSERT INTO usage_outbox
                 (id, api_key_id, owner_key, host_id, vm_id, kind, memory_mib, vcpus, seconds,
                  window_start, window_end, created_at)
               SELECT lower(hex(randomblob(16))), OLD.api_key_id, OLD.owner_key,
                      OLD.host_id, OLD.id, 'vm_runtime', OLD.memory_mib, OLD.vcpus,
                      round((julianday(COALESCE(e.ended_at, NEW.updated_at)) -
                             julianday(w.last_billed_at)) * 86400000) / 1000.0,
                      w.last_billed_at, COALESCE(e.ended_at, NEW.updated_at),
                      NEW.updated_at
                 FROM billing_watermark w
                 LEFT JOIN billing_runtime_end e ON e.vm_id = w.vm_id
                WHERE w.vm_id = OLD.id AND OLD.api_key_id IS NOT NULL
                  AND OLD.owner_key IS NOT NULL
                  AND julianday(COALESCE(e.ended_at, NEW.updated_at)) > julianday(w.last_billed_at);
               DELETE FROM billing_watermark WHERE vm_id = NEW.id;
               DELETE FROM billing_runtime_end WHERE vm_id = NEW.id;
             END;
             DROP TRIGGER IF EXISTS finalize_runtime_on_vm_delete;
             CREATE TRIGGER finalize_runtime_on_vm_delete
             BEFORE DELETE ON vms BEGIN
               INSERT INTO usage_outbox
                 (id, api_key_id, owner_key, host_id, vm_id, kind, memory_mib, vcpus, seconds,
                  window_start, window_end, created_at)
               SELECT lower(hex(randomblob(16))), OLD.api_key_id, OLD.owner_key,
                      OLD.host_id, OLD.id, 'vm_runtime', OLD.memory_mib, OLD.vcpus,
                      round((julianday(COALESCE(e.ended_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))) -
                             julianday(w.last_billed_at)) * 86400000) / 1000.0,
                      w.last_billed_at, COALESCE(e.ended_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                      strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 FROM billing_watermark w
                 LEFT JOIN billing_runtime_end e ON e.vm_id = w.vm_id
                WHERE w.vm_id = OLD.id AND OLD.api_key_id IS NOT NULL
                  AND OLD.owner_key IS NOT NULL
                  AND julianday(COALESCE(e.ended_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))) > julianday(w.last_billed_at);
               DELETE FROM billing_watermark WHERE vm_id = OLD.id;
               DELETE FROM billing_runtime_end WHERE vm_id = OLD.id;
             END;
             UPDATE vms SET status = status
              WHERE status NOT IN ('running','paused','suspended')
                AND id IN (SELECT vm_id FROM billing_watermark);
             RELEASE migrate_runtime_triggers;",
        )?;
        // Upgrade/readoption of an existing live VM without a watermark starts
        // at observation time. Its historical runtime is unknown; never infer
        // it from created_at (which may predate many hibernations).
        conn.execute(
            "INSERT OR IGNORE INTO billing_watermark (vm_id, last_billed_at)
             SELECT id, ?1 FROM vms WHERE status IN ('running','paused','suspended')
               AND NOT EXISTS (SELECT 1 FROM billing_runtime_end WHERE vm_id = vms.id)",
            params![Timestamp::now().to_rfc3339()],
        )?;
        Ok(Self { conn })
    }

    /// The log to sync for what must survive the host losing power right after
    /// its commit. `None` for a store in memory.
    pub fn commit_log(&self) -> Option<CommitLog> {
        // SQLite's own absolute name of the database, next to which it keeps
        // the log.
        let database = self.conn.path().filter(|path| !path.is_empty())?;
        Some(CommitLog {
            path: PathBuf::from(format!("{database}-wal")),
        })
    }

    /// Leave checkpoints to a [`Checkpointer`]. By default SQLite checkpoints
    /// inside the commit that fills the write-ahead log, which then syncs the
    /// log and the database while its caller holds the store. That stays as a
    /// backstop at a size the checkpointer normally keeps the log well below.
    pub fn defer_checkpoints(&self) -> Result<(), StoreError> {
        self.conn
            .pragma_update(None, "wal_autocheckpoint", CHECKPOINT_BACKSTOP_PAGES)?;
        Ok(())
    }

    /// Run `writes`, each one statement, in a single transaction: one commit
    /// for all of them instead of one each. A write that fails by itself
    /// leaves the others in place. On `Err` none of them is stored.
    pub fn in_one_transaction<T>(&self, writes: impl FnOnce(&Self) -> T) -> Result<T, StoreError> {
        let transaction = self.conn.unchecked_transaction()?;
        let result = writes(self);
        // Running out of disk or memory makes SQLite roll the whole
        // transaction back by itself, including writes that had succeeded.
        if self.conn.is_autocommit() {
            return Err(StoreError::Conflict(
                "SQLite rolled back a batch of writes".into(),
            ));
        }
        transaction.commit()?;
        Ok(result)
    }

    pub fn insert_vm(&self, vm: &VmRecord) -> Result<(), StoreError> {
        let changed = self
            .conn
            .prepare_cached(
                "INSERT INTO vms (
              id, host_id, owner_key, api_key_id, status, revision, startup_path, memory_mib,
              vcpus, kernel_path, rootfs_path, rootfs_read_only, cmdline, runtime_overlay_path,
              runtime_jail_path, runtime_artifact_paths, socket_path, pid, created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)
             ON CONFLICT(id) DO UPDATE SET
               owner_key = excluded.owner_key,
               api_key_id = excluded.api_key_id,
               status = excluded.status,
               revision = excluded.revision,
               startup_path = excluded.startup_path,
               memory_mib = excluded.memory_mib,
               vcpus = excluded.vcpus,
               kernel_path = excluded.kernel_path,
               rootfs_path = excluded.rootfs_path,
               rootfs_read_only = excluded.rootfs_read_only,
               cmdline = excluded.cmdline,
               runtime_overlay_path = excluded.runtime_overlay_path,
               runtime_jail_path = excluded.runtime_jail_path,
               runtime_artifact_paths = excluded.runtime_artifact_paths,
               socket_path = excluded.socket_path,
               pid = excluded.pid,
               updated_at = excluded.updated_at
             WHERE vms.host_id = excluded.host_id
               AND vms.created_at = excluded.created_at
               AND vms.revision < excluded.revision",
            )?
            .execute(params![
                vm.id.to_string(),
                vm.host_id,
                vm.owner_key,
                vm.api_key_id,
                vm.status.as_str(),
                u64_to_sql_i64(vm.revision)?,
                vm.startup_path.map(VmStartupPath::as_str),
                vm.memory_mib,
                vm.vcpus,
                vm.kernel_path,
                vm.rootfs_path,
                vm.rootfs_read_only,
                vm.cmdline,
                vm.runtime_layout
                    .as_ref()
                    .and_then(|layout| layout.overlay_path.as_deref()),
                vm.runtime_layout
                    .as_ref()
                    .and_then(|layout| layout.jail_path.as_deref()),
                vm.runtime_layout
                    .as_ref()
                    .map(|layout| serde_json::to_string(&layout.artifact_paths))
                    .transpose()
                    .map_err(|error| StoreError::Conflict(format!(
                        "encode VM runtime artifact paths: {error}"
                    )))?,
                vm.socket_path,
                vm.pid,
                vm.created_at.to_rfc3339(),
                vm.updated_at.to_rfc3339(),
            ])?;
        if changed == 0 {
            let current = self.get_vm(vm.id)?;
            if current.host_id != vm.host_id || current.created_at != vm.created_at {
                return Err(StoreError::Conflict(format!(
                    "VM {} belongs to another resource incarnation",
                    vm.id
                )));
            }
            if current.revision == vm.revision && current != *vm {
                return Err(StoreError::Conflict(format!(
                    "VM {} has two different records at revision {}",
                    vm.id, vm.revision
                )));
            }
            // A strictly newer durable record already won. Treat the delayed
            // write as an idempotent no-op instead of regressing it.
        }
        Ok(())
    }

    pub fn get_vm(&self, id: Uuid) -> Result<VmRecord, StoreError> {
        self.conn
            .prepare_cached(
                "SELECT id, host_id, owner_key, api_key_id, status, revision, startup_path,
                        memory_mib, vcpus, kernel_path, rootfs_path, rootfs_read_only, cmdline,
                        runtime_overlay_path, runtime_jail_path, runtime_artifact_paths,
                        socket_path, pid, created_at, updated_at
                 FROM vms WHERE id = ?1",
            )?
            .query_row(params![id.to_string()], row_to_vm)
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    /// Record ownership of a node-local snapshot file. `INSERT OR REPLACE` so a
    /// path that is re-snapshotted keeps a single current owner record.
    /// `OR REPLACE` would also delete another row holding the same unique
    /// `snapshot_id`, so a row of another owner makes the insert fail instead.
    pub fn insert_snapshot(&self, snap: &SnapshotRecord) -> Result<(), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let id_owner = tx
            .query_row(
                "SELECT owner_key FROM snapshots WHERE snapshot_id = ?1 AND path <> ?2",
                params![snap.snapshot_id.to_string(), snap.path],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?;
        if id_owner.is_some_and(|owner| owner != snap.owner_key) {
            return Err(StoreError::Conflict(
                "snapshot identity belongs to another tenant".into(),
            ));
        }
        tx.execute(
            "INSERT OR REPLACE INTO snapshots (
               path, overlay_path, host_id, owner_key, api_key_id, vm_id, ephemeral_owner_vm_id, memory_mib, vcpus,
               kernel_path, rootfs_path, rootfs_read_only, cmdline, content_digest, size_bytes,
               created_at, snapshot_id, allocated_bytes
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
            params![
                snap.path,
                snap.overlay_path,
                snap.host_id,
                snap.owner_key,
                snap.api_key_id,
                snap.vm_id.to_string(),
                snap.ephemeral_owner_vm_id.map(|id| id.to_string()),
                snap.memory_mib,
                snap.vcpus,
                snap.kernel_path,
                snap.rootfs_path,
                snap.rootfs_read_only,
                snap.cmdline,
                snap.content_digest,
                snap.size_bytes.map(u64_to_sql_i64).transpose()?,
                snap.created_at.to_rfc3339(),
                snap.snapshot_id.to_string(),
                snap.allocated_bytes.map(u64_to_sql_i64).transpose()?,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Look up the ownership record for a snapshot path, if one exists.
    pub fn get_snapshot(&self, path: &str) -> Result<Option<SnapshotRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT path, overlay_path, host_id, owner_key, api_key_id, vm_id, ephemeral_owner_vm_id, memory_mib, vcpus,
                        kernel_path, rootfs_path, rootfs_read_only, cmdline, content_digest,
                        size_bytes, created_at, snapshot_id, allocated_bytes
                 FROM snapshots WHERE path = ?1",
                params![path],
                row_to_snapshot,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn get_snapshot_by_id(
        &self,
        snapshot_id: Uuid,
    ) -> Result<Option<SnapshotRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT path, overlay_path, host_id, owner_key, api_key_id, vm_id, ephemeral_owner_vm_id, memory_mib, vcpus,
                        kernel_path, rootfs_path, rootfs_read_only, cmdline, content_digest,
                        size_bytes, created_at, snapshot_id, allocated_bytes
                 FROM snapshots WHERE snapshot_id = ?1",
                params![snapshot_id.to_string()],
                row_to_snapshot,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn list_snapshots(&self) -> Result<Vec<SnapshotRecord>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT path, overlay_path, host_id, owner_key, api_key_id, vm_id, ephemeral_owner_vm_id, memory_mib, vcpus,
                    kernel_path, rootfs_path, rootfs_read_only, cmdline, content_digest,
                    size_bytes, created_at, snapshot_id, allocated_bytes
             FROM snapshots",
        )?;
        let snapshots = statement
            .query_map([], row_to_snapshot)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)?;
        Ok(snapshots)
    }

    pub fn list_ephemeral_snapshots_for_vm(
        &self,
        vm_id: Uuid,
    ) -> Result<Vec<SnapshotRecord>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT path, overlay_path, host_id, owner_key, api_key_id, vm_id, ephemeral_owner_vm_id, memory_mib, vcpus,
                    kernel_path, rootfs_path, rootfs_read_only, cmdline, content_digest,
                    size_bytes, created_at, snapshot_id, allocated_bytes
             FROM snapshots WHERE ephemeral_owner_vm_id = ?1",
        )?;
        let snapshots = statement
            .query_map(params![vm_id.to_string()], row_to_snapshot)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)?;
        Ok(snapshots)
    }

    /// Hibernation-owned images no durable binding still needs. Live-fork
    /// images have a different source VM and must survive their child's wake.
    pub fn list_unbound_hibernation_snapshots_for_vm(
        &self,
        vm_id: Uuid,
    ) -> Result<Vec<SnapshotRecord>, StoreError> {
        let mut statement = self.conn.prepare(UNBOUND_HIBERNATION_SNAPSHOTS_QUERY)?;
        let snapshots = statement
            .query_map(params![vm_id.to_string()], row_to_snapshot)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(snapshots)
    }

    pub fn bind_snapshot_ephemeral_owner(&self, path: &str, vm_id: Uuid) -> Result<(), StoreError> {
        let changed = self.conn.execute(
            "UPDATE snapshots SET ephemeral_owner_vm_id = ?2
             WHERE path = ?1
               AND (ephemeral_owner_vm_id IS NULL OR ephemeral_owner_vm_id = ?2)",
            params![path, vm_id.to_string()],
        )?;
        if changed != 1 {
            return Err(StoreError::Conflict(
                "snapshot is missing or already has a lifecycle owner".into(),
            ));
        }
        Ok(())
    }

    pub fn delete_snapshot(&self, path: &str) -> Result<(), StoreError> {
        let changed = self
            .conn
            .execute("DELETE FROM snapshots WHERE path = ?1", params![path])?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn upsert_hibernation(&self, record: &HibernationRecord) -> Result<(), StoreError> {
        let changed = self.conn.execute(
            "INSERT INTO hibernations (vm_id, owner_key, snapshot_path, created_at, updated_at)
             VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(vm_id) DO UPDATE SET
               snapshot_path = excluded.snapshot_path,
               updated_at = excluded.updated_at
             WHERE hibernations.owner_key = excluded.owner_key",
            params![
                record.vm_id.to_string(),
                record.owner_key,
                record.snapshot_path,
                record.created_at.to_rfc3339(),
                record.updated_at.to_rfc3339(),
            ],
        )?;
        if changed != 1 {
            return Err(StoreError::Conflict(
                "hibernation belongs to another tenant".into(),
            ));
        }
        Ok(())
    }

    pub fn get_hibernation(
        &self,
        owner_key: &str,
        vm_id: Uuid,
    ) -> Result<HibernationRecord, StoreError> {
        self.conn
            .query_row(
                "SELECT vm_id, owner_key, snapshot_path, created_at, updated_at
                 FROM hibernations WHERE vm_id = ?1 AND owner_key = ?2",
                params![vm_id.to_string(), owner_key],
                row_to_hibernation,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    pub fn list_hibernations(&self) -> Result<Vec<HibernationRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT vm_id, owner_key, snapshot_path, created_at, updated_at
             FROM hibernations ORDER BY created_at, vm_id",
        )?;
        let records = stmt
            .query_map([], row_to_hibernation)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }

    pub fn delete_hibernation(
        &self,
        owner_key: &str,
        vm_id: Uuid,
    ) -> Result<HibernationRecord, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let record = tx
            .query_row(
                "SELECT vm_id, owner_key, snapshot_path, created_at, updated_at
                 FROM hibernations WHERE vm_id = ?1 AND owner_key = ?2",
                params![vm_id.to_string(), owner_key],
                row_to_hibernation,
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        let changed = tx.execute(
            "DELETE FROM hibernations WHERE vm_id = ?1 AND owner_key = ?2",
            params![vm_id.to_string(), owner_key],
        )?;
        if changed != 1 {
            return Err(StoreError::NotFound);
        }
        tx.commit()?;
        Ok(record)
    }

    /// Insert an immutable artifact. A parent artifact, when present, must be
    /// available and owned by the same tenant; its reference is acquired in
    /// the same transaction as the child row.
    pub fn insert_artifact(&self, artifact: &ArtifactRecord) -> Result<(), StoreError> {
        if artifact.reference_count != 0 {
            return Err(StoreError::Conflict(
                "new artifact reference_count must be zero".into(),
            ));
        }
        let tx = self.conn.unchecked_transaction()?;
        if let Some(existing) = tx
            .query_row(
                "SELECT artifact_id, owner_key, host_id, storage_locator, kind, status,
                        content_digest, size_bytes, immutable_image_digest, agent_digest,
                        boot_manifest_digest, parent_artifact_id, source_vm_id, creation_revision,
                        integrity_manifest_digest, chunk_size_bytes, chunk_count,
                        replication_state, reference_count, created_at, updated_at
                 FROM artifacts WHERE artifact_id = ?1 AND owner_key = ?2",
                params![artifact.artifact_id.to_string(), artifact.owner_key],
                row_to_artifact,
            )
            .optional()?
        {
            if same_immutable_artifact(&existing, artifact) {
                return Ok(());
            }
            return Err(StoreError::Conflict(
                "artifact id already exists with different content".into(),
            ));
        }
        if let Some(parent_id) = artifact.parent_artifact_id {
            let changed = tx.execute(
                "UPDATE artifacts SET reference_count = reference_count + 1, updated_at = ?3
                 WHERE artifact_id = ?1 AND owner_key = ?2 AND status = 'available'
                   AND replication_state = 'ready'",
                params![
                    parent_id.to_string(),
                    artifact.owner_key,
                    artifact.updated_at.to_rfc3339()
                ],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound);
            }
        }
        tx.execute(
            "INSERT INTO artifacts (
               artifact_id, owner_key, host_id, storage_locator, kind, status, content_digest,
               size_bytes, immutable_image_digest, agent_digest, boot_manifest_digest,
               parent_artifact_id, source_vm_id, creation_revision, integrity_manifest_digest,
               chunk_size_bytes, chunk_count,
               replication_state, reference_count, created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,0,?19,?20)",
            params![
                artifact.artifact_id.to_string(),
                artifact.owner_key,
                artifact.host_id,
                artifact.storage_locator,
                artifact.kind.as_str(),
                artifact.status.as_str(),
                artifact.content_digest,
                u64_to_sql_i64(artifact.size_bytes)?,
                artifact.immutable_image_digest,
                artifact.agent_digest,
                artifact.boot_manifest_digest,
                artifact.parent_artifact_id.map(|id| id.to_string()),
                artifact.source_vm_id.map(|id| id.to_string()),
                u64_to_sql_i64(artifact.creation_revision)?,
                artifact.integrity_manifest_digest,
                u64_to_sql_i64(artifact.chunk_size_bytes)?,
                u64_to_sql_i64(artifact.chunk_count)?,
                artifact.replication_state.as_str(),
                artifact.created_at.to_rfc3339(),
                artifact.updated_at.to_rfc3339(),
            ],
        )
        .map_err(|error| constraint_conflict(error, "artifact already exists"))?;
        let replica_status = match artifact.status {
            ArtifactStatus::Available => ArtifactReplicaStatus::Available,
            ArtifactStatus::Corrupt => ArtifactReplicaStatus::Corrupt,
            ArtifactStatus::Deleting => ArtifactReplicaStatus::Deleting,
            ArtifactStatus::Staging => ArtifactReplicaStatus::Staging,
        };
        tx.execute(
            "INSERT INTO artifact_replicas (
               artifact_id, owner_key, host_id, failure_domain, storage_locator, status,
               content_digest, size_bytes, integrity_manifest_digest, verified_at,
               created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![
                artifact.artifact_id.to_string(),
                artifact.owner_key,
                artifact.host_id,
                artifact.host_id,
                artifact.storage_locator,
                replica_status.as_str(),
                artifact.content_digest,
                u64_to_sql_i64(artifact.size_bytes)?,
                artifact.integrity_manifest_digest,
                if replica_status == ArtifactReplicaStatus::Available {
                    Some(artifact.updated_at.to_rfc3339())
                } else {
                    None
                },
                artifact.created_at.to_rfc3339(),
                artifact.updated_at.to_rfc3339(),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Add or update one physical replica, rejecting any metadata that does
    /// not exactly match the immutable logical artifact. Replication readiness
    /// is derived from verified available copies and distinct failure domains.
    pub fn upsert_artifact_replica(
        &self,
        replica: &ArtifactReplicaRecord,
        min_replicas: u64,
        min_failure_domains: u64,
    ) -> Result<ArtifactReplicationState, StoreError> {
        if min_replicas == 0 || min_failure_domains == 0 {
            return Err(StoreError::Conflict(
                "replication minima must be positive".into(),
            ));
        }
        let tx = self.conn.unchecked_transaction()?;
        let artifact = tx
            .query_row(
                "SELECT artifact_id, owner_key, host_id, storage_locator, kind, status,
                        content_digest, size_bytes, immutable_image_digest, agent_digest,
                        boot_manifest_digest, parent_artifact_id, source_vm_id, creation_revision,
                        integrity_manifest_digest, chunk_size_bytes, chunk_count,
                        replication_state, reference_count, created_at, updated_at
                 FROM artifacts WHERE artifact_id = ?1 AND owner_key = ?2",
                params![replica.artifact_id.to_string(), replica.owner_key],
                row_to_artifact,
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        if replica.content_digest != artifact.content_digest
            || replica.size_bytes != artifact.size_bytes
            || replica.integrity_manifest_digest != artifact.integrity_manifest_digest
        {
            return Err(StoreError::Conflict(
                "replica metadata does not match immutable artifact".into(),
            ));
        }
        if replica.status == ArtifactReplicaStatus::Available && replica.verified_at.is_none() {
            return Err(StoreError::Conflict(
                "available replica requires verified_at".into(),
            ));
        }
        tx.execute(
            "INSERT INTO artifact_replicas (
               artifact_id, owner_key, host_id, failure_domain, storage_locator, status,
               content_digest, size_bytes, integrity_manifest_digest, verified_at,
               created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
             ON CONFLICT(artifact_id, host_id) DO UPDATE SET
               failure_domain=excluded.failure_domain,
               storage_locator=excluded.storage_locator,
               status=excluded.status,
               content_digest=excluded.content_digest,
               size_bytes=excluded.size_bytes,
               integrity_manifest_digest=excluded.integrity_manifest_digest,
               verified_at=excluded.verified_at,
               updated_at=excluded.updated_at
             WHERE artifact_replicas.owner_key=excluded.owner_key",
            params![
                replica.artifact_id.to_string(),
                replica.owner_key,
                replica.host_id,
                replica.failure_domain,
                replica.storage_locator,
                replica.status.as_str(),
                replica.content_digest,
                u64_to_sql_i64(replica.size_bytes)?,
                replica.integrity_manifest_digest,
                replica.verified_at.map(|value| value.to_rfc3339()),
                replica.created_at.to_rfc3339(),
                replica.updated_at.to_rfc3339(),
            ],
        )
        .map_err(|error| constraint_conflict(error, "replica locator already exists"))?;
        let state = recompute_artifact_replication_sqlite(
            &tx,
            &replica.owner_key,
            replica.artifact_id,
            min_replicas,
            min_failure_domains,
            replica.updated_at,
        )?;
        tx.commit()?;
        Ok(state)
    }

    pub fn list_artifact_replicas(
        &self,
        owner_key: &str,
        artifact_id: Uuid,
    ) -> Result<Vec<ArtifactReplicaRecord>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT artifact_id, owner_key, host_id, failure_domain, storage_locator, status,
                    content_digest, size_bytes, integrity_manifest_digest, verified_at,
                    created_at, updated_at
             FROM artifact_replicas WHERE artifact_id = ?1 AND owner_key = ?2
             ORDER BY host_id",
        )?;
        let replicas = statement
            .query_map(
                params![artifact_id.to_string(), owner_key],
                row_to_artifact_replica,
            )?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)?;
        Ok(replicas)
    }

    pub fn get_artifact(
        &self,
        owner_key: &str,
        artifact_id: Uuid,
    ) -> Result<ArtifactRecord, StoreError> {
        self.conn
            .query_row(
                "SELECT artifact_id, owner_key, host_id, storage_locator, kind, status,
                        content_digest, size_bytes, immutable_image_digest, agent_digest,
                        boot_manifest_digest, parent_artifact_id, source_vm_id, creation_revision,
                        integrity_manifest_digest, chunk_size_bytes, chunk_count,
                        replication_state, reference_count, created_at, updated_at
                 FROM artifacts WHERE artifact_id = ?1 AND owner_key = ?2",
                params![artifact_id.to_string(), owner_key],
                row_to_artifact,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    pub fn list_artifacts(&self, owner_key: &str) -> Result<Vec<ArtifactRecord>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT artifact_id, owner_key, host_id, storage_locator, kind, status,
                    content_digest, size_bytes, immutable_image_digest, agent_digest,
                    boot_manifest_digest, parent_artifact_id, source_vm_id, creation_revision,
                    integrity_manifest_digest, chunk_size_bytes, chunk_count,
                    replication_state, reference_count, created_at, updated_at
             FROM artifacts WHERE owner_key = ?1 ORDER BY created_at DESC",
        )?;
        let artifacts = statement
            .query_map(params![owner_key], row_to_artifact)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)?;
        Ok(artifacts)
    }

    /// Create a tenant branch and acquire its head artifact reference atomically.
    pub fn insert_branch(&self, branch: &BranchRecord) -> Result<(), StoreError> {
        if branch.revision == 0 {
            return Err(StoreError::Conflict(
                "branch revision must be positive".into(),
            ));
        }
        let tx = self.conn.unchecked_transaction()?;
        if let Some(existing) = tx
            .query_row(
                "SELECT branch_id, owner_key, name, head_artifact_id, source_vm_id,
                        source_branch_id, revision, created_at, updated_at
                 FROM branches WHERE branch_id = ?1 AND owner_key = ?2",
                params![branch.branch_id.to_string(), branch.owner_key],
                row_to_branch,
            )
            .optional()?
        {
            if existing.name == branch.name
                && existing.head_artifact_id == branch.head_artifact_id
                && existing.source_vm_id == branch.source_vm_id
                && existing.source_branch_id == branch.source_branch_id
            {
                return Ok(());
            }
            return Err(StoreError::Conflict(
                "branch id already exists with different content".into(),
            ));
        }
        if let Some(source_branch_id) = branch.source_branch_id {
            let source_exists = tx.query_row(
                "SELECT EXISTS(
                   SELECT 1 FROM branches WHERE branch_id = ?1 AND owner_key = ?2
                 )",
                params![source_branch_id.to_string(), branch.owner_key],
                |row| row.get::<_, bool>(0),
            )?;
            if !source_exists {
                return Err(StoreError::NotFound);
            }
        }
        if let Some(source_vm_id) = branch.source_vm_id {
            let source_exists = tx.query_row(
                "SELECT EXISTS(
                   SELECT 1 FROM vms WHERE id = ?1 AND owner_key = ?2
                 )",
                params![source_vm_id.to_string(), branch.owner_key],
                |row| row.get::<_, bool>(0),
            )?;
            if !source_exists {
                return Err(StoreError::NotFound);
            }
        }
        let changed = tx.execute(
            "UPDATE artifacts SET reference_count = reference_count + 1, updated_at = ?3
             WHERE artifact_id = ?1 AND owner_key = ?2 AND status = 'available'
               AND replication_state = 'ready'",
            params![
                branch.head_artifact_id.to_string(),
                branch.owner_key,
                branch.updated_at.to_rfc3339()
            ],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        tx.execute(
            "INSERT INTO branches (
               branch_id, owner_key, name, head_artifact_id, source_vm_id, source_branch_id,
               revision, created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                branch.branch_id.to_string(),
                branch.owner_key,
                branch.name,
                branch.head_artifact_id.to_string(),
                branch.source_vm_id.map(|id| id.to_string()),
                branch.source_branch_id.map(|id| id.to_string()),
                u64_to_sql_i64(branch.revision)?,
                branch.created_at.to_rfc3339(),
                branch.updated_at.to_rfc3339(),
            ],
        )
        .map_err(|error| constraint_conflict(error, "branch id or name already exists"))?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_branch(&self, owner_key: &str, branch_id: Uuid) -> Result<BranchRecord, StoreError> {
        self.conn
            .query_row(
                "SELECT branch_id, owner_key, name, head_artifact_id, source_vm_id,
                        source_branch_id, revision, created_at, updated_at
                 FROM branches WHERE branch_id = ?1 AND owner_key = ?2",
                params![branch_id.to_string(), owner_key],
                row_to_branch,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    pub fn list_branches(&self, owner_key: &str) -> Result<Vec<BranchRecord>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT branch_id, owner_key, name, head_artifact_id, source_vm_id,
                    source_branch_id, revision, created_at, updated_at
             FROM branches WHERE owner_key = ?1 ORDER BY created_at DESC",
        )?;
        let branches = statement
            .query_map(params![owner_key], row_to_branch)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)?;
        Ok(branches)
    }

    /// Compare-and-swap a branch head and transfer the durable artifact
    /// reference in the same transaction.
    pub fn update_branch_head(
        &self,
        owner_key: &str,
        branch_id: Uuid,
        expected_revision: u64,
        new_head_artifact_id: Uuid,
        updated_at: Timestamp,
    ) -> Result<BranchRecord, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let current = tx
            .query_row(
                "SELECT branch_id, owner_key, name, head_artifact_id, source_vm_id,
                        source_branch_id, revision, created_at, updated_at
                 FROM branches WHERE branch_id = ?1 AND owner_key = ?2",
                params![branch_id.to_string(), owner_key],
                row_to_branch,
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        if current.revision != expected_revision {
            return Err(StoreError::Conflict(format!(
                "branch revision is {}, expected {expected_revision}",
                current.revision
            )));
        }

        if current.head_artifact_id != new_head_artifact_id {
            let acquired = tx.execute(
                "UPDATE artifacts SET reference_count = reference_count + 1, updated_at = ?3
                 WHERE artifact_id = ?1 AND owner_key = ?2 AND status = 'available'
                   AND replication_state = 'ready'",
                params![
                    new_head_artifact_id.to_string(),
                    owner_key,
                    updated_at.to_rfc3339()
                ],
            )?;
            if acquired == 0 {
                return Err(StoreError::NotFound);
            }
        }
        let next_revision = expected_revision
            .checked_add(1)
            .ok_or_else(|| StoreError::Conflict("branch revision overflow".into()))?;
        let changed = tx.execute(
            "UPDATE branches SET head_artifact_id = ?4, revision = ?5, updated_at = ?6
             WHERE branch_id = ?1 AND owner_key = ?2 AND revision = ?3",
            params![
                branch_id.to_string(),
                owner_key,
                u64_to_sql_i64(expected_revision)?,
                new_head_artifact_id.to_string(),
                u64_to_sql_i64(next_revision)?,
                updated_at.to_rfc3339(),
            ],
        )?;
        if changed != 1 {
            return Err(StoreError::Conflict("branch changed concurrently".into()));
        }
        if current.head_artifact_id != new_head_artifact_id {
            let released = tx.execute(
                "UPDATE artifacts SET reference_count = reference_count - 1, updated_at = ?3
                 WHERE artifact_id = ?1 AND owner_key = ?2 AND reference_count > 0",
                params![
                    current.head_artifact_id.to_string(),
                    owner_key,
                    updated_at.to_rfc3339()
                ],
            )?;
            if released != 1 {
                return Err(StoreError::Conflict(
                    "old branch head has no reference to release".into(),
                ));
            }
        }
        let updated = tx.query_row(
            "SELECT branch_id, owner_key, name, head_artifact_id, source_vm_id,
                    source_branch_id, revision, created_at, updated_at
             FROM branches WHERE branch_id = ?1",
            params![branch_id.to_string()],
            row_to_branch,
        )?;
        tx.commit()?;
        Ok(updated)
    }

    pub fn delete_branch(
        &self,
        owner_key: &str,
        branch_id: Uuid,
    ) -> Result<BranchRecord, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let branch = tx
            .query_row(
                "SELECT branch_id, owner_key, name, head_artifact_id, source_vm_id,
                        source_branch_id, revision, created_at, updated_at
                 FROM branches WHERE branch_id = ?1 AND owner_key = ?2",
                params![branch_id.to_string(), owner_key],
                row_to_branch,
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        tx.execute(
            "DELETE FROM branches WHERE branch_id = ?1 AND owner_key = ?2",
            params![branch_id.to_string(), owner_key],
        )?;
        let released = tx.execute(
            "UPDATE artifacts SET reference_count = reference_count - 1, updated_at = ?3
             WHERE artifact_id = ?1 AND owner_key = ?2 AND reference_count > 0",
            params![
                branch.head_artifact_id.to_string(),
                owner_key,
                Timestamp::now().to_rfc3339()
            ],
        )?;
        if released != 1 {
            return Err(StoreError::Conflict(
                "branch head has no reference to release".into(),
            ));
        }
        tx.commit()?;
        Ok(branch)
    }

    /// Delete an unreferenced artifact and release its optional parent
    /// reference. Artifacts with branches, children, or future VM references
    /// remain protected by the counter and foreign-key constraints.
    pub fn delete_artifact_if_unreferenced(
        &self,
        owner_key: &str,
        artifact_id: Uuid,
    ) -> Result<ArtifactRecord, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let artifact = tx
            .query_row(
                "SELECT artifact_id, owner_key, host_id, storage_locator, kind, status,
                        content_digest, size_bytes, immutable_image_digest, agent_digest,
                        boot_manifest_digest, parent_artifact_id, source_vm_id, creation_revision,
                        integrity_manifest_digest, chunk_size_bytes, chunk_count,
                        replication_state, reference_count, created_at, updated_at
                 FROM artifacts WHERE artifact_id = ?1 AND owner_key = ?2",
                params![artifact_id.to_string(), owner_key],
                row_to_artifact,
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        if artifact.reference_count != 0 {
            return Err(StoreError::Conflict(format!(
                "artifact has {} references",
                artifact.reference_count
            )));
        }
        tx.execute(
            "DELETE FROM artifacts WHERE artifact_id = ?1 AND owner_key = ?2 AND reference_count = 0",
            params![artifact_id.to_string(), owner_key],
        )
        .map_err(|error| constraint_conflict(error, "artifact is still referenced"))?;
        if let Some(parent_id) = artifact.parent_artifact_id {
            let released = tx.execute(
                "UPDATE artifacts SET reference_count = reference_count - 1, updated_at = ?3
                 WHERE artifact_id = ?1 AND owner_key = ?2 AND reference_count > 0",
                params![
                    parent_id.to_string(),
                    owner_key,
                    Timestamp::now().to_rfc3339()
                ],
            )?;
            if released != 1 {
                return Err(StoreError::Conflict(
                    "parent artifact has no reference to release".into(),
                ));
            }
        }
        tx.commit()?;
        Ok(artifact)
    }

    /// Atomically forget a local physical replica after its files have been
    /// removed and the global fleet record is confirmed absent.
    pub fn delete_local_replica_metadata_if_unreferenced(
        &self,
        owner_key: &str,
        artifact_id: Uuid,
        snapshot_path: &str,
    ) -> Result<ArtifactRecord, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let artifact = tx
            .query_row(
                "SELECT artifact_id, owner_key, host_id, storage_locator, kind, status,
                        content_digest, size_bytes, immutable_image_digest, agent_digest,
                        boot_manifest_digest, parent_artifact_id, source_vm_id, creation_revision,
                        integrity_manifest_digest, chunk_size_bytes, chunk_count,
                        replication_state, reference_count, created_at, updated_at
                   FROM artifacts WHERE artifact_id = ?1 AND owner_key = ?2",
                params![artifact_id.to_string(), owner_key],
                row_to_artifact,
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        if artifact.reference_count != 0 || artifact.storage_locator != snapshot_path {
            return Err(StoreError::Conflict(
                "local replica metadata is referenced or has a different locator".into(),
            ));
        }
        if tx.execute(
            "DELETE FROM snapshots
              WHERE snapshot_id = ?1 AND path = ?2 AND owner_key = ?3",
            params![artifact_id.to_string(), snapshot_path, owner_key],
        )? != 1
        {
            return Err(StoreError::Conflict(
                "local replica snapshot metadata does not match".into(),
            ));
        }
        if tx.execute(
            "DELETE FROM artifacts
              WHERE artifact_id = ?1 AND owner_key = ?2 AND reference_count = 0",
            params![artifact_id.to_string(), owner_key],
        )? != 1
        {
            return Err(StoreError::Conflict(
                "local replica artifact remained referenced".into(),
            ));
        }
        if let Some(parent_id) = artifact.parent_artifact_id {
            if tx.execute(
                "UPDATE artifacts SET reference_count = reference_count - 1, updated_at = ?3
                  WHERE artifact_id = ?1 AND owner_key = ?2 AND reference_count > 0",
                params![
                    parent_id.to_string(),
                    owner_key,
                    Timestamp::now().to_rfc3339()
                ],
            )? != 1
            {
                return Err(StoreError::Conflict(
                    "parent artifact has no reference to release".into(),
                ));
            }
        }
        tx.commit()?;
        Ok(artifact)
    }

    pub fn get_egress_policy(
        &self,
        owner_key: &str,
        vm_id: Uuid,
    ) -> Result<Option<EgressPolicyRecord>, StoreError> {
        Ok(self
            .read_egress_policy(owner_key, vm_id)?
            .map(|(policy, _)| policy))
    }

    /// [`Self::get_egress_policy`], with what is wrong with the stored row if
    /// it is damaged. A damaged policy reads as deny all, and the next update
    /// replaces it.
    pub fn read_egress_policy(
        &self,
        owner_key: &str,
        vm_id: Uuid,
    ) -> Result<Option<(EgressPolicyRecord, Option<String>)>, StoreError> {
        self.conn
            .query_row(
                "SELECT vm_id, owner_key, revision, allowlist_json, allow_existing,
                        created_at, updated_at
                 FROM vm_egress_policies WHERE vm_id = ?1 AND owner_key = ?2",
                params![vm_id.to_string(), owner_key],
                row_to_egress_policy_or_deny_all,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Every stored egress policy, of every tenant. A row that does not name
    /// its VM and tenant is left out, so that it cannot hide the others.
    pub fn list_egress_policies(&self) -> Result<Vec<EgressPolicyRecord>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT vm_id, owner_key, revision, allowlist_json, allow_existing,
                    created_at, updated_at
             FROM vm_egress_policies",
        )?;
        let rows = statement.query_map([], |row| Ok(row_to_egress_policy_or_deny_all(row).ok()))?;
        Ok(rows
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .map(|(policy, _)| policy)
            .collect())
    }

    /// Insert or replace a tenant's secret. The version starts at 1 and goes
    /// up by one with every replacement; `seal` gets the version the row will
    /// have, so the ciphertext can be bound to it.
    pub fn put_secret(
        &self,
        owner_key: &str,
        name: &str,
        spec: &SecretSpec,
        now: Timestamp,
        seal: impl FnOnce(u64) -> Result<SealedValue, String>,
    ) -> Result<StoredSecret, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let current = tx
            .query_row(
                "SELECT version, created_at FROM secrets WHERE owner_key = ?1 AND name = ?2",
                params![owner_key, name],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        let (version, created_at) = match current {
            Some((version, created_at)) => {
                let version = sql_i64_to_u64(version, 0, "invalid secret version")?
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Conflict("secret version overflow".into()))?;
                (version, parse_ts(&created_at)?)
            }
            None => (1, now),
        };
        // One secret per host on a VM: new hosts must not be another secret's
        // on any VM this one is bound to.
        for (vm_id, bound) in self.bindings_of(owner_key)? {
            if !bound.iter().any(|bound| bound == name) {
                continue;
            }
            for other in bound.iter().filter(|other| *other != name) {
                let Some(other_hosts) = self.secret_hosts(owner_key, other)? else {
                    continue;
                };
                if let Some(host) = spec.hosts.iter().find(|host| other_hosts.contains(host)) {
                    return Err(StoreError::Conflict(format!(
                        "secret {name:?} would share host {host:?} with secret {other:?}, \
                         which VM {vm_id} is also bound to"
                    )));
                }
            }
        }
        let sealed = seal(version).map_err(StoreError::Conflict)?;
        let hosts_json = serde_json::to_string(&spec.hosts)
            .map_err(|error| StoreError::Conflict(format!("encode secret hosts: {error}")))?;
        tx.execute(
            "INSERT INTO secrets (owner_key, name, version, nonce, ciphertext, hosts_json,
                                  header, format, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT (owner_key, name) DO UPDATE SET
               version = excluded.version, nonce = excluded.nonce,
               ciphertext = excluded.ciphertext, hosts_json = excluded.hosts_json,
               header = excluded.header, format = excluded.format,
               updated_at = excluded.updated_at",
            params![
                owner_key,
                name,
                u64_to_sql_i64(version)?,
                sealed.nonce,
                sealed.ciphertext,
                hosts_json,
                spec.header,
                spec.format,
                created_at.to_rfc3339(),
                now.to_rfc3339(),
            ],
        )?;
        tx.commit()?;
        Ok(StoredSecret {
            owner_key: owner_key.to_owned(),
            name: name.to_owned(),
            version,
            sealed,
            spec: spec.clone(),
            created_at,
            updated_at: now,
        })
    }

    pub fn get_secret(
        &self,
        owner_key: &str,
        name: &str,
    ) -> Result<Option<StoredSecret>, StoreError> {
        self.conn
            .query_row(
                "SELECT owner_key, name, version, nonce, ciphertext, hosts_json, header, format,
                        created_at, updated_at
                 FROM secrets WHERE owner_key = ?1 AND name = ?2",
                params![owner_key, name],
                row_to_secret,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// A tenant's secrets, by name.
    pub fn list_secrets(&self, owner_key: &str) -> Result<Vec<StoredSecret>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT owner_key, name, version, nonce, ciphertext, hosts_json, header, format,
                    created_at, updated_at
             FROM secrets WHERE owner_key = ?1 ORDER BY name",
        )?;
        let rows = statement.query_map(params![owner_key], row_to_secret)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Delete a secret. VMs bound to it keep the name and stop receiving it.
    pub fn delete_secret(&self, owner_key: &str, name: &str) -> Result<(), StoreError> {
        match self.conn.execute(
            "DELETE FROM secrets WHERE owner_key = ?1 AND name = ?2",
            params![owner_key, name],
        )? {
            0 => Err(StoreError::NotFound),
            _ => Ok(()),
        }
    }

    /// The secrets bound to a VM, by name. Empty when none are.
    pub fn get_vm_credentials(
        &self,
        owner_key: &str,
        vm_id: Uuid,
    ) -> Result<Vec<String>, StoreError> {
        let json = self
            .conn
            .query_row(
                "SELECT secrets_json FROM vm_credentials WHERE vm_id = ?1 AND owner_key = ?2",
                params![vm_id.to_string(), owner_key],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        match json {
            None => Ok(Vec::new()),
            Some(json) => serde_json::from_str(&json)
                .map_err(|error| StoreError::Conflict(format!("decode VM credentials: {error}"))),
        }
    }

    /// The host list of one secret, if it exists.
    fn secret_hosts(&self, owner_key: &str, name: &str) -> Result<Option<Vec<String>>, StoreError> {
        let json = self
            .conn
            .query_row(
                "SELECT hosts_json FROM secrets WHERE owner_key = ?1 AND name = ?2",
                params![owner_key, name],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        json.map(|json| {
            serde_json::from_str(&json)
                .map_err(|error| StoreError::Conflict(format!("decode secret hosts: {error}")))
        })
        .transpose()
    }

    /// Every VM of a tenant with bound secrets, and their names.
    fn bindings_of(&self, owner_key: &str) -> Result<Vec<(Uuid, Vec<String>)>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT vm_id, secrets_json FROM vm_credentials WHERE owner_key = ?1")?;
        let rows = statement.query_map(params![owner_key], |row| {
            let vm_id: String = row.get(0)?;
            Ok((parse_uuid_col(&vm_id, 0)?, row.get::<_, String>(1)?))
        })?;
        rows.map(|row| {
            let (vm_id, json) = row?;
            let names = serde_json::from_str(&json)
                .map_err(|error| StoreError::Conflict(format!("decode VM credentials: {error}")))?;
            Ok((vm_id, names))
        })
        .collect()
    }

    /// Replace the secrets bound to one VM incarnation: the tenant's VM with
    /// this id and creation time, while it has not stopped. An empty list
    /// removes the row. Refused with `Conflict` when two of the secrets share
    /// a host, and `NotFound` when the VM is not that incarnation any more,
    /// so a write that lost a race with deletion leaves nothing behind.
    pub fn set_vm_credentials(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        vm_created_at: Timestamp,
        secrets: &[String],
        now: Timestamp,
    ) -> Result<(), StoreError> {
        self.write_vm_credentials(owner_key, vm_id, vm_created_at, None, secrets, now)
            .map(|_| ())
    }

    /// [`Self::set_vm_credentials`], only if the VM's bindings are still
    /// `expected`, checked in the same transaction. `Ok(false)`: another
    /// change got there first, and nothing was written.
    pub fn replace_vm_credentials(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        vm_created_at: Timestamp,
        expected: &[String],
        secrets: &[String],
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        self.write_vm_credentials(
            owner_key,
            vm_id,
            vm_created_at,
            Some(expected),
            secrets,
            now,
        )
    }

    fn write_vm_credentials(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        vm_created_at: Timestamp,
        expected: Option<&[String]>,
        secrets: &[String],
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        if let Some(expected) = expected {
            if self.get_vm_credentials(owner_key, vm_id)? != expected {
                return Ok(false);
            }
        }
        if secrets.is_empty() {
            self.conn.execute(
                "DELETE FROM vm_credentials WHERE vm_id = ?1 AND owner_key = ?2",
                params![vm_id.to_string(), owner_key],
            )?;
            tx.commit()?;
            return Ok(true);
        }
        let current = self.get_vm(vm_id)?;
        if current.owner_key.as_deref() != Some(owner_key)
            || current.created_at != vm_created_at
            || matches!(current.status, VmStatus::Stopped | VmStatus::Error)
        {
            return Err(StoreError::NotFound);
        }
        let mut hosts = std::collections::BTreeMap::<String, &str>::new();
        for name in secrets {
            for host in self.secret_hosts(owner_key, name)?.unwrap_or_default() {
                if let Some(other) = hosts.insert(host.clone(), name) {
                    return Err(StoreError::Conflict(format!(
                        "secrets {other:?} and {name:?} are both for host {host:?}; bind one of them"
                    )));
                }
            }
        }
        let json = serde_json::to_string(secrets)
            .map_err(|error| StoreError::Conflict(format!("encode VM credentials: {error}")))?;
        let owner: Option<String> = self
            .conn
            .query_row(
                "SELECT owner_key FROM vm_credentials WHERE vm_id = ?1",
                params![vm_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        if owner.is_some_and(|owner| owner != owner_key) {
            return Err(StoreError::Conflict(
                "VM credentials belong to another tenant".into(),
            ));
        }
        self.conn.execute(
            "INSERT INTO vm_credentials (vm_id, owner_key, secrets_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (vm_id) DO UPDATE SET
               secrets_json = excluded.secrets_json, updated_at = excluded.updated_at",
            params![vm_id.to_string(), owner_key, json, now.to_rfc3339()],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Every VM with bound secrets: `(vm_id, owner_key, secret names)`.
    pub fn list_vm_credentials(&self) -> Result<Vec<(Uuid, String, Vec<String>)>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT vm_id, owner_key, secrets_json FROM vm_credentials")?;
        let rows = statement.query_map([], |row| {
            let vm_id: String = row.get(0)?;
            let json: String = row.get(2)?;
            let secrets = serde_json::from_str::<Vec<String>>(&json).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    2,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?;
            Ok((
                parse_uuid_col(&vm_id, 0)?,
                row.get::<_, String>(1)?,
                secrets,
            ))
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// The node's egress CA: certificate PEM and the sealed private key.
    pub fn get_egress_ca(&self) -> Result<Option<(String, SealedValue)>, StoreError> {
        self.conn
            .query_row(
                "SELECT cert_pem, nonce, key_ciphertext FROM egress_ca WHERE id = 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        SealedValue {
                            nonce: row.get(1)?,
                            ciphertext: row.get(2)?,
                        },
                    ))
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Store the node's egress CA unless one exists. Returns the stored one,
    /// which is the existing CA when another writer got there first.
    pub fn insert_egress_ca(
        &self,
        cert_pem: &str,
        key: &SealedValue,
        now: Timestamp,
    ) -> Result<(String, SealedValue), StoreError> {
        self.conn.execute(
            "INSERT INTO egress_ca (id, cert_pem, nonce, key_ciphertext, created_at)
             VALUES (1, ?1, ?2, ?3, ?4) ON CONFLICT (id) DO NOTHING",
            params![cert_pem, key.nonce, key.ciphertext, now.to_rfc3339()],
        )?;
        self.get_egress_ca()?.ok_or(StoreError::NotFound)
    }

    /// Persist a desired policy with compare-and-swap semantics. A missing row
    /// behaves as the implicit default-deny revision 1 resource, so the first
    /// update must expect revision 1 and creates revision 2.
    pub fn update_egress_policy(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        expected_revision: u64,
        allowlist: &[String],
        allow_existing: bool,
        now: Timestamp,
    ) -> Result<EgressPolicyRecord, StoreError> {
        if expected_revision == 0 {
            return Err(StoreError::Conflict(
                "egress policy revision must be positive".into(),
            ));
        }
        let tx = self.conn.unchecked_transaction()?;
        let current = tx
            .prepare_cached(
                "SELECT vm_id, owner_key, revision, allowlist_json, allow_existing,
                        created_at, updated_at
                 FROM vm_egress_policies WHERE vm_id = ?1 AND owner_key = ?2",
            )?
            .query_row(
                params![vm_id.to_string(), owner_key],
                row_to_egress_policy_or_deny_all,
            )
            .optional()?;
        let current = match current {
            Some((policy, Some(_damage))) => {
                // Nothing in the row can be relied on, the revision that the
                // update below compares included.
                tx.execute(
                    "DELETE FROM vm_egress_policies WHERE vm_id = ?1 AND owner_key = ?2",
                    params![vm_id.to_string(), owner_key],
                )?;
                Some(policy)
            }
            current => current.map(|(policy, _)| policy),
        };
        let current_revision = current.as_ref().map_or(1, |policy| policy.revision);
        if current_revision != expected_revision {
            return Err(StoreError::Conflict(format!(
                "egress policy revision is {current_revision}, expected {expected_revision}"
            )));
        }
        let revision = expected_revision
            .checked_add(1)
            .ok_or_else(|| StoreError::Conflict("egress policy revision overflow".into()))?;
        let created_at = current.as_ref().map_or(now, |policy| policy.created_at);
        let allowlist_json = serde_json::to_string(allowlist)
            .map_err(|error| StoreError::Conflict(format!("encode egress policy: {error}")))?;
        let changed = tx
            .prepare_cached(
                "INSERT INTO vm_egress_policies (
               vm_id, owner_key, revision, allowlist_json, allow_existing, created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(vm_id) DO UPDATE SET
               revision = excluded.revision,
               allowlist_json = excluded.allowlist_json,
               allow_existing = excluded.allow_existing,
               updated_at = excluded.updated_at
             WHERE vm_egress_policies.owner_key = excluded.owner_key
               AND vm_egress_policies.revision = ?8",
            )?
            .execute(params![
                vm_id.to_string(),
                owner_key,
                u64_to_sql_i64(revision)?,
                allowlist_json,
                allow_existing as i64,
                created_at.to_rfc3339(),
                now.to_rfc3339(),
                u64_to_sql_i64(expected_revision)?,
            ])?;
        if changed != 1 {
            return Err(StoreError::NotFound);
        }
        let policy = tx
            .prepare_cached(
                "SELECT vm_id, owner_key, revision, allowlist_json, allow_existing,
                    created_at, updated_at
             FROM vm_egress_policies WHERE vm_id = ?1 AND owner_key = ?2",
            )?
            .query_row(params![vm_id.to_string(), owner_key], row_to_egress_policy)?;
        tx.commit()?;
        Ok(policy)
    }

    /// Install an already-CAS-validated fleet policy during hibernated VM
    /// recovery. This is not a public mutation path: callers must first fence
    /// VM ownership in PostgreSQL and authenticate the tenant binding.
    pub fn upsert_recovered_egress_policy(
        &self,
        policy: &EgressPolicyRecord,
    ) -> Result<(), StoreError> {
        if policy.revision == 0 {
            return Err(StoreError::Conflict(
                "egress policy revision must be positive".into(),
            ));
        }
        let allowlist_json = serde_json::to_string(&policy.allowlist)
            .map_err(|error| StoreError::Conflict(format!("encode egress policy: {error}")))?;
        let changed = self.conn.execute(
            "INSERT INTO vm_egress_policies (
               vm_id, owner_key, revision, allowlist_json, allow_existing, created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(vm_id) DO UPDATE SET
               owner_key = excluded.owner_key,
               revision = excluded.revision,
               allowlist_json = excluded.allowlist_json,
               allow_existing = excluded.allow_existing,
               created_at = excluded.created_at,
               updated_at = excluded.updated_at
             WHERE vm_egress_policies.owner_key = excluded.owner_key",
            params![
                policy.vm_id.to_string(),
                policy.owner_key,
                u64_to_sql_i64(policy.revision)?,
                allowlist_json,
                policy.allow_existing as i64,
                policy.created_at.to_rfc3339(),
                policy.updated_at.to_rfc3339(),
            ],
        )?;
        if changed != 1 {
            return Err(StoreError::Conflict(
                "egress policy belongs to another tenant".into(),
            ));
        }
        Ok(())
    }

    /// The idle timeout of one VM, if it has one.
    pub fn get_idle_timeout(
        &self,
        owner_key: &str,
        vm_id: Uuid,
    ) -> Result<Option<u64>, StoreError> {
        self.conn
            .query_row(
                "SELECT idle_timeout_secs FROM vm_idle_policies
                 WHERE vm_id = ?1 AND owner_key = ?2",
                params![vm_id.to_string(), owner_key],
                |row| sql_i64_to_u64(row.get(0)?, 0, "invalid idle timeout"),
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Set or, with `None`, clear a VM's idle timeout. A row that belongs to
    /// another tenant is left alone and reported as a conflict.
    pub fn set_idle_timeout(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        idle_timeout_secs: Option<u64>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let Some(secs) = idle_timeout_secs else {
            self.conn.execute(
                "DELETE FROM vm_idle_policies WHERE vm_id = ?1 AND owner_key = ?2",
                params![vm_id.to_string(), owner_key],
            )?;
            return Ok(());
        };
        if secs == 0 {
            return Err(StoreError::Conflict("idle timeout must be positive".into()));
        }
        let changed = self.conn.execute(
            "INSERT INTO vm_idle_policies (vm_id, owner_key, idle_timeout_secs, updated_at)
             VALUES (?1,?2,?3,?4)
             ON CONFLICT(vm_id) DO UPDATE SET
               idle_timeout_secs = excluded.idle_timeout_secs,
               updated_at = excluded.updated_at
             WHERE vm_idle_policies.owner_key = excluded.owner_key",
            params![
                vm_id.to_string(),
                owner_key,
                u64_to_sql_i64(secs)?,
                now.to_rfc3339(),
            ],
        )?;
        if changed != 1 {
            return Err(StoreError::Conflict(
                "idle policy belongs to another tenant".into(),
            ));
        }
        Ok(())
    }

    /// Every VM with an idle timeout: `(vm_id, owner_key, idle_timeout_secs)`.
    pub fn list_idle_timeouts(&self) -> Result<Vec<(Uuid, String, u64)>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT vm_id, owner_key, idle_timeout_secs FROM vm_idle_policies")?;
        let rows = statement.query_map([], |row| {
            let vm_id: String = row.get(0)?;
            Ok((
                parse_uuid_col(&vm_id, 0)?,
                row.get::<_, String>(1)?,
                sql_i64_to_u64(row.get(2)?, 2, "invalid idle timeout")?,
            ))
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Add a new snapshot of `vm_id` to the tenant's snapshot tree, under the
    /// snapshot the VM currently descends from, and make it the VM's head.
    /// Returns the parent it was given.
    pub fn record_snapshot_lineage(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        snapshot_id: Uuid,
        name: Option<&str>,
        now: Timestamp,
    ) -> Result<Option<Uuid>, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let parent: Option<String> = tx
            .query_row(
                "SELECT snapshot_id FROM vm_snapshot_heads
                 WHERE vm_id = ?1 AND owner_key = ?2",
                params![vm_id.to_string(), owner_key],
                |row| row.get(0),
            )
            .optional()?;
        tx.execute(
            "INSERT INTO snapshot_lineage
               (snapshot_id, owner_key, parent_snapshot_id, name, created_at)
             VALUES (?1,?2,?3,?4,?5)",
            params![
                snapshot_id.to_string(),
                owner_key,
                parent,
                name,
                now.to_rfc3339(),
            ],
        )?;
        set_snapshot_head_in(&tx, owner_key, vm_id, snapshot_id, now)?;
        tx.commit()?;
        parse_optional_uuid_col(parent, 0).map_err(StoreError::from)
    }

    /// Tree position of every snapshot of one tenant, or of all tenants.
    pub fn list_snapshot_lineage(
        &self,
        owner_key: Option<&str>,
    ) -> Result<Vec<SnapshotLineage>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT snapshot_id, owner_key, parent_snapshot_id, name, created_at
             FROM snapshot_lineage WHERE ?1 IS NULL OR owner_key = ?1",
        )?;
        let rows = statement.query_map(params![owner_key], |row| {
            let snapshot_id: String = row.get(0)?;
            let created_at: String = row.get(4)?;
            Ok(SnapshotLineage {
                snapshot_id: parse_uuid_col(&snapshot_id, 0)?,
                owner_key: row.get(1)?,
                parent_snapshot_id: parse_optional_uuid_col(row.get(2)?, 2)?,
                name: row.get(3)?,
                created_at: parse_ts(&created_at)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// The snapshot a VM currently descends from: the one it was last
    /// restored from, rolled back to, or checkpointed at.
    pub fn get_snapshot_head(
        &self,
        owner_key: &str,
        vm_id: Uuid,
    ) -> Result<Option<Uuid>, StoreError> {
        let head: Option<String> = self
            .conn
            .query_row(
                "SELECT snapshot_id FROM vm_snapshot_heads
                 WHERE vm_id = ?1 AND owner_key = ?2",
                params![vm_id.to_string(), owner_key],
                |row| row.get(0),
            )
            .optional()?;
        parse_optional_uuid_col(head, 0).map_err(StoreError::from)
    }

    /// Point a VM at the snapshot it now descends from, or with `None` forget
    /// it. A row that belongs to another tenant is reported as a conflict.
    pub fn set_snapshot_head(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        snapshot_id: Option<Uuid>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        match snapshot_id {
            Some(snapshot_id) => {
                set_snapshot_head_in(&self.conn, owner_key, vm_id, snapshot_id, now)
            }
            None => {
                self.conn.execute(
                    "DELETE FROM vm_snapshot_heads WHERE vm_id = ?1 AND owner_key = ?2",
                    params![vm_id.to_string(), owner_key],
                )?;
                Ok(())
            }
        }
    }

    /// Take a deleted snapshot out of the tree. Its children, and the VMs
    /// that descend from it directly, move up to its parent.
    pub fn delete_snapshot_lineage(&self, snapshot_id: Uuid) -> Result<(), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let id = snapshot_id.to_string();
        let parent: Option<String> = tx
            .query_row(
                "SELECT parent_snapshot_id FROM snapshot_lineage WHERE snapshot_id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        tx.execute(
            "UPDATE snapshot_lineage SET parent_snapshot_id = ?2 WHERE parent_snapshot_id = ?1",
            params![id, parent],
        )?;
        match &parent {
            Some(parent) => tx.execute(
                "UPDATE vm_snapshot_heads SET snapshot_id = ?2 WHERE snapshot_id = ?1",
                params![id, parent],
            )?,
            None => tx.execute(
                "DELETE FROM vm_snapshot_heads WHERE snapshot_id = ?1",
                params![id],
            )?,
        };
        tx.execute(
            "DELETE FROM snapshot_lineage WHERE snapshot_id = ?1",
            params![id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn delete_egress_policy(&self, owner_key: &str, vm_id: Uuid) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM vm_egress_policies WHERE vm_id = ?1 AND owner_key = ?2",
            params![vm_id.to_string(), owner_key],
        )?;
        Ok(())
    }

    pub fn insert_share(&self, share: &ShareRecord) -> Result<(), StoreError> {
        self.conn
            .execute(
                "INSERT INTO shares (
               id, slug, owner_key, vm_id, guest_port, visibility, token_version, revoked_at,
               created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    share.id.to_string(),
                    share.slug,
                    share.owner_key,
                    share.vm_id.to_string(),
                    i64::from(share.guest_port),
                    share_visibility_as_str(share.visibility),
                    u64_to_sql_i64(share.token_version)?,
                    share.revoked_at.as_ref().map(|ts| ts.to_rfc3339()),
                    share.created_at.to_rfc3339(),
                    share.updated_at.to_rfc3339(),
                ],
            )
            .map_err(share_error_from_sqlite)?;
        Ok(())
    }

    /// Fence publication against the exact VM incarnation checked by the API.
    /// The transaction also serializes it with terminal-state revocation.
    pub fn insert_share_for_vm(
        &self,
        share: &ShareRecord,
        vm: &VmRecord,
    ) -> Result<(), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        self.check_share_target(share, vm)?;
        self.insert_share(share)?;
        tx.commit()?;
        Ok(())
    }

    pub fn update_share_for_vm_if_current(
        &self,
        share: &ShareRecord,
        expected_token_version: u64,
        vm: &VmRecord,
    ) -> Result<(), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        self.check_share_target(share, vm)?;
        self.update_share_if_current(share, expected_token_version)?;
        tx.commit()?;
        Ok(())
    }

    fn check_share_target(
        &self,
        share: &ShareRecord,
        expected: &VmRecord,
    ) -> Result<(), StoreError> {
        let current = self.get_vm(share.vm_id)?;
        if current.id != expected.id
            || current.created_at != expected.created_at
            || current.owner_key.as_deref() != Some(share.owner_key.as_str())
            || current.status != VmStatus::Running
        {
            return Err(StoreError::ShareTargetChanged);
        }
        Ok(())
    }

    pub fn get_share(&self, id: Uuid) -> Result<ShareRecord, StoreError> {
        self.conn
            .query_row(
                "SELECT id, slug, owner_key, vm_id, guest_port, visibility, token_version,
                        revoked_at, created_at, updated_at
                 FROM shares WHERE id = ?1",
                params![id.to_string()],
                row_to_share,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    pub fn get_share_by_slug(&self, slug: &str) -> Result<Option<ShareRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT id, slug, owner_key, vm_id, guest_port, visibility, token_version,
                        revoked_at, created_at, updated_at
                 FROM shares WHERE slug = ?1",
                params![slug],
                row_to_share,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn list_shares(&self, owner_key: &str) -> Result<Vec<ShareRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, slug, owner_key, vm_id, guest_port, visibility, token_version,
                    revoked_at, created_at, updated_at
             FROM shares WHERE owner_key = ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![owner_key], row_to_share)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn update_share(&self, share: &ShareRecord) -> Result<(), StoreError> {
        let updated = self
            .conn
            .execute(
                "UPDATE shares SET
              slug = ?2, vm_id = ?3, guest_port = ?4, visibility = ?5, token_version = ?6,
              revoked_at = ?7, updated_at = ?8
             WHERE id = ?1",
                params![
                    share.id.to_string(),
                    share.slug,
                    share.vm_id.to_string(),
                    i64::from(share.guest_port),
                    share_visibility_as_str(share.visibility),
                    u64_to_sql_i64(share.token_version)?,
                    share.revoked_at.as_ref().map(|ts| ts.to_rfc3339()),
                    share.updated_at.to_rfc3339(),
                ],
            )
            .map_err(share_error_from_sqlite)?;
        if updated == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Update an active share only when it still has the version read by the
    /// caller. This protects token rotation and terminal revocation from
    /// concurrent writers.
    pub fn update_share_if_current(
        &self,
        share: &ShareRecord,
        expected_token_version: u64,
    ) -> Result<(), StoreError> {
        let updated = self
            .conn
            .execute(
                "UPDATE shares SET
               slug = ?2, vm_id = ?3, guest_port = ?4, visibility = ?5, token_version = ?6,
               revoked_at = ?7, updated_at = ?8
             WHERE id = ?1 AND token_version = ?9 AND revoked_at IS NULL",
                params![
                    share.id.to_string(),
                    share.slug,
                    share.vm_id.to_string(),
                    i64::from(share.guest_port),
                    share_visibility_as_str(share.visibility),
                    u64_to_sql_i64(share.token_version)?,
                    share.revoked_at.as_ref().map(|ts| ts.to_rfc3339()),
                    share.updated_at.to_rfc3339(),
                    u64_to_sql_i64(expected_token_version)?,
                ],
            )
            .map_err(share_error_from_sqlite)?;
        if updated == 0 {
            return Err(StoreError::Conflict(
                "share was modified or revoked concurrently".into(),
            ));
        }
        Ok(())
    }

    pub fn list_vms(&self) -> Result<Vec<VmRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, host_id, owner_key, api_key_id, status, revision, startup_path,
                    memory_mib, vcpus, kernel_path, rootfs_path, rootfs_read_only, cmdline,
                    runtime_overlay_path, runtime_jail_path, runtime_artifact_paths,
                    socket_path, pid, created_at, updated_at
             FROM vms ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], row_to_vm)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Atomically reserve one tenant VM slot in single-host mode. Active VM rows
    /// and unexpired reservations are counted in one SQLite transaction, so a
    /// concurrent create burst cannot pass a check-then-create quota race.
    pub fn reserve_vm_quota(
        &self,
        owner_key: &str,
        id: Uuid,
        max_vms: usize,
        expires_at: Timestamp,
    ) -> Result<VmQuotaReservationOutcome, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let now = Timestamp::now().to_rfc3339();
        tx.prepare_cached("DELETE FROM vm_quota_reservations WHERE expires_at <= ?1")?
            .execute(params![now])?;
        let existing_owner = tx
            .prepare_cached("SELECT owner_key FROM vm_quota_reservations WHERE id = ?1")?
            .query_row(params![id.to_string()], |row| row.get::<_, String>(0))
            .optional()?;
        if let Some(existing_owner) = existing_owner {
            tx.commit()?;
            let _ = existing_owner;
            return Ok(VmQuotaReservationOutcome::IdConflict);
        }
        let already_exists: bool = tx
            .prepare_cached(
                "SELECT EXISTS(
               SELECT 1 FROM vms WHERE id = ?1
               UNION ALL
               SELECT 1 FROM vm_fork_operations WHERE child_vm_id = ?1
             )",
            )?
            .query_row(params![id.to_string()], |row| row.get(0))?;
        if already_exists {
            tx.commit()?;
            return Ok(VmQuotaReservationOutcome::IdConflict);
        }
        // An unlimited tenant needs only the id fence below, not a count.
        if max_vms != usize::MAX {
            let active: i64 = tx
                .prepare_cached(
                    "SELECT COUNT(*) FROM (
                   SELECT id FROM vms
                    WHERE owner_key = ?1 AND status IN ('creating','running','paused','suspended')
                   UNION
                   SELECT id FROM vm_quota_reservations
                    WHERE owner_key = ?1 AND expires_at > ?2
                 )",
                )?
                .query_row(params![owner_key, now], |row| row.get(0))?;
            if active >= i64::try_from(max_vms).unwrap_or(i64::MAX) {
                tx.commit()?;
                return Ok(VmQuotaReservationOutcome::QuotaExceeded);
            }
        }
        tx.prepare_cached(
            "INSERT INTO vm_quota_reservations (id, owner_key, expires_at)
             VALUES (?1,?2,?3)",
        )?
        .execute(params![id.to_string(), owner_key, expires_at.to_rfc3339()])?;
        tx.commit()?;
        Ok(VmQuotaReservationOutcome::Reserved)
    }

    /// Atomically bind a fork id to its tenant and source while reserving its
    /// admission slot. A matching interrupted operation may reacquire an
    /// expired/released reservation; no other create or fork may share it.
    pub fn claim_fork_operation(
        &self,
        operation: &ForkOperationRecord,
        max_vms: usize,
        expires_at: Timestamp,
    ) -> Result<ForkOperationClaimOutcome, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let now = Timestamp::now().to_rfc3339();
        tx.execute(
            "DELETE FROM vm_quota_reservations WHERE expires_at <= ?1",
            params![now],
        )?;
        let existing = tx
            .query_row(
                "SELECT child_vm_id, source_vm_id, owner_key, source_host_id, target_host_id,
                        target_boot_session_id, status, child_created_at, created_at, updated_at
                 FROM vm_fork_operations WHERE child_vm_id = ?1",
                params![operation.child_vm_id.to_string()],
                row_to_fork_operation,
            )
            .optional()?;
        let mut resumed_after_restart = false;
        let outcome = if let Some(existing) = existing {
            if existing.source_vm_id != operation.source_vm_id
                || existing.owner_key != operation.owner_key
                || existing.source_host_id != operation.source_host_id
                || existing.target_host_id != operation.target_host_id
            {
                return Err(StoreError::Conflict(format!(
                    "fork child {} is already bound to another operation",
                    operation.child_vm_id
                )));
            }
            if existing.status == ForkOperationStatus::Failed {
                return Err(StoreError::Conflict(format!(
                    "fork child {} failed; use a new child id",
                    operation.child_vm_id
                )));
            }
            if existing.status == ForkOperationStatus::Committed {
                tx.commit()?;
                return Ok(ForkOperationClaimOutcome::Committed);
            }
            resumed_after_restart =
                existing.target_boot_session_id != operation.target_boot_session_id;
            if resumed_after_restart {
                tx.execute(
                    "UPDATE vm_fork_operations
                     SET target_boot_session_id = ?2, updated_at = ?3
                     WHERE child_vm_id = ?1 AND status = 'preparing'",
                    params![
                        operation.child_vm_id.to_string(),
                        operation.target_boot_session_id.map(|id| id.to_string()),
                        operation.updated_at.to_rfc3339(),
                    ],
                )?;
            }
            ForkOperationClaimOutcome::Resumed
        } else {
            let vm_exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM vms WHERE id = ?1)",
                params![operation.child_vm_id.to_string()],
                |row| row.get(0),
            )?;
            if vm_exists {
                return Err(StoreError::Conflict(format!(
                    "VM {} already exists; use a new child id",
                    operation.child_vm_id
                )));
            }
            tx.execute(
                "INSERT INTO vm_fork_operations (
                   child_vm_id, source_vm_id, owner_key, source_host_id, target_host_id,
                   target_boot_session_id, status, child_created_at, created_at, updated_at
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,NULL,?8,?9)",
                params![
                    operation.child_vm_id.to_string(),
                    operation.source_vm_id.to_string(),
                    operation.owner_key,
                    operation.source_host_id,
                    operation.target_host_id,
                    operation.target_boot_session_id.map(|id| id.to_string()),
                    ForkOperationStatus::Preparing.as_str(),
                    operation.created_at.to_rfc3339(),
                    operation.updated_at.to_rfc3339(),
                ],
            )?;
            ForkOperationClaimOutcome::New
        };

        let reservation_owner = tx
            .query_row(
                "SELECT owner_key FROM vm_quota_reservations WHERE id = ?1",
                params![operation.child_vm_id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        match reservation_owner {
            Some(owner) if owner != operation.owner_key => {
                return Err(StoreError::Conflict(format!(
                    "VM {} reservation belongs to another tenant",
                    operation.child_vm_id
                )));
            }
            Some(_) => {
                if outcome == ForkOperationClaimOutcome::Resumed && !resumed_after_restart {
                    tx.commit()?;
                    return Ok(ForkOperationClaimOutcome::InProgress);
                }
                tx.execute(
                    "UPDATE vm_quota_reservations SET expires_at = ?2 WHERE id = ?1",
                    params![operation.child_vm_id.to_string(), expires_at.to_rfc3339()],
                )?;
            }
            None => {
                let child_exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM vms WHERE id = ?1)",
                    params![operation.child_vm_id.to_string()],
                    |row| row.get(0),
                )?;
                if !child_exists {
                    let active: i64 = tx.query_row(
                        "SELECT COUNT(*) FROM (
                           SELECT id FROM vms
                            WHERE owner_key = ?1 AND status IN ('creating','running','paused','suspended')
                           UNION
                           SELECT id FROM vm_quota_reservations
                            WHERE owner_key = ?1 AND expires_at > ?2
                         )",
                        params![operation.owner_key, now],
                        |row| row.get(0),
                    )?;
                    if active >= i64::try_from(max_vms).unwrap_or(i64::MAX) {
                        return Ok(ForkOperationClaimOutcome::QuotaExceeded);
                    }
                    tx.execute(
                        "INSERT INTO vm_quota_reservations (id, owner_key, expires_at)
                         VALUES (?1,?2,?3)",
                        params![
                            operation.child_vm_id.to_string(),
                            operation.owner_key,
                            expires_at.to_rfc3339()
                        ],
                    )?;
                }
            }
        }
        tx.commit()?;
        Ok(outcome)
    }

    pub fn get_fork_operation(
        &self,
        child_vm_id: Uuid,
    ) -> Result<Option<ForkOperationRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT child_vm_id, source_vm_id, owner_key, source_host_id, target_host_id,
                        target_boot_session_id, status, child_created_at, created_at, updated_at
                 FROM vm_fork_operations WHERE child_vm_id = ?1",
                params![child_vm_id.to_string()],
                row_to_fork_operation,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn commit_fork_operation(
        &self,
        child_vm_id: Uuid,
        source_vm_id: Uuid,
        owner_key: &str,
        child_created_at: Timestamp,
        updated_at: Timestamp,
    ) -> Result<(), StoreError> {
        let changed = self.conn.execute(
            "UPDATE vm_fork_operations
             SET status = 'committed', child_created_at = ?4, updated_at = ?5
             WHERE child_vm_id = ?1 AND source_vm_id = ?2 AND owner_key = ?3
               AND (status = 'preparing'
                    OR (status = 'committed' AND child_created_at = ?4))",
            params![
                child_vm_id.to_string(),
                source_vm_id.to_string(),
                owner_key,
                child_created_at.to_rfc3339(),
                updated_at.to_rfc3339(),
            ],
        )?;
        if changed == 0 {
            return Err(StoreError::Conflict(format!(
                "fork child {child_vm_id} operation changed concurrently"
            )));
        }
        Ok(())
    }

    pub fn release_vm_quota(&self, owner_key: &str, id: Uuid) -> Result<(), StoreError> {
        self.conn
            .prepare_cached("DELETE FROM vm_quota_reservations WHERE id = ?1 AND owner_key = ?2")?
            .execute(params![id.to_string(), owner_key])?;
        Ok(())
    }

    pub fn healthcheck(&self) -> Result<(), StoreError> {
        self.conn.query_row("SELECT 1", [], |_| Ok(()))?;
        Ok(())
    }

    pub fn update_vm(&self, vm: &VmRecord) -> Result<(), StoreError> {
        let n = self.conn.execute(
            "UPDATE vms SET
               host_id = ?2, owner_key = ?3, api_key_id = ?4, status = ?5, revision = ?6,
               startup_path = ?7, memory_mib = ?8, vcpus = ?9, kernel_path = ?10,
               rootfs_path = ?11, cmdline = ?12, socket_path = ?13, pid = ?14, updated_at = ?15
             WHERE id = ?1 AND revision < ?6 AND host_id = ?2 AND created_at = ?16",
            params![
                vm.id.to_string(),
                vm.host_id,
                vm.owner_key,
                vm.api_key_id,
                vm.status.as_str(),
                u64_to_sql_i64(vm.revision)?,
                vm.startup_path.map(VmStartupPath::as_str),
                vm.memory_mib,
                vm.vcpus,
                vm.kernel_path,
                vm.rootfs_path,
                vm.cmdline,
                vm.socket_path,
                vm.pid,
                vm.updated_at.to_rfc3339(),
                vm.created_at.to_rfc3339(),
            ],
        )?;
        if n == 0 {
            match self.get_vm(vm.id) {
                Ok(current)
                    if current.host_id != vm.host_id || current.created_at != vm.created_at =>
                {
                    return Err(StoreError::Conflict(format!(
                        "VM {} belongs to another resource incarnation",
                        vm.id
                    )))
                }
                Ok(current) if current.revision == vm.revision && current != *vm => {
                    return Err(StoreError::Conflict(format!(
                        "VM {} has two different records at revision {}",
                        vm.id, vm.revision
                    )))
                }
                // Exact retry or a delayed transition after a newer revision
                // already committed. Neither may regress durable state.
                Ok(_) => return Ok(()),
                Err(StoreError::NotFound) => return Err(StoreError::NotFound),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// The named egress exit a VM uses, if any.
    pub fn get_vm_exit(&self, owner_key: &str, vm_id: Uuid) -> Result<Option<String>, StoreError> {
        self.conn
            .query_row(
                "SELECT exit FROM vm_egress_exit WHERE vm_id = ?1 AND owner_key = ?2",
                params![vm_id.to_string(), owner_key],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn set_vm_exit(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        exit: Option<&str>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        match exit {
            // Only for the tenant's VM while it exists and has not stopped: a
            // write that loses a race with deletion must not recreate the row.
            Some(exit) => {
                let written = self.conn.execute(
                    "INSERT INTO vm_egress_exit (vm_id, owner_key, exit, updated_at)
                     SELECT ?1, ?2, ?3, ?4 WHERE EXISTS (
                       SELECT 1 FROM vms WHERE id = ?1 AND owner_key = ?2
                         AND status NOT IN ('stopped', 'error'))
                     ON CONFLICT (vm_id) DO UPDATE SET exit = excluded.exit, updated_at = excluded.updated_at
                     WHERE vm_egress_exit.owner_key = excluded.owner_key",
                    params![vm_id.to_string(), owner_key, exit, now.to_rfc3339()],
                )?;
                if written == 0 {
                    return Err(StoreError::NotFound);
                }
            }
            None => {
                self.conn.execute(
                    "DELETE FROM vm_egress_exit WHERE vm_id = ?1 AND owner_key = ?2",
                    params![vm_id.to_string(), owner_key],
                )?;
            }
        };
        Ok(())
    }

    /// Record every VM a create or batch fork is preparing, in one commit.
    pub fn begin_create_operations(
        &self,
        vm_ids: &[Uuid],
        now: Timestamp,
    ) -> Result<(), StoreError> {
        self.begin_vm_setups(vm_ids, now, None)
    }

    pub fn begin_batch_fork(
        &self,
        vm_ids: &[Uuid],
        now: Timestamp,
        snapshot_id: Uuid,
        owner: &str,
    ) -> Result<(), StoreError> {
        self.begin_vm_setups(vm_ids, now, Some((snapshot_id, owner)))
    }

    fn begin_vm_setups(
        &self,
        vm_ids: &[Uuid],
        now: Timestamp,
        capture: Option<(Uuid, &str)>,
    ) -> Result<(), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        if let Some((snapshot_id, owner)) = capture {
            tx.execute(
                "INSERT INTO batch_fork_captures (snapshot_id, owner_key) VALUES (?1, ?2)",
                params![snapshot_id.to_string(), owner],
            )?;
        }
        let started_at = now.to_rfc3339();
        for id in vm_ids {
            tx.prepare_cached(
                "INSERT INTO create_operations (vm_id, started_at) VALUES (?1, ?2)
                 ON CONFLICT (vm_id) DO UPDATE SET started_at = excluded.started_at",
            )?
            .execute(params![id.to_string(), started_at])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Every VM in this group is configured, or has been removed. Do not
    /// clear only part of a batch if storage fails or the daemon dies.
    pub fn finish_create_operations(&self, vm_ids: &[Uuid]) -> Result<(), StoreError> {
        self.finish_vm_setups(vm_ids, None)
    }

    pub fn finish_batch_fork(&self, vm_ids: &[Uuid], snapshot_id: Uuid) -> Result<(), StoreError> {
        self.finish_vm_setups(vm_ids, Some(snapshot_id))
    }

    fn finish_vm_setups(&self, vm_ids: &[Uuid], capture: Option<Uuid>) -> Result<(), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        if let Some(id) = capture {
            tx.execute(
                "DELETE FROM batch_fork_captures WHERE snapshot_id = ?1",
                params![id.to_string()],
            )?;
        }
        for id in vm_ids {
            tx.prepare_cached("DELETE FROM create_operations WHERE vm_id = ?1")?
                .execute(params![id.to_string()])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_batch_fork_captures(&self) -> Result<Vec<(Uuid, String)>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT snapshot_id, owner_key FROM batch_fork_captures")?;
        let rows = statement.query_map([], |row| {
            let snapshot_id: String = row.get(0)?;
            Ok((parse_uuid_col(&snapshot_id, 0)?, row.get(1)?))
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// VM setups that began and did not finish.
    pub fn list_create_operations(&self) -> Result<Vec<Uuid>, StoreError> {
        let mut statement = self.conn.prepare("SELECT vm_id FROM create_operations")?;
        let rows = statement.query_map([], |row| {
            let vm_id: String = row.get(0)?;
            parse_uuid_col(&vm_id, 0)
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Record that a VM's guest is given the egress proxy's hosts entries
    /// and CA. Written only while the VM exists and has not stopped, so a
    /// write that loses a race with deletion leaves nothing behind.
    pub fn mark_proxy_guest_setup(&self, vm_id: Uuid, now: Timestamp) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO vm_proxy_guest_setup (vm_id, updated_at)
             SELECT ?1, ?2 WHERE EXISTS (
               SELECT 1 FROM vms WHERE id = ?1 AND status NOT IN ('stopped','error'))
             ON CONFLICT (vm_id) DO UPDATE SET updated_at = excluded.updated_at",
            params![vm_id.to_string(), now.to_rfc3339()],
        )?;
        Ok(())
    }

    /// The VM's guest no longer has the proxy's hosts entries or CA.
    pub fn clear_proxy_guest_setup(&self, vm_id: Uuid) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM vm_proxy_guest_setup WHERE vm_id = ?1",
            params![vm_id.to_string()],
        )?;
        Ok(())
    }

    /// Whether [`Self::mark_proxy_guest_setup`] recorded this VM and nothing
    /// cleared it since.
    pub fn has_proxy_guest_setup(&self, vm_id: Uuid) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM vm_proxy_guest_setup WHERE vm_id = ?1",
                params![vm_id.to_string()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Every VM whose guest may have the proxy's hosts entries and CA.
    pub fn list_proxy_guest_setups(&self) -> Result<Vec<Uuid>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT vm_id FROM vm_proxy_guest_setup")?;
        let rows = statement.query_map([], |row| {
            let vm_id: String = row.get(0)?;
            parse_uuid_col(&vm_id, 0)
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Every VM with a named exit: `(vm_id, exit name)`.
    pub fn list_vm_exits(&self) -> Result<Vec<(Uuid, String)>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT vm_id, exit FROM vm_egress_exit")?;
        let rows = statement.query_map([], |row| {
            let vm_id: String = row.get(0)?;
            Ok((parse_uuid_col(&vm_id, 0)?, row.get::<_, String>(1)?))
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Events after `after`, oldest first, at most `limit`, for one tenant
    /// (`None`: every tenant) and optionally one VM.
    pub fn list_vm_events(
        &self,
        owner_key: Option<&str>,
        vm_id: Option<Uuid>,
        after: u64,
        limit: usize,
    ) -> Result<Vec<VmEvent>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT seq, owner_key, vm_id, status, previous_status, at FROM vm_events
              WHERE seq > ?1 AND (?2 IS NULL OR owner_key = ?2) AND (?3 IS NULL OR vm_id = ?3)
              ORDER BY seq LIMIT ?4",
        )?;
        let rows = statement.query_map(
            params![
                u64_to_sql_i64(after)?,
                owner_key,
                vm_id.map(|id| id.to_string()),
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
            |row| {
                let vm_id: String = row.get(2)?;
                let at: String = row.get(5)?;
                Ok(VmEvent {
                    cursor: sql_i64_to_u64(row.get(0)?, 0, "invalid event sequence")?,
                    owner_key: row.get(1)?,
                    vm_id: parse_uuid_col(&vm_id, 2)?,
                    status: row.get(3)?,
                    previous_status: row.get(4)?,
                    at: parse_ts(&at)?,
                })
            },
        )?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// The newest cursor held, or 0 when there is none. One index lookup.
    /// The newest cursor ever issued, kept by SQLite for the AUTOINCREMENT
    /// key even after retention has removed every event. 0 before the first.
    pub fn newest_vm_event(&self) -> Result<u64, StoreError> {
        self.edge_vm_event("SELECT seq FROM sqlite_sequence WHERE name = 'vm_events'")
    }

    /// The newest cursor ever issued and the oldest one still held. With no
    /// event held, the oldest is one past the newest: everything issued was
    /// dropped. `(0, 0)` before the first event. Index and key lookups only:
    /// MAX and MIN in one query would scan the table.
    pub fn vm_event_bounds(&self) -> Result<(u64, u64), StoreError> {
        let newest = self.newest_vm_event()?;
        let oldest = self.edge_vm_event("SELECT seq FROM vm_events ORDER BY seq ASC LIMIT 1")?;
        Ok(match (newest, oldest) {
            (0, _) => (0, 0),
            (newest, 0) => (newest, newest.saturating_add(1)),
            bounds => bounds,
        })
    }

    fn edge_vm_event(&self, query: &str) -> Result<u64, StoreError> {
        let seq = self
            .conn
            .query_row(query, [], |row| row.get::<_, i64>(0))
            .optional()?
            .unwrap_or(0);
        Ok(sql_i64_to_u64(seq, 0, "invalid event sequence")?)
    }

    /// Delete events older than `older_than`, and the oldest beyond `keep`.
    /// Returns how many were deleted.
    pub fn prune_vm_events(&self, older_than: Timestamp, keep: u64) -> Result<usize, StoreError> {
        let by_age = self.conn.execute(
            "DELETE FROM vm_events WHERE at < ?1",
            params![older_than.to_rfc3339()],
        )?;
        let by_count = self.conn.execute(
            "DELETE FROM vm_events WHERE seq <= (SELECT MAX(seq) FROM vm_events) - ?1",
            params![u64_to_sql_i64(keep)?],
        )?;
        Ok(by_age + by_count)
    }

    /// A VM's environment variables. Empty when it has none.
    pub fn get_vm_env(
        &self,
        owner_key: &str,
        vm_id: Uuid,
    ) -> Result<std::collections::BTreeMap<String, String>, StoreError> {
        let json = self
            .conn
            .query_row(
                "SELECT env_json FROM vm_env WHERE vm_id = ?1 AND owner_key = ?2",
                params![vm_id.to_string(), owner_key],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        match json {
            None => Ok(Default::default()),
            Some(json) => serde_json::from_str(&json)
                .map_err(|error| StoreError::Conflict(format!("decode VM env: {error}"))),
        }
    }

    /// Replace a VM's environment variables. An empty map removes them.
    /// Replace the variables of one VM incarnation: the tenant's VM with
    /// this id and creation time, while it has not stopped. A write that
    /// lost a race with deletion gets `NotFound` and leaves nothing for a
    /// later VM with the same id.
    pub fn set_vm_env(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        vm_created_at: Timestamp,
        env: &std::collections::BTreeMap<String, String>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let current = self.get_vm(vm_id)?;
        if current.owner_key.as_deref() != Some(owner_key)
            || current.created_at != vm_created_at
            || matches!(current.status, VmStatus::Stopped | VmStatus::Error)
        {
            return Err(StoreError::NotFound);
        }
        let owner: Option<String> = self
            .conn
            .query_row(
                "SELECT owner_key FROM vm_env WHERE vm_id = ?1",
                params![vm_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        if owner.is_some_and(|owner| owner != owner_key) {
            return Err(StoreError::Conflict(
                "VM env belongs to another tenant".into(),
            ));
        }
        if env.is_empty() {
            self.conn.execute(
                "DELETE FROM vm_env WHERE vm_id = ?1 AND owner_key = ?2",
                params![vm_id.to_string(), owner_key],
            )?;
        } else {
            let json = serde_json::to_string(env)
                .map_err(|error| StoreError::Conflict(format!("encode VM env: {error}")))?;
            self.conn.execute(
                "INSERT INTO vm_env (vm_id, owner_key, env_json, updated_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (vm_id) DO UPDATE SET env_json = excluded.env_json,
                                                   updated_at = excluded.updated_at",
                params![vm_id.to_string(), owner_key, json, now.to_rfc3339()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// A VM's labels. Empty when it has none.
    pub fn get_vm_labels(
        &self,
        owner_key: &str,
        vm_id: Uuid,
    ) -> Result<std::collections::BTreeMap<String, String>, StoreError> {
        let json = self
            .conn
            .query_row(
                "SELECT labels_json FROM vm_labels WHERE vm_id = ?1 AND owner_key = ?2",
                params![vm_id.to_string(), owner_key],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        match json {
            None => Ok(Default::default()),
            Some(json) => serde_json::from_str(&json)
                .map_err(|error| StoreError::Conflict(format!("decode VM labels: {error}"))),
        }
    }

    /// Labels of every labelled VM of one tenant, or of all tenants.
    pub fn list_vm_labels(
        &self,
        owner_key: Option<&str>,
    ) -> Result<
        std::collections::HashMap<Uuid, std::collections::BTreeMap<String, String>>,
        StoreError,
    > {
        let mut statement = self.conn.prepare(
            "SELECT vm_id, labels_json FROM vm_labels WHERE ?1 IS NULL OR owner_key = ?1",
        )?;
        let rows = statement.query_map(params![owner_key], |row| {
            let vm_id: String = row.get(0)?;
            let json: String = row.get(1)?;
            let labels = serde_json::from_str(&json).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    1,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?;
            Ok((parse_uuid_col(&vm_id, 0)?, labels))
        })?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// Replace a VM's labels. An empty map removes them.
    pub fn set_vm_labels(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        labels: &std::collections::BTreeMap<String, String>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let owner: Option<String> = self
            .conn
            .prepare_cached("SELECT owner_key FROM vm_labels WHERE vm_id = ?1")?
            .query_row(params![vm_id.to_string()], |row| row.get(0))
            .optional()?;
        if owner.is_some_and(|owner| owner != owner_key) {
            return Err(StoreError::Conflict(
                "VM labels belong to another tenant".into(),
            ));
        }
        if labels.is_empty() {
            self.conn
                .prepare_cached("DELETE FROM vm_labels WHERE vm_id = ?1 AND owner_key = ?2")?
                .execute(params![vm_id.to_string(), owner_key])?;
            return Ok(());
        }
        let json = serde_json::to_string(labels)
            .map_err(|error| StoreError::Conflict(format!("encode VM labels: {error}")))?;
        self.conn.prepare_cached("INSERT INTO vm_labels (vm_id, owner_key, labels_json, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (vm_id) DO UPDATE SET labels_json = excluded.labels_json,
                                               updated_at = excluded.updated_at")?.execute(params![vm_id.to_string(), owner_key, json, now.to_rfc3339()],
        )?;
        Ok(())
    }

    /// A VM's recording setting: `None` when off, else whether PTY input
    /// is recorded too.
    pub fn vm_recording(&self, owner_key: &str, vm_id: Uuid) -> Result<Option<bool>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT pty_input FROM vm_recording WHERE vm_id = ?1 AND owner_key = ?2",
                params![vm_id.to_string(), owner_key],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .map(|pty_input| pty_input != 0))
    }

    /// Turn recording off (`None`), or on with or without PTY input.
    pub fn set_vm_recording(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        pty_input: Option<bool>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        match pty_input {
            Some(pty_input) => {
                self.conn.execute(
                    "INSERT INTO vm_recording (vm_id, owner_key, pty_input, updated_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT (vm_id) DO UPDATE SET pty_input = excluded.pty_input,
                                                       updated_at = excluded.updated_at
                     WHERE vm_recording.owner_key = excluded.owner_key",
                    params![vm_id.to_string(), owner_key, pty_input, now.to_rfc3339()],
                )?;
            }
            None => {
                self.conn.execute(
                    "DELETE FROM vm_recording WHERE vm_id = ?1 AND owner_key = ?2",
                    params![vm_id.to_string(), owner_key],
                )?;
            }
        }
        Ok(())
    }

    pub fn insert_recording(&self, recording: &RecordingRecord) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO recordings (id, vm_id, owner_key, kind, summary, started_at, ended_at,
                                     bytes, truncated)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                recording.id.to_string(),
                recording.vm_id.to_string(),
                recording.owner_key,
                recording.kind,
                recording.summary,
                recording.started_at.to_rfc3339(),
                recording.ended_at.map(|at| at.to_rfc3339()),
                u64_to_sql_i64(recording.bytes)?,
                recording.truncated,
            ],
        )?;
        Ok(())
    }

    pub fn finish_recording(
        &self,
        id: Uuid,
        ended_at: Timestamp,
        bytes: u64,
        truncated: bool,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE recordings SET ended_at = ?2, bytes = ?3, truncated = ?4 WHERE id = ?1",
            params![
                id.to_string(),
                ended_at.to_rfc3339(),
                u64_to_sql_i64(bytes)?,
                truncated
            ],
        )?;
        Ok(())
    }

    /// A VM's recordings, newest first, optionally of one kind.
    pub fn list_recordings(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        kind: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RecordingRecord>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, vm_id, owner_key, kind, summary, started_at, ended_at, bytes, truncated
               FROM recordings
              WHERE vm_id = ?1 AND owner_key = ?2 AND (?3 IS NULL OR kind = ?3)
              ORDER BY started_at DESC, id LIMIT ?4",
        )?;
        let rows = statement.query_map(
            params![
                vm_id.to_string(),
                owner_key,
                kind,
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
            row_to_recording,
        )?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn get_recording(
        &self,
        owner_key: &str,
        id: Uuid,
    ) -> Result<Option<RecordingRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT id, vm_id, owner_key, kind, summary, started_at, ended_at, bytes, truncated
                   FROM recordings WHERE id = ?1 AND owner_key = ?2",
                params![id.to_string(), owner_key],
                row_to_recording,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn delete_recording(&self, id: Uuid) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM recordings WHERE id = ?1",
            params![id.to_string()],
        )?;
        Ok(())
    }

    /// Recordings to remove: started before `older_than`, or beyond the
    /// newest `keep_per_vm` of their VM. Rows only; the caller removes files.
    pub fn expired_recordings(
        &self,
        older_than: Timestamp,
        keep_per_vm: usize,
    ) -> Result<Vec<RecordingRecord>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, vm_id, owner_key, kind, summary, started_at, ended_at, bytes, truncated
               FROM (SELECT *, ROW_NUMBER() OVER (PARTITION BY vm_id ORDER BY started_at DESC, id)
                               AS position
                       FROM recordings)
              WHERE started_at < ?1 OR position > ?2",
        )?;
        let rows = statement.query_map(
            params![
                older_than.to_rfc3339(),
                i64::try_from(keep_per_vm).unwrap_or(i64::MAX)
            ],
            row_to_recording,
        )?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn delete_vm(&self, id: Uuid) -> Result<(), StoreError> {
        let n = self
            .conn
            .execute("DELETE FROM vms WHERE id = ?1", params![id.to_string()])?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn insert_execution(&self, exec: &ExecutionRecord) -> Result<(), StoreError> {
        let updated = self.conn.execute(
            "INSERT INTO executions (
               id, vm_id, command, timeout_ms, status, exit_code, stdout, stderr,
               duration_ms, error, created_at, updated_at, owner_key, vm_created_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
             ON CONFLICT(id) DO UPDATE SET
               status=excluded.status, exit_code=excluded.exit_code,
               stdout=excluded.stdout, stderr=excluded.stderr, duration_ms=excluded.duration_ms,
               error=excluded.error, updated_at=excluded.updated_at
             WHERE executions.vm_id=excluded.vm_id
               AND executions.owner_key IS excluded.owner_key
               AND executions.vm_created_at IS excluded.vm_created_at
               AND executions.updated_at <= excluded.updated_at",
            params![
                exec.id.to_string(),
                exec.vm_id.to_string(),
                exec.command,
                exec.timeout_ms,
                exec.status.as_str(),
                exec.exit_code,
                exec.stdout,
                exec.stderr,
                exec.duration_ms,
                exec.error,
                exec.created_at.to_rfc3339(),
                exec.updated_at.to_rfc3339(),
                exec.owner_key,
                exec.vm_created_at.map(|at| at.to_rfc3339()),
            ],
        )?;
        if updated != 1 {
            return Err(StoreError::Conflict(
                "execution ownership or transition changed".into(),
            ));
        }
        Ok(())
    }

    pub fn get_execution(&self, id: Uuid) -> Result<ExecutionRecord, StoreError> {
        self.conn
            .query_row(
                "SELECT id, vm_id, command, timeout_ms, status, exit_code, stdout, stderr,
                        duration_ms, error, created_at, updated_at, owner_key, vm_created_at
                 FROM executions WHERE id = ?1",
                params![id.to_string()],
                row_to_execution,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    pub fn list_executions(&self, vm_id: Option<Uuid>) -> Result<Vec<ExecutionRecord>, StoreError> {
        match vm_id {
            Some(vm_id) => {
                let mut stmt = self.conn.prepare(
                    "SELECT id, vm_id, command, timeout_ms, status, exit_code, stdout, stderr,
                            duration_ms, error, created_at, updated_at, owner_key, vm_created_at
                     FROM executions WHERE vm_id = ?1 ORDER BY created_at DESC",
                )?;
                let rows = stmt.query_map(params![vm_id.to_string()], row_to_execution)?;
                rows.collect::<Result<Vec<_>, _>>()
                    .map_err(StoreError::from)
            }
            None => {
                let mut stmt = self.conn.prepare(
                    "SELECT id, vm_id, command, timeout_ms, status, exit_code, stdout, stderr,
                            duration_ms, error, created_at, updated_at, owner_key, vm_created_at
                     FROM executions ORDER BY created_at DESC",
                )?;
                let rows = stmt.query_map([], row_to_execution)?;
                rows.collect::<Result<Vec<_>, _>>()
                    .map_err(StoreError::from)
            }
        }
    }

    pub fn update_execution(&self, exec: &ExecutionRecord) -> Result<(), StoreError> {
        let n = self.conn.execute(
            "UPDATE executions SET
               status = ?2, exit_code = ?3, stdout = ?4, stderr = ?5,
               duration_ms = ?6, error = ?7, updated_at = ?8
             WHERE id = ?1",
            params![
                exec.id.to_string(),
                exec.status.as_str(),
                exec.exit_code,
                exec.stdout,
                exec.stderr,
                exec.duration_ms,
                exec.error,
                exec.updated_at.to_rfc3339(),
            ],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn upsert_host(&self, host: &HostRecord) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO hosts (host_id, boot_session_id, peer_certificate_sha256, rpc_addr, sandbox_count, free_vcpus, free_memory_mib, healthy, last_heartbeat)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
             ON CONFLICT(host_id) DO UPDATE SET
               boot_session_id = excluded.boot_session_id,
               peer_certificate_sha256 = excluded.peer_certificate_sha256,
               rpc_addr = excluded.rpc_addr,
               sandbox_count = excluded.sandbox_count,
               free_vcpus = excluded.free_vcpus,
               free_memory_mib = excluded.free_memory_mib,
               healthy = excluded.healthy,
               last_heartbeat = excluded.last_heartbeat",
            params![
                host.host_id,
                host.boot_session_id.map(|id| id.to_string()),
                host.peer_certificate_sha256,
                host.rpc_addr,
                host.sandbox_count as i64,
                host.free_vcpus as i64,
                host.free_memory_mib as i64,
                host.healthy as i64,
                host.last_heartbeat.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn list_hosts(&self) -> Result<Vec<HostRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT host_id, boot_session_id, peer_certificate_sha256, rpc_addr, sandbox_count, free_vcpus, free_memory_mib, healthy, last_heartbeat
             FROM hosts ORDER BY host_id",
        )?;
        let rows = stmt.query_map([], |row| {
            let hb: String = row.get(8)?;
            Ok(HostRecord {
                host_id: row.get(0)?,
                boot_session_id: row
                    .get::<_, Option<String>>(1)?
                    .and_then(|value| Uuid::parse_str(&value).ok()),
                peer_certificate_sha256: row.get(2)?,
                rpc_addr: row.get(3)?,
                sandbox_count: row.get::<_, i64>(4)? as usize,
                free_vcpus: row.get::<_, i64>(5)? as u64,
                free_memory_mib: row.get::<_, i64>(6)? as u64,
                healthy: row.get::<_, i64>(7)? != 0,
                last_heartbeat: parse_ts(&hb)?,
                serves_sandbox_routes: false,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn insert_ssh_key(&self, key: &SshKeyRecord) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO ssh_keys (
               id, owner_key, fingerprint, public_key, key_type, created_at, is_active
             ) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                key.id.to_string(),
                key.owner_key,
                key.fingerprint,
                key.public_key,
                key.key_type,
                key.created_at.to_rfc3339(),
                key.is_active as i64,
            ],
        )?;
        Ok(())
    }

    pub fn list_ssh_keys(&self, owner_key: &str) -> Result<Vec<SshKeyRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, owner_key, fingerprint, public_key, key_type, created_at, is_active
             FROM ssh_keys WHERE owner_key = ?1 AND is_active = 1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![owner_key], row_to_ssh_key)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn get_active_ssh_key_for_owner(
        &self,
        owner_key: &str,
        fingerprint: &str,
    ) -> Result<Option<SshKeyRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT id, owner_key, fingerprint, public_key, key_type, created_at, is_active
                 FROM ssh_keys
                 WHERE fingerprint = ?1 AND owner_key = ?2 AND is_active = 1
                 ORDER BY created_at DESC
                 LIMIT 1",
                params![fingerprint, owner_key],
                row_to_ssh_key,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn delete_ssh_key(&self, owner_key: &str, id: Uuid) -> Result<(), StoreError> {
        let n = self.conn.execute(
            "UPDATE ssh_keys SET is_active = 0 WHERE owner_key = ?1 AND id = ?2 AND is_active = 1",
            params![owner_key, id.to_string()],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn upsert_image(&self, image: &ImageRecord) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO images (
               name, tag, rootfs_path, created_at, size_bytes, source_ref, source_digest,
               rootfs_digest, agent_digest, provenance_key_digest, provenance_verified_at,
               golden_snapshot_path, prewarm, operator_base
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
             ON CONFLICT(name, tag) DO UPDATE SET
               rootfs_path = excluded.rootfs_path,
               created_at = excluded.created_at,
               size_bytes = excluded.size_bytes,
               source_ref = excluded.source_ref,
               source_digest = excluded.source_digest,
               rootfs_digest = excluded.rootfs_digest,
               agent_digest = excluded.agent_digest,
               provenance_key_digest = excluded.provenance_key_digest,
               provenance_verified_at = excluded.provenance_verified_at,
               golden_snapshot_path = excluded.golden_snapshot_path,
               prewarm = excluded.prewarm,
               operator_base = excluded.operator_base",
            params![
                image.name,
                image.tag,
                image.rootfs_path,
                image.created_at.to_rfc3339(),
                image.size_bytes as i64,
                image.source_ref,
                image.source_digest,
                image.rootfs_digest,
                image.agent_digest,
                image.provenance_key_digest,
                image.provenance_verified_at.map(|time| time.to_rfc3339()),
                image.golden_snapshot_path,
                image.prewarm,
                image.operator_base,
            ],
        )?;
        Ok(())
    }

    pub fn get_image(&self, name: &str, tag: &str) -> Result<ImageRecord, StoreError> {
        self.conn
            .query_row(
                "SELECT name, tag, rootfs_path, created_at, size_bytes, source_ref, source_digest,
                        rootfs_digest, agent_digest, provenance_key_digest,
                        provenance_verified_at, golden_snapshot_path, prewarm, operator_base
                 FROM images WHERE name = ?1 AND tag = ?2",
                params![name, tag],
                row_to_image,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    pub fn get_image_by_rootfs_path(
        &self,
        rootfs_path: &str,
    ) -> Result<Option<ImageRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT name, tag, rootfs_path, created_at, size_bytes, source_ref, source_digest,
                        rootfs_digest, agent_digest, provenance_key_digest,
                        provenance_verified_at, golden_snapshot_path, prewarm, operator_base
                 FROM images WHERE rootfs_path = ?1",
                params![rootfs_path],
                row_to_image,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn get_image_by_source_digest(
        &self,
        source_digest: &str,
    ) -> Result<Option<ImageRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT name, tag, rootfs_path, created_at, size_bytes, source_ref, source_digest,
                        rootfs_digest, agent_digest, provenance_key_digest,
                        provenance_verified_at, golden_snapshot_path, prewarm, operator_base
                 FROM images WHERE source_digest = ?1 ORDER BY created_at DESC LIMIT 1",
                params![source_digest],
                row_to_image,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn list_images(&self) -> Result<Vec<ImageRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT name, tag, rootfs_path, created_at, size_bytes, source_ref, source_digest,
                    rootfs_digest, agent_digest, provenance_key_digest,
                    provenance_verified_at, golden_snapshot_path, prewarm, operator_base
             FROM images ORDER BY name, tag",
        )?;
        let rows = stmt.query_map([], row_to_image)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn delete_image(&self, name: &str, tag: &str) -> Result<ImageRecord, StoreError> {
        let image = self.get_image(name, tag)?;
        self.conn.execute(
            "DELETE FROM images WHERE name = ?1 AND tag = ?2",
            params![name, tag],
        )?;
        Ok(image)
    }

    /// Insert an immutable desired volume record. Exact replay is idempotent;
    /// reusing an id or tenant-local name for different properties conflicts.
    pub fn insert_volume(&self, volume: &VolumeRecord) -> Result<VolumeRecord, StoreError> {
        if volume.owner_key.is_empty()
            || volume.name.is_empty()
            || volume.provider.is_empty()
            || volume.generation == 0
            || volume.revision == 0
        {
            return Err(StoreError::Conflict(
                "volume identity, provider, generation, and revision are required".into(),
            ));
        }
        let inserted = self.conn.execute(
            "INSERT INTO volumes (
               id, owner_key, name, provider, storage_class, size_bytes, status,
               read_only_many, read_write_once, read_write_many, snapshots, clones,
               host_id, region, zone, generation, revision, last_error, created_at, updated_at,
               init_fingerprint, backing_key
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)
             ON CONFLICT DO NOTHING",
            params![
                volume.id.to_string(),
                volume.owner_key,
                volume.name,
                volume.provider,
                volume.storage_class.as_str(),
                u64_to_sql_i64(volume.size_bytes)?,
                volume.status.as_str(),
                volume.capabilities.read_only_many as i64,
                volume.capabilities.read_write_once as i64,
                volume.capabilities.read_write_many as i64,
                volume.capabilities.snapshots as i64,
                volume.capabilities.clones as i64,
                volume.host_id,
                volume.region,
                volume.zone,
                u64_to_sql_i64(volume.generation)?,
                u64_to_sql_i64(volume.revision)?,
                volume.last_error,
                volume.created_at.to_rfc3339(),
                volume.updated_at.to_rfc3339(),
                volume.init_fingerprint,
                volume.backing_key.map(|key| key.to_string()),
            ],
        )?;
        if inserted == 1 {
            return Ok(volume.clone());
        }
        let existing = self
            .get_volume(&volume.owner_key, volume.id)
            .or_else(|_| self.get_volume_by_name(&volume.owner_key, &volume.name))?;
        if same_immutable_volume(&existing, volume) {
            Ok(existing)
        } else {
            Err(StoreError::Conflict(
                "volume id or name already exists with different immutable properties".into(),
            ))
        }
    }

    pub fn get_volume(&self, owner_key: &str, id: Uuid) -> Result<VolumeRecord, StoreError> {
        self.conn
            .query_row(
                "SELECT id, owner_key, name, provider, storage_class, size_bytes, status,
                        read_only_many, read_write_once, read_write_many, snapshots, clones,
                        host_id, region, zone, generation, revision, last_error, created_at, updated_at,
                        init_fingerprint, backing_key
                 FROM volumes WHERE id = ?1 AND owner_key = ?2",
                params![id.to_string(), owner_key],
                row_to_volume,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    fn get_volume_by_name(&self, owner_key: &str, name: &str) -> Result<VolumeRecord, StoreError> {
        self.conn
            .query_row(
                "SELECT id, owner_key, name, provider, storage_class, size_bytes, status,
                        read_only_many, read_write_once, read_write_many, snapshots, clones,
                        host_id, region, zone, generation, revision, last_error, created_at, updated_at,
                        init_fingerprint, backing_key
                 FROM volumes WHERE name = ?1 AND owner_key = ?2",
                params![name, owner_key],
                row_to_volume,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    pub fn list_volumes(&self, owner_key: &str) -> Result<Vec<VolumeRecord>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, owner_key, name, provider, storage_class, size_bytes, status,
                    read_only_many, read_write_once, read_write_many, snapshots, clones,
                    host_id, region, zone, generation, revision, last_error, created_at, updated_at,
                    init_fingerprint, backing_key
             FROM volumes WHERE owner_key = ?1 ORDER BY created_at, id",
        )?;
        let volumes = statement
            .query_map(params![owner_key], row_to_volume)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)?;
        Ok(volumes)
    }

    pub fn transition_volume(
        &self,
        owner_key: &str,
        id: Uuid,
        transition: VolumeTransition<'_>,
    ) -> Result<VolumeRecord, StoreError> {
        let changed = self.conn.execute(
            "UPDATE volumes
             SET status = ?5, revision = revision + 1, last_error = ?6, updated_at = ?7
             WHERE id = ?1 AND owner_key = ?2 AND status = ?3 AND revision = ?4
               AND backing_key IS ?8",
            params![
                id.to_string(),
                owner_key,
                transition.expected_status.as_str(),
                u64_to_sql_i64(transition.expected_revision)?,
                transition.status.as_str(),
                transition.last_error,
                transition.updated_at.to_rfc3339(),
                transition.expected_backing_key.map(|key| key.to_string()),
            ],
        )?;
        if changed != 1 {
            return if self.get_volume(owner_key, id).is_ok() {
                Err(StoreError::Conflict("stale volume transition".into()))
            } else {
                Err(StoreError::NotFound)
            };
        }
        self.get_volume(owner_key, id)
    }

    /// Return this host's volumes left `copying` by a copy that a stopped
    /// taritd never finished to `available`. Copies run in the taritd
    /// process, so at startup none is in progress. Returns how many.
    pub fn release_copying_volumes(
        &self,
        host_id: &str,
        now: Timestamp,
    ) -> Result<usize, StoreError> {
        Ok(self.conn.execute(
            "UPDATE volumes SET status = 'available', revision = revision + 1, updated_at = ?2
              WHERE status = 'copying' AND (host_id = ?1 OR host_id IS NULL)",
            params![host_id, now.to_rfc3339()],
        )?)
    }

    pub fn begin_volume_delete(
        &self,
        owner_key: &str,
        id: Uuid,
        expected_status: VolumeStatus,
        expected_revision: u64,
        expected_backing_key: Option<Uuid>,
        updated_at: Timestamp,
    ) -> Result<VolumeRecord, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let attached: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM vm_volume_attachments WHERE volume_id = ?1)",
            params![id.to_string()],
            |row| row.get(0),
        )?;
        if attached {
            return Err(StoreError::Conflict("volume is attached to a VM".into()));
        }
        let next_revision = expected_revision
            .checked_add(1)
            .ok_or_else(|| StoreError::Conflict("volume revision exhausted".into()))?;
        let changed = tx.execute(
            "UPDATE volumes SET status = 'deleting', revision = ?1, last_error = NULL,
             updated_at = ?2 WHERE id = ?3 AND owner_key = ?4 AND status = ?5 AND revision = ?6
             AND backing_key IS ?7",
            params![
                u64_to_sql_i64(next_revision)?,
                updated_at.to_rfc3339(),
                id.to_string(),
                owner_key,
                expected_status.as_str(),
                u64_to_sql_i64(expected_revision)?,
                expected_backing_key.map(|key| key.to_string()),
            ],
        )?;
        if changed != 1 {
            return Err(StoreError::Conflict("stale volume deletion claim".into()));
        }
        tx.commit()?;
        self.get_volume(owner_key, id)
    }

    pub fn delete_volume_metadata(
        &self,
        owner_key: &str,
        id: Uuid,
        expected_revision: u64,
        expected_backing_key: Option<Uuid>,
    ) -> Result<(), StoreError> {
        let attached: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM vm_volume_attachments WHERE volume_id = ?1)",
            params![id.to_string()],
            |row| row.get(0),
        )?;
        if attached {
            return Err(StoreError::Conflict("volume is attached to a VM".into()));
        }
        let changed = self.conn.execute(
            "DELETE FROM volumes
             WHERE id = ?1 AND owner_key = ?2 AND status = 'deleting' AND revision = ?3
               AND backing_key IS ?4",
            params![
                id.to_string(),
                owner_key,
                u64_to_sql_i64(expected_revision)?,
                expected_backing_key.map(|key| key.to_string()),
            ],
        )?;
        if changed != 1 {
            return if self.get_volume(owner_key, id).is_ok() {
                Err(StoreError::Conflict("stale volume deletion".into()))
            } else {
                Err(StoreError::NotFound)
            };
        }
        Ok(())
    }

    /// Atomically acquire the desired VM-volume bindings. The transaction is
    /// the durable RWO fence; providers advertising RWX may bind many writers.
    /// `authoritative` says these volume rows are the node's own (a single
    /// node), so an attachment must name the incarnation each row records; on
    /// a fleet worker they are a copy and the fleet's bind is the fence.
    pub fn bind_vm_volumes(
        &self,
        attachments: &[VmVolumeAttachmentRecord],
        authoritative: bool,
    ) -> Result<(), StoreError> {
        if attachments.len() > 15 {
            return Err(StoreError::Conflict(
                "a VM supports at most 15 persistent data volumes".into(),
            ));
        }
        let tx = self.conn.unchecked_transaction()?;
        for attachment in attachments {
            if attachment.owner_key.is_empty()
                || attachment.volume_generation == 0
                || usize::from(attachment.device_index) >= attachments.len()
            {
                return Err(StoreError::Conflict(
                    "invalid VM volume attachment identity".into(),
                ));
            }
            let volume = tx
                .query_row(
                    "SELECT owner_key, status, generation, read_only_many, read_write_once,
                            read_write_many, backing_key
                     FROM volumes WHERE id = ?1 AND EXISTS (
                         SELECT 1 FROM vms WHERE id = ?2 AND owner_key = ?3
                     )",
                    params![
                        attachment.volume_id.to_string(),
                        attachment.vm_id.to_string(),
                        attachment.owner_key
                    ],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            sql_i64_to_u64(row.get(2)?, 2, "invalid volume generation")?,
                            row.get::<_, i64>(3)? != 0,
                            row.get::<_, i64>(4)? != 0,
                            row.get::<_, i64>(5)? != 0,
                            backing_key_col(row, 6)?,
                        ))
                    },
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            if volume.0 != attachment.owner_key
                || (authoritative && volume.6 != attachment.backing_key)
                || volume.1 != VolumeStatus::Available.as_str()
                || volume.2 != attachment.volume_generation
                || (attachment.mode == VolumeAttachmentMode::ReadOnly && !volume.3)
                || (attachment.mode == VolumeAttachmentMode::ReadWrite && !volume.4 && !volume.5)
            {
                return Err(StoreError::Conflict(
                    "volume is unavailable, belongs to another tenant, or lacks the requested access mode"
                        .into(),
                ));
            }
            let existing = tx
                .query_row(
                    "SELECT device_index, owner_key, mode, volume_generation, backing_key
                     FROM vm_volume_attachments WHERE vm_id = ?1 AND volume_id = ?2",
                    params![
                        attachment.vm_id.to_string(),
                        attachment.volume_id.to_string()
                    ],
                    |row| {
                        Ok((
                            row.get::<_, u8>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            sql_i64_to_u64(row.get(3)?, 3, "invalid attachment generation")?,
                            backing_key_col(row, 4)?,
                        ))
                    },
                )
                .optional()?;
            if let Some(existing) = existing {
                if existing
                    != (
                        attachment.device_index,
                        attachment.owner_key.clone(),
                        attachment.mode.as_str().to_string(),
                        attachment.volume_generation,
                        attachment.backing_key,
                    )
                {
                    return Err(StoreError::Conflict(
                        "VM volume attachment replay changed immutable properties".into(),
                    ));
                }
                continue;
            }
            let conflicting_access: bool = !volume.5
                && tx.query_row(
                    "SELECT EXISTS(
                       SELECT 1 FROM vm_volume_attachments
                       WHERE volume_id = ?1 AND (?2 = 'read_write' OR mode = 'read_write')
                     )",
                    params![attachment.volume_id.to_string(), attachment.mode.as_str()],
                    |row| row.get(0),
                )?;
            if conflicting_access {
                return Err(StoreError::Conflict(
                    "read-write volume attachment is exclusive".into(),
                ));
            }
            tx.execute(
                "INSERT INTO vm_volume_attachments
                 (vm_id, volume_id, device_index, owner_key, mode, volume_generation, created_at,
                  backing_key)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    attachment.vm_id.to_string(),
                    attachment.volume_id.to_string(),
                    attachment.device_index,
                    attachment.owner_key,
                    attachment.mode.as_str(),
                    u64_to_sql_i64(attachment.volume_generation)?,
                    attachment.created_at.to_rfc3339(),
                    attachment.backing_key.map(|key| key.to_string()),
                ],
            )
            .map_err(|error| {
                constraint_conflict(
                    error,
                    "volume is already attached read-write or device index is occupied",
                )
            })?;
            // A writer can change the contents, so a revision read before
            // this grant must no longer authorize a rollback over them.
            if attachment.mode == VolumeAttachmentMode::ReadWrite {
                tx.execute(
                    "UPDATE volumes SET revision = revision + 1, updated_at = ?2 WHERE id = ?1",
                    params![
                        attachment.volume_id.to_string(),
                        attachment.created_at.to_rfc3339()
                    ],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_vm_volume_attachments(
        &self,
        owner_key: &str,
        vm_id: Uuid,
    ) -> Result<Vec<VmVolumeAttachmentRecord>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT vm_id, volume_id, device_index, owner_key, mode, volume_generation, created_at,
                    backing_key
             FROM vm_volume_attachments WHERE vm_id = ?1 AND owner_key = ?2
             ORDER BY device_index",
        )?;
        let rows = statement.query_map(params![vm_id.to_string(), owner_key], |row| {
            let mode = row.get::<_, String>(4)?;
            let vm_id = row.get::<_, String>(0)?;
            let volume_id = row.get::<_, String>(1)?;
            Ok(VmVolumeAttachmentRecord {
                vm_id: parse_uuid_col(&vm_id, 0)?,
                volume_id: parse_uuid_col(&volume_id, 1)?,
                device_index: row.get(2)?,
                owner_key: row.get(3)?,
                mode: VolumeAttachmentMode::parse(&mode).ok_or_else(|| {
                    invalid_text_error(4, format!("invalid attachment mode: {mode}"))
                })?,
                volume_generation: sql_i64_to_u64(row.get(5)?, 5, "invalid attachment generation")?,
                created_at: parse_ts(&row.get::<_, String>(6)?)?,
                backing_key: backing_key_col(row, 7)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn unbind_vm_volumes(&self, owner_key: &str, vm_id: Uuid) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM vm_volume_attachments WHERE vm_id = ?1 AND owner_key = ?2",
            params![vm_id.to_string(), owner_key],
        )?;
        Ok(())
    }

    pub fn volume_attachment_count(
        &self,
        owner_key: &str,
        volume_id: Uuid,
    ) -> Result<u64, StoreError> {
        let count = self.conn.query_row(
            "SELECT COUNT(*) FROM vm_volume_attachments WHERE owner_key = ?1 AND volume_id = ?2",
            params![owner_key, volume_id.to_string()],
            |row| row.get::<_, i64>(0),
        )?;
        sql_i64_to_u64(count, 0, "invalid volume attachment count").map_err(StoreError::from)
    }

    pub fn enqueue_usage(&self, e: &UsageEvent) -> Result<(), StoreError> {
        self.conn
            .prepare_cached(
                "INSERT OR IGNORE INTO usage_outbox (
               id, api_key_id, owner_key, host_id, vm_id, kind, seconds, duration_ms,
               window_start, window_end, created_at, memory_mib, vcpus
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            )?
            .execute(params![
                e.id.to_string(),
                e.api_key_id,
                e.owner_key,
                e.host_id,
                e.vm_id.to_string(),
                e.kind.as_str(),
                e.seconds,
                e.duration_ms,
                e.window_start.to_rfc3339(),
                e.window_end.to_rfc3339(),
                e.created_at.to_rfc3339(),
                e.memory_mib.map(u64_to_sql_i64).transpose()?,
                e.vcpus,
            ])?;
        Ok(())
    }

    pub fn list_unsent_usage(&self, limit: usize) -> Result<Vec<UsageEvent>, StoreError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT id, api_key_id, owner_key, host_id, vm_id, kind, seconds, duration_ms,
                    window_start, window_end, created_at, memory_mib, vcpus
             FROM usage_outbox WHERE sent = 0 ORDER BY created_at LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], row_to_usage)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn mark_usage_sent(&self, ids: &[Uuid]) -> Result<(), StoreError> {
        mark_outbox_sent(&self.conn, "usage_outbox", ids)
    }

    pub fn enqueue_audit(&self, e: &AuditEvent) -> Result<(), StoreError> {
        self.conn
            .prepare_cached(
                "INSERT OR IGNORE INTO audit_outbox (
               id, api_key_id, owner_key, host_id, vm_id, action, outcome, detail, created_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            )?
            .execute(params![
                e.id.to_string(),
                e.api_key_id,
                e.owner_key,
                e.host_id,
                e.vm_id.as_ref().map(|id| id.to_string()),
                e.action,
                e.outcome,
                e.detail,
                e.created_at.to_rfc3339(),
            ])?;
        Ok(())
    }

    pub fn list_unsent_audit(&self, limit: usize) -> Result<Vec<AuditEvent>, StoreError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT id, api_key_id, owner_key, host_id, vm_id, action, outcome, detail, created_at
             FROM audit_outbox WHERE sent = 0 ORDER BY created_at LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], row_to_audit)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn mark_audit_sent(&self, ids: &[Uuid]) -> Result<(), StoreError> {
        mark_outbox_sent(&self.conn, "audit_outbox", ids)
    }

    /// Freeze the first confirmed teardown boundary before attempting outbox
    /// writes. A failed final transaction must never move this end on retry.
    pub fn freeze_billing_end(
        &self,
        vm_id: Uuid,
        end: Timestamp,
    ) -> Result<Option<Timestamp>, StoreError> {
        self.conn.execute(
            "INSERT OR IGNORE INTO billing_runtime_end (vm_id, ended_at)
             SELECT vm_id, ?2 FROM billing_watermark WHERE vm_id = ?1",
            params![vm_id.to_string(), end.to_rfc3339()],
        )?;
        self.get_billing_end(vm_id)
    }

    pub fn get_billing_end(&self, vm_id: Uuid) -> Result<Option<Timestamp>, StoreError> {
        self.conn
            .query_row(
                "SELECT ended_at FROM billing_runtime_end WHERE vm_id = ?1",
                params![vm_id.to_string()],
                |row| {
                    let ts: String = row.get(0)?;
                    parse_ts(&ts)
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Commit the event and interval advancement/closure as one durable unit.
    /// The caller holds the store mutex from watermark read through this write.
    pub fn commit_runtime_usage(
        &self,
        event: &UsageEvent,
        final_interval: bool,
    ) -> Result<(), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        self.enqueue_usage(event)?;
        if final_interval {
            self.clear_billing_watermark(event.vm_id)?;
        } else {
            self.set_billing_watermark(event.vm_id, event.window_end)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn set_billing_watermark(&self, vm_id: Uuid, ts: Timestamp) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO billing_watermark (vm_id, last_billed_at) VALUES (?1,?2)
             ON CONFLICT(vm_id) DO UPDATE SET last_billed_at = excluded.last_billed_at",
            params![vm_id.to_string(), ts.to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn get_billing_watermark(&self, vm_id: Uuid) -> Result<Option<Timestamp>, StoreError> {
        self.conn
            .query_row(
                "SELECT last_billed_at FROM billing_watermark WHERE vm_id = ?1",
                params![vm_id.to_string()],
                |row| {
                    let ts: String = row.get(0)?;
                    parse_ts(&ts)
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn clear_billing_watermark(&self, vm_id: Uuid) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM billing_watermark WHERE vm_id = ?1",
            params![vm_id.to_string()],
        )?;
        Ok(())
    }

    /// Per-key usage totals over `[from, to)` from the local outbox, sent or
    /// not. A single host without a fleet store keeps its events here, so this
    /// is its source of truth. Timestamps are UTC RFC3339, so text order is
    /// time order.
    pub fn local_usage_summary(
        &self,
        filter: UsageFilter<'_>,
        from: Timestamp,
        to: Timestamp,
    ) -> Result<Vec<UsageSummary>, StoreError> {
        // Without per_vm every VM shares the NULL group.
        let mut stmt = self.conn.prepare(
            "SELECT api_key_id, owner_key, CASE WHEN ?5 THEN vm_id END AS vm,
               COALESCE(SUM(CASE WHEN kind = 'vm_runtime' THEN seconds END), 0.0),
               COALESCE(SUM(CASE WHEN kind = 'exec' THEN 1 ELSE 0 END), 0),
               COALESCE(SUM(CASE WHEN kind = 'exec' THEN duration_ms END), 0),
               COALESCE(SUM(CASE WHEN kind = 'vm_runtime' THEN seconds * vcpus END), 0.0),
               COALESCE(SUM(CASE WHEN kind = 'vm_runtime' THEN seconds * memory_mib END), 0.0),
               COALESCE(SUM(CASE WHEN kind = 'vm_runtime' AND (vcpus IS NULL OR memory_mib IS NULL)
                                 THEN seconds END), 0.0)
             FROM usage_outbox
             WHERE window_end >= ?2 AND window_end < ?3
               AND (?1 IS NULL OR api_key_id = ?1)
               AND (?4 IS NULL OR vm_id = ?4)
             GROUP BY api_key_id, owner_key, vm
             ORDER BY api_key_id, vm",
        )?;
        let rows = stmt.query_map(
            params![
                filter.api_key_id,
                from.to_rfc3339(),
                to.to_rfc3339(),
                filter.vm_id.map(|id| id.to_string()),
                filter.per_vm
            ],
            |row| {
                let vm: Option<String> = row.get(2)?;
                Ok(UsageSummary {
                    api_key_id: row.get(0)?,
                    owner_key: row.get(1)?,
                    vm_id: vm.map(|vm| parse_uuid_col(&vm, 2)).transpose()?,
                    vm_runtime_seconds: row.get(3)?,
                    exec_count: row.get(4)?,
                    exec_duration_ms: row.get(5)?,
                    vcpu_seconds: row.get(6)?,
                    memory_mib_seconds: row.get(7)?,
                    unshaped_runtime_seconds: row.get(8)?,
                })
            },
        )?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Recent audit events from the local outbox, newest first.
    pub fn list_local_audit(
        &self,
        api_key_id: Option<&str>,
        vm_id: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<AuditEvent>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, api_key_id, owner_key, host_id, vm_id, action, outcome, detail, created_at
             FROM audit_outbox
             WHERE (?1 IS NULL OR api_key_id = ?1)
               AND (?2 IS NULL OR vm_id = ?2)
             ORDER BY created_at DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(
            params![api_key_id, vm_id.map(|id| id.to_string()), limit],
            row_to_audit,
        )?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Drop every outbox row older than `older_than`, sent or not. Only for a
    /// host with no fleet store, where nothing is ever marked sent.
    pub fn prune_local_outbox(&self, older_than: Timestamp) -> Result<(), StoreError> {
        let older_than = older_than.to_rfc3339();
        self.conn.execute(
            "DELETE FROM usage_outbox WHERE created_at < ?1",
            params![older_than],
        )?;
        self.conn.execute(
            "DELETE FROM audit_outbox WHERE created_at < ?1",
            params![older_than],
        )?;
        Ok(())
    }

    /// Delete up to `limit` finished executions last updated before
    /// `older_than`, oldest first. Returns how many were deleted, so a caller
    /// can prune a large backlog in short batches.
    pub fn prune_finished_executions(
        &self,
        older_than: Timestamp,
        limit: usize,
    ) -> Result<usize, StoreError> {
        let deleted = self.conn.execute(
            "DELETE FROM executions WHERE rowid IN (
               SELECT rowid FROM executions
                WHERE updated_at < ?1 AND status IN ('completed', 'failed')
                ORDER BY updated_at LIMIT ?2
             )",
            params![
                older_than.to_rfc3339(),
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
        )?;
        Ok(deleted)
    }

    /// Delete up to `limit` rows of deleted (`stopped`) VMs last updated
    /// before `older_than`, oldest first, skipping any that a hibernation,
    /// volume attachment, private snapshot lease or unfinished fork still
    /// names. Until its row is gone a VM's id cannot be used again, so the
    /// cutoff is also how long a client-chosen id stays reserved. Returns how
    /// many rows were deleted.
    pub fn prune_stopped_vms(
        &self,
        older_than: Timestamp,
        limit: usize,
    ) -> Result<usize, StoreError> {
        let deleted = self.conn.execute(
            "DELETE FROM vms WHERE rowid IN (
               SELECT v.rowid FROM vms v
                WHERE v.status = 'stopped' AND v.updated_at < ?1
                  AND NOT EXISTS (SELECT 1 FROM hibernations h WHERE h.vm_id = v.id)
                  AND NOT EXISTS (SELECT 1 FROM vm_volume_attachments a WHERE a.vm_id = v.id)
                  AND NOT EXISTS (
                    SELECT 1 FROM snapshots s WHERE s.ephemeral_owner_vm_id = v.id)
                  AND NOT EXISTS (
                    SELECT 1 FROM vm_fork_operations f
                     WHERE f.child_vm_id = v.id AND f.status = 'preparing')
                ORDER BY v.updated_at LIMIT ?2
             )",
            params![
                older_than.to_rfc3339(),
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
        )?;
        Ok(deleted)
    }

    /// Prune expired failures and commits whose child is gone. A retained VM
    /// row still fences its id after the failed operation expires.
    pub fn prune_finished_fork_operations(
        &self,
        older_than: Timestamp,
        limit: usize,
    ) -> Result<usize, StoreError> {
        let deleted = self.conn.execute(
            "DELETE FROM vm_fork_operations WHERE rowid IN (
               SELECT f.rowid FROM vm_fork_operations f
                WHERE f.updated_at < ?1 AND (f.status = 'failed' OR (f.status = 'committed'
                  AND NOT EXISTS (SELECT 1 FROM vms v WHERE v.id = f.child_vm_id)))
                ORDER BY f.updated_at LIMIT ?2
             )",
            params![
                older_than.to_rfc3339(),
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
        )?;
        Ok(deleted)
    }

    pub fn prune_sent_outbox(&self, older_than: Timestamp) -> Result<(), StoreError> {
        let older_than = older_than.to_rfc3339();
        self.conn.execute(
            "DELETE FROM usage_outbox WHERE sent = 1 AND created_at < ?1",
            params![older_than],
        )?;
        self.conn.execute(
            "DELETE FROM audit_outbox WHERE sent = 1 AND created_at < ?1",
            params![older_than],
        )?;
        Ok(())
    }
}

fn row_to_vm(row: &rusqlite::Row<'_>) -> Result<VmRecord, rusqlite::Error> {
    let id: String = row.get(0)?;
    let status: String = row.get(4)?;
    let revision_i64: i64 = row.get(5)?;
    let revision = u64::try_from(revision_i64)
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(5, revision_i64))?;
    let startup_path: Option<String> = row.get(6)?;
    let runtime_overlay_path: Option<String> = row.get(13)?;
    let runtime_jail_path: Option<String> = row.get(14)?;
    let runtime_artifact_paths: Option<String> = row.get(15)?;
    let runtime_layout = match (
        runtime_overlay_path,
        runtime_jail_path,
        runtime_artifact_paths,
    ) {
        (None, None, None) => None,
        (overlay_path, jail_path, artifact_paths) => {
            let artifact_paths = artifact_paths
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        15,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?
                .unwrap_or_default();
            Some(VmRuntimeLayout {
                overlay_path,
                jail_path,
                artifact_paths,
            })
        }
    };
    let created_at: String = row.get(18)?;
    let updated_at: String = row.get(19)?;
    Ok(VmRecord {
        id: parse_uuid_col(&id, 0)?,
        host_id: row.get(1)?,
        owner_key: row.get(2)?,
        api_key_id: row.get(3)?,
        status: VmStatus::parse(&status).unwrap_or(VmStatus::Error),
        revision,
        startup_path: startup_path.as_deref().and_then(VmStartupPath::parse),
        memory_mib: row.get(7)?,
        vcpus: row.get(8)?,
        kernel_path: row.get(9)?,
        rootfs_path: row.get(10)?,
        rootfs_read_only: row.get(11)?,
        cmdline: row.get(12)?,
        runtime_layout,
        socket_path: row.get(16)?,
        pid: row.get(17)?,
        created_at: parse_ts(&created_at)?,
        updated_at: parse_ts(&updated_at)?,
    })
}

fn row_to_fork_operation(row: &rusqlite::Row<'_>) -> Result<ForkOperationRecord, rusqlite::Error> {
    let child_vm_id: String = row.get(0)?;
    let source_vm_id: String = row.get(1)?;
    let target_boot_session_id: Option<String> = row.get(5)?;
    let status: String = row.get(6)?;
    let child_created_at: Option<String> = row.get(7)?;
    let created_at: String = row.get(8)?;
    let updated_at: String = row.get(9)?;
    let status = ForkOperationStatus::parse(&status).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            6,
            rusqlite::types::Type::Text,
            format!("invalid fork operation status {status}").into(),
        )
    })?;
    Ok(ForkOperationRecord {
        child_vm_id: parse_uuid_col(&child_vm_id, 0)?,
        source_vm_id: parse_uuid_col(&source_vm_id, 1)?,
        owner_key: row.get(2)?,
        source_host_id: row.get(3)?,
        target_host_id: row.get(4)?,
        target_boot_session_id: target_boot_session_id
            .as_deref()
            .map(|value| parse_uuid_col(value, 5))
            .transpose()?,
        status,
        child_created_at: child_created_at.as_deref().map(parse_ts).transpose()?,
        created_at: parse_ts(&created_at)?,
        updated_at: parse_ts(&updated_at)?,
    })
}

fn migrate_fork_operations(conn: &Connection) -> Result<(), rusqlite::Error> {
    let tx = conn.unchecked_transaction()?;
    let legacy: bool = tx.query_row(
        "SELECT instr(sql, ?1) = 0 FROM sqlite_schema WHERE name = 'vm_fork_operations'",
        ["'failed'"],
        |row| row.get(0),
    )?;
    if legacy {
        // Replace the two-state CHECK. The retention index is recreated on open.
        tx.execute_batch(
            "DROP INDEX IF EXISTS vm_fork_operations_updated;
             ALTER TABLE vm_fork_operations RENAME COLUMN status TO old_status;
             ALTER TABLE vm_fork_operations ADD COLUMN status TEXT NOT NULL DEFAULT 'preparing'
               CHECK (status IN ('preparing','committed','failed'));
             UPDATE vm_fork_operations SET status = old_status;
             ALTER TABLE vm_fork_operations DROP COLUMN old_status;
             UPDATE vm_fork_operations AS f
                SET status = 'failed', child_created_at = v.created_at, updated_at = v.updated_at
               FROM vms AS v
              WHERE f.status = 'preparing' AND f.child_created_at IS NULL AND v.status = 'error'
                AND f.child_vm_id = v.id AND f.owner_key = v.owner_key AND f.target_host_id = v.host_id;",
        )?;
    }
    // Recording the failure in the VM write also covers process death before
    // the fork handler can observe restore's result.
    for (trigger, event) in [("insert", "INSERT"), ("update", "UPDATE OF status")] {
        tx.execute_batch(&format!(
            "CREATE TRIGGER IF NOT EXISTS fail_preparing_fork_on_{trigger}
             AFTER {event} ON vms WHEN NEW.status = 'error' BEGIN
               UPDATE vm_fork_operations
                  SET status = 'failed', child_created_at = NEW.created_at, updated_at = NEW.updated_at
                WHERE child_vm_id = NEW.id AND owner_key = NEW.owner_key AND target_host_id = NEW.host_id
                  AND status = 'preparing' AND child_created_at IS NULL;
             END;"
        ))?;
    }
    tx.commit()
}

fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, rusqlite::Error> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let columns = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for existing in columns {
        if existing? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn ensure_column(
    conn: &Connection,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<(), rusqlite::Error> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let columns = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for existing in columns {
        if existing? == column {
            return Ok(());
        }
    }
    conn.execute(
        &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
        [],
    )?;
    Ok(())
}

fn mark_outbox_sent(conn: &Connection, table: &str, ids: &[Uuid]) -> Result<(), StoreError> {
    if ids.is_empty() {
        return Ok(());
    }

    let placeholders = vec!["?"; ids.len()].join(",");
    let sql = format!("UPDATE {table} SET sent = 1 WHERE id IN ({placeholders})");
    let id_strings = ids.iter().map(|id| id.to_string()).collect::<Vec<_>>();
    conn.execute(&sql, params_from_iter(id_strings))?;
    Ok(())
}

fn row_to_execution(row: &rusqlite::Row<'_>) -> Result<ExecutionRecord, rusqlite::Error> {
    let id: String = row.get(0)?;
    let vm_id: String = row.get(1)?;
    let status: String = row.get(4)?;
    let created_at: String = row.get(10)?;
    let updated_at: String = row.get(11)?;
    Ok(ExecutionRecord {
        id: Uuid::parse_str(&id).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
        })?,
        vm_id: Uuid::parse_str(&vm_id).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
        })?,
        owner_key: row.get(12)?,
        vm_created_at: row
            .get::<_, Option<String>>(13)?
            .map(|value| parse_ts(&value))
            .transpose()?,
        command: row.get(2)?,
        timeout_ms: row.get(3)?,
        status: ExecutionStatus::parse(&status).unwrap_or(ExecutionStatus::Failed),
        exit_code: row.get(5)?,
        stdout: row.get(6)?,
        stderr: row.get(7)?,
        duration_ms: row.get(8)?,
        error: row.get(9)?,
        created_at: parse_ts(&created_at)?,
        updated_at: parse_ts(&updated_at)?,
    })
}

fn row_to_ssh_key(row: &rusqlite::Row<'_>) -> Result<SshKeyRecord, rusqlite::Error> {
    let id: String = row.get(0)?;
    let created_at: String = row.get(5)?;
    Ok(SshKeyRecord {
        id: Uuid::parse_str(&id).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
        })?,
        owner_key: row.get(1)?,
        fingerprint: row.get(2)?,
        public_key: row.get(3)?,
        key_type: row.get(4)?,
        created_at: parse_ts(&created_at)?,
        is_active: row.get::<_, i64>(6)? != 0,
    })
}

fn row_to_image(row: &rusqlite::Row<'_>) -> Result<ImageRecord, rusqlite::Error> {
    let created_at: String = row.get(3)?;
    let size_bytes: i64 = row.get(4)?;
    let provenance_verified_at: Option<String> = row.get(10)?;
    Ok(ImageRecord {
        name: row.get(0)?,
        tag: row.get(1)?,
        rootfs_path: row.get(2)?,
        created_at: parse_ts(&created_at)?,
        size_bytes: size_bytes.max(0) as u64,
        source_ref: row.get(5)?,
        source_digest: row.get(6)?,
        rootfs_digest: row.get(7)?,
        agent_digest: row.get(8)?,
        provenance_key_digest: row.get(9)?,
        provenance_verified_at: provenance_verified_at
            .as_deref()
            .map(parse_ts)
            .transpose()?,
        golden_snapshot_path: row.get(11)?,
        prewarm: row.get(12)?,
        operator_base: row.get(13)?,
    })
}

fn row_to_volume(row: &rusqlite::Row<'_>) -> Result<VolumeRecord, rusqlite::Error> {
    let id: String = row.get(0)?;
    let storage_class: String = row.get(4)?;
    let status: String = row.get(6)?;
    let created_at: String = row.get(18)?;
    let updated_at: String = row.get(19)?;
    Ok(VolumeRecord {
        id: parse_uuid_col(&id, 0)?,
        owner_key: row.get(1)?,
        name: row.get(2)?,
        provider: row.get(3)?,
        storage_class: VolumeStorageClass::parse(&storage_class).ok_or_else(|| {
            invalid_text_error(4, format!("invalid volume storage class: {storage_class}"))
        })?,
        size_bytes: sql_i64_to_u64(row.get(5)?, 5, "invalid volume size")?,
        status: VolumeStatus::parse(&status)
            .ok_or_else(|| invalid_text_error(6, format!("invalid volume status: {status}")))?,
        capabilities: VolumeCapabilities {
            read_only_many: row.get::<_, i64>(7)? != 0,
            read_write_once: row.get::<_, i64>(8)? != 0,
            read_write_many: row.get::<_, i64>(9)? != 0,
            snapshots: row.get::<_, i64>(10)? != 0,
            clones: row.get::<_, i64>(11)? != 0,
        },
        host_id: row.get(12)?,
        region: row.get(13)?,
        zone: row.get(14)?,
        generation: sql_i64_to_u64(row.get(15)?, 15, "invalid volume generation")?,
        revision: sql_i64_to_u64(row.get(16)?, 16, "invalid volume revision")?,
        last_error: row.get(17)?,
        created_at: parse_ts(&created_at)?,
        updated_at: parse_ts(&updated_at)?,
        // Anything but text, which SQLite does not prevent, reads as a row
        // without a fingerprint rather than failing the whole row.
        init_fingerprint: row.get_ref(20)?.as_str().ok().map(str::to_owned),
        backing_key: backing_key_col(row, 21)?,
    })
}

/// NULL is a row recorded before backing keys; anything but a canonical
/// UUID fails the row, since reading it as NULL would name another file.
fn backing_key_col(
    row: &rusqlite::Row<'_>,
    column: usize,
) -> Result<Option<Uuid>, rusqlite::Error> {
    let Some(text) = row.get::<_, Option<String>>(column)? else {
        return Ok(None);
    };
    match Uuid::parse_str(&text) {
        Ok(key) if key.to_string() == text => Ok(Some(key)),
        _ => Err(invalid_text_error(
            column,
            format!("invalid backing key: {text}"),
        )),
    }
}

/// Whether two records describe the same volume resource; status, revision,
/// what it was initialised from and its incarnation are not compared.
pub fn same_immutable_volume(left: &VolumeRecord, right: &VolumeRecord) -> bool {
    left.id == right.id
        && left.owner_key == right.owner_key
        && left.name == right.name
        && left.provider == right.provider
        && left.storage_class == right.storage_class
        && left.size_bytes == right.size_bytes
        && left.capabilities.same_access_modes(&right.capabilities)
        && left.host_id == right.host_id
        && left.region == right.region
        && left.zone == right.zone
        && left.generation == right.generation
}

fn row_to_secret(row: &rusqlite::Row<'_>) -> Result<StoredSecret, rusqlite::Error> {
    let hosts_json: String = row.get(5)?;
    let hosts = serde_json::from_str(&hosts_json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(error))
    })?;
    let created_at: String = row.get(8)?;
    let updated_at: String = row.get(9)?;
    Ok(StoredSecret {
        owner_key: row.get(0)?,
        name: row.get(1)?,
        version: sql_i64_to_u64(row.get(2)?, 2, "invalid secret version")?,
        sealed: SealedValue {
            nonce: row.get(3)?,
            ciphertext: row.get(4)?,
        },
        spec: SecretSpec {
            hosts,
            header: row.get(6)?,
            format: row.get(7)?,
        },
        created_at: parse_ts(&created_at)?,
        updated_at: parse_ts(&updated_at)?,
    })
}

fn row_to_recording(row: &rusqlite::Row<'_>) -> Result<RecordingRecord, rusqlite::Error> {
    let id: String = row.get(0)?;
    let vm_id: String = row.get(1)?;
    let started_at: String = row.get(5)?;
    let ended_at: Option<String> = row.get(6)?;
    Ok(RecordingRecord {
        id: parse_uuid_col(&id, 0)?,
        vm_id: parse_uuid_col(&vm_id, 1)?,
        owner_key: row.get(2)?,
        kind: row.get(3)?,
        summary: row.get(4)?,
        started_at: parse_ts(&started_at)?,
        ended_at: ended_at.as_deref().map(parse_ts).transpose()?,
        bytes: sql_i64_to_u64(row.get(7)?, 7, "invalid recording size")?,
        truncated: row.get::<_, i64>(8)? != 0,
    })
}

fn row_to_egress_policy(row: &rusqlite::Row<'_>) -> Result<EgressPolicyRecord, rusqlite::Error> {
    let vm_id: String = row.get(0)?;
    let revision = sql_i64_to_u64(row.get(2)?, 2, "invalid egress revision")?;
    let allowlist_json: String = row.get(3)?;
    let created_at: String = row.get(5)?;
    let updated_at: String = row.get(6)?;
    let allowlist = serde_json::from_str(&allowlist_json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(EgressPolicyRecord {
        vm_id: parse_uuid_col(&vm_id, 0)?,
        owner_key: row.get(1)?,
        revision,
        allowlist,
        allow_existing: row.get::<_, i64>(4)? != 0,
        created_at: parse_ts(&created_at)?,
        updated_at: parse_ts(&updated_at)?,
    })
}

/// The revision of a policy whose own is unreadable: one no client can hold
/// from before, so that an update made for an older policy is still refused.
const UNREADABLE_EGRESS_REVISION: u64 = 1 << 32;

/// A damaged row denies everything, under its own revision if that is still
/// readable, so that it can be shown and replaced. Also returns the damage.
fn row_to_egress_policy_or_deny_all(
    row: &rusqlite::Row<'_>,
) -> Result<(EgressPolicyRecord, Option<String>), rusqlite::Error> {
    let damage = match row_to_egress_policy(row) {
        Ok(policy) => return Ok((policy, None)),
        Err(error) => error,
    };
    let vm_id: String = row.get(0)?;
    let epoch = parse_ts("1970-01-01T00:00:00Z")?;
    let time = |column| {
        row.get::<_, String>(column)
            .and_then(|text| parse_ts(&text))
            .unwrap_or(epoch)
    };
    let policy = EgressPolicyRecord {
        vm_id: parse_uuid_col(&vm_id, 0)?,
        owner_key: row.get(1)?,
        revision: row
            .get::<_, i64>(2)
            .ok()
            .and_then(|revision| u64::try_from(revision).ok())
            .filter(|revision| *revision > 0)
            .unwrap_or(UNREADABLE_EGRESS_REVISION),
        allowlist: Vec::new(),
        allow_existing: false,
        created_at: time(5),
        updated_at: time(6),
    };
    Ok((policy, Some(damage.to_string())))
}

fn row_to_artifact(row: &rusqlite::Row<'_>) -> Result<ArtifactRecord, rusqlite::Error> {
    let artifact_id: String = row.get(0)?;
    let kind: String = row.get(4)?;
    let status: String = row.get(5)?;
    let parent_artifact_id: Option<String> = row.get(11)?;
    let source_vm_id: Option<String> = row.get(12)?;
    let replication_state: String = row.get(17)?;
    let created_at: String = row.get(19)?;
    let updated_at: String = row.get(20)?;
    Ok(ArtifactRecord {
        artifact_id: parse_uuid_col(&artifact_id, 0)?,
        owner_key: row.get(1)?,
        host_id: row.get(2)?,
        storage_locator: row.get(3)?,
        kind: ArtifactKind::parse(&kind)
            .ok_or_else(|| invalid_text_error(4, format!("invalid artifact kind: {kind}")))?,
        status: ArtifactStatus::parse(&status)
            .ok_or_else(|| invalid_text_error(5, format!("invalid artifact status: {status}")))?,
        content_digest: row.get(6)?,
        size_bytes: sql_i64_to_u64(row.get(7)?, 7, "invalid artifact size")?,
        immutable_image_digest: row.get(8)?,
        agent_digest: row.get(9)?,
        boot_manifest_digest: row.get(10)?,
        parent_artifact_id: parse_optional_uuid_col(parent_artifact_id, 11)?,
        source_vm_id: parse_optional_uuid_col(source_vm_id, 12)?,
        creation_revision: sql_i64_to_u64(row.get(13)?, 13, "invalid creation revision")?,
        integrity_manifest_digest: row.get(14)?,
        chunk_size_bytes: sql_i64_to_u64(row.get(15)?, 15, "invalid chunk size")?,
        chunk_count: sql_i64_to_u64(row.get(16)?, 16, "invalid chunk count")?,
        replication_state: ArtifactReplicationState::parse(&replication_state).ok_or_else(
            || {
                invalid_text_error(
                    17,
                    format!("invalid artifact replication state: {replication_state}"),
                )
            },
        )?,
        reference_count: sql_i64_to_u64(row.get(18)?, 18, "invalid reference count")?,
        created_at: parse_ts(&created_at)?,
        updated_at: parse_ts(&updated_at)?,
    })
}

fn row_to_artifact_replica(
    row: &rusqlite::Row<'_>,
) -> Result<ArtifactReplicaRecord, rusqlite::Error> {
    let artifact_id: String = row.get(0)?;
    let status: String = row.get(5)?;
    let verified_at: Option<String> = row.get(9)?;
    let created_at: String = row.get(10)?;
    let updated_at: String = row.get(11)?;
    Ok(ArtifactReplicaRecord {
        artifact_id: parse_uuid_col(&artifact_id, 0)?,
        owner_key: row.get(1)?,
        host_id: row.get(2)?,
        failure_domain: row.get(3)?,
        storage_locator: row.get(4)?,
        status: ArtifactReplicaStatus::parse(&status)
            .ok_or_else(|| invalid_text_error(5, format!("invalid replica status: {status}")))?,
        content_digest: row.get(6)?,
        size_bytes: sql_i64_to_u64(row.get(7)?, 7, "invalid replica size")?,
        integrity_manifest_digest: row.get(8)?,
        verified_at: verified_at.as_deref().map(parse_ts).transpose()?,
        created_at: parse_ts(&created_at)?,
        updated_at: parse_ts(&updated_at)?,
    })
}

fn same_immutable_artifact(left: &ArtifactRecord, right: &ArtifactRecord) -> bool {
    left.artifact_id == right.artifact_id
        && left.owner_key == right.owner_key
        && left.host_id == right.host_id
        && left.storage_locator == right.storage_locator
        && left.kind == right.kind
        && left.content_digest == right.content_digest
        && left.size_bytes == right.size_bytes
        && left.immutable_image_digest == right.immutable_image_digest
        && left.agent_digest == right.agent_digest
        && left.boot_manifest_digest == right.boot_manifest_digest
        && left.parent_artifact_id == right.parent_artifact_id
        && left.source_vm_id == right.source_vm_id
        && left.creation_revision == right.creation_revision
        && left.integrity_manifest_digest == right.integrity_manifest_digest
        && left.chunk_size_bytes == right.chunk_size_bytes
        && left.chunk_count == right.chunk_count
}

fn recompute_artifact_replication_sqlite(
    tx: &rusqlite::Transaction<'_>,
    owner_key: &str,
    artifact_id: Uuid,
    min_replicas: u64,
    min_failure_domains: u64,
    updated_at: Timestamp,
) -> Result<ArtifactReplicationState, StoreError> {
    let (available, failure_domains): (i64, i64) = tx.query_row(
        "SELECT COUNT(*), COUNT(DISTINCT failure_domain)
         FROM artifact_replicas
         WHERE artifact_id = ?1 AND owner_key = ?2 AND status = 'available'
           AND verified_at IS NOT NULL",
        params![artifact_id.to_string(), owner_key],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let state = if available == 0 {
        ArtifactReplicationState::Pending
    } else if u64::try_from(available).unwrap_or(0) >= min_replicas
        && u64::try_from(failure_domains).unwrap_or(0) >= min_failure_domains
    {
        ArtifactReplicationState::Ready
    } else {
        ArtifactReplicationState::Degraded
    };
    let changed = tx.execute(
        "UPDATE artifacts SET replication_state = ?3, updated_at = ?4
         WHERE artifact_id = ?1 AND owner_key = ?2",
        params![
            artifact_id.to_string(),
            owner_key,
            state.as_str(),
            updated_at.to_rfc3339()
        ],
    )?;
    if changed != 1 {
        return Err(StoreError::NotFound);
    }
    Ok(state)
}

fn row_to_branch(row: &rusqlite::Row<'_>) -> Result<BranchRecord, rusqlite::Error> {
    let branch_id: String = row.get(0)?;
    let head_artifact_id: String = row.get(3)?;
    let source_vm_id: Option<String> = row.get(4)?;
    let source_branch_id: Option<String> = row.get(5)?;
    let created_at: String = row.get(7)?;
    let updated_at: String = row.get(8)?;
    Ok(BranchRecord {
        branch_id: parse_uuid_col(&branch_id, 0)?,
        owner_key: row.get(1)?,
        name: row.get(2)?,
        head_artifact_id: parse_uuid_col(&head_artifact_id, 3)?,
        source_vm_id: parse_optional_uuid_col(source_vm_id, 4)?,
        source_branch_id: parse_optional_uuid_col(source_branch_id, 5)?,
        revision: sql_i64_to_u64(row.get(6)?, 6, "invalid branch revision")?,
        created_at: parse_ts(&created_at)?,
        updated_at: parse_ts(&updated_at)?,
    })
}

fn row_to_snapshot(row: &rusqlite::Row<'_>) -> Result<SnapshotRecord, rusqlite::Error> {
    let vm_id: String = row.get(5)?;
    let ephemeral_owner_vm_id: Option<String> = row.get(6)?;
    let size_bytes: Option<i64> = row.get(14)?;
    let created_at: String = row.get(15)?;
    let snapshot_id: String = row.get(16)?;
    let allocated_bytes: Option<i64> = row.get(17)?;
    Ok(SnapshotRecord {
        snapshot_id: parse_uuid_col(&snapshot_id, 16)?,
        path: row.get(0)?,
        overlay_path: row.get(1)?,
        host_id: row.get(2)?,
        owner_key: row.get(3)?,
        api_key_id: row.get(4)?,
        vm_id: parse_uuid_col(&vm_id, 5)?,
        ephemeral_owner_vm_id: parse_optional_uuid_col(ephemeral_owner_vm_id, 6)?,
        memory_mib: row.get(7)?,
        vcpus: row.get(8)?,
        kernel_path: row.get(9)?,
        rootfs_path: row.get(10)?,
        rootfs_read_only: row.get(11)?,
        cmdline: row.get(12)?,
        content_digest: row.get(13)?,
        size_bytes: size_bytes
            .map(|value| sql_i64_to_u64(value, 14, "invalid snapshot size"))
            .transpose()?,
        allocated_bytes: allocated_bytes
            .map(|value| sql_i64_to_u64(value, 17, "invalid snapshot allocation"))
            .transpose()?,
        created_at: parse_ts(&created_at)?,
    })
}

fn row_to_hibernation(row: &rusqlite::Row<'_>) -> Result<HibernationRecord, rusqlite::Error> {
    let vm_id: String = row.get(0)?;
    let created_at: String = row.get(3)?;
    let updated_at: String = row.get(4)?;
    Ok(HibernationRecord {
        vm_id: parse_uuid_col(&vm_id, 0)?,
        owner_key: row.get(1)?,
        snapshot_path: row.get(2)?,
        created_at: parse_ts(&created_at)?,
        updated_at: parse_ts(&updated_at)?,
    })
}

fn row_to_share(row: &rusqlite::Row<'_>) -> Result<ShareRecord, rusqlite::Error> {
    let id: String = row.get(0)?;
    let vm_id: String = row.get(3)?;
    let guest_port: i64 = row.get(4)?;
    let visibility: String = row.get(5)?;
    let token_version: i64 = row.get(6)?;
    let revoked_at: Option<String> = row.get(7)?;
    let created_at: String = row.get(8)?;
    let updated_at: String = row.get(9)?;
    Ok(ShareRecord {
        id: parse_uuid_col(&id, 0)?,
        slug: row.get(1)?,
        owner_key: row.get(2)?,
        vm_id: parse_uuid_col(&vm_id, 3)?,
        guest_port: u16::try_from(guest_port)
            .map_err(|_| invalid_integer_error(4, "invalid guest port"))?,
        visibility: parse_share_visibility(&visibility, 5)?,
        token_version: u64::try_from(token_version)
            .map_err(|_| invalid_integer_error(6, "invalid token version"))?,
        revoked_at: revoked_at.as_deref().map(parse_ts).transpose()?,
        created_at: parse_ts(&created_at)?,
        updated_at: parse_ts(&updated_at)?,
    })
}

fn row_to_usage(row: &rusqlite::Row<'_>) -> Result<UsageEvent, rusqlite::Error> {
    let id: String = row.get(0)?;
    let vm_id: String = row.get(4)?;
    let kind: String = row.get(5)?;
    let window_start: String = row.get(8)?;
    let window_end: String = row.get(9)?;
    let created_at: String = row.get(10)?;
    Ok(UsageEvent {
        id: parse_uuid_col(&id, 0)?,
        api_key_id: row.get(1)?,
        owner_key: row.get(2)?,
        host_id: row.get(3)?,
        vm_id: parse_uuid_col(&vm_id, 4)?,
        kind: UsageKind::parse(&kind)
            .ok_or_else(|| invalid_text_error(5, format!("invalid usage kind: {kind}")))?,
        seconds: row.get(6)?,
        duration_ms: row.get(7)?,
        window_start: parse_ts(&window_start)?,
        window_end: parse_ts(&window_end)?,
        created_at: parse_ts(&created_at)?,
        memory_mib: row
            .get::<_, Option<i64>>(11)?
            .map(|mib| sql_i64_to_u64(mib, 11, "invalid usage memory"))
            .transpose()?,
        vcpus: row.get(12)?,
    })
}

fn row_to_audit(row: &rusqlite::Row<'_>) -> Result<AuditEvent, rusqlite::Error> {
    let id: String = row.get(0)?;
    let vm_id: Option<String> = row.get(4)?;
    let created_at: String = row.get(8)?;
    Ok(AuditEvent {
        id: parse_uuid_col(&id, 0)?,
        api_key_id: row.get(1)?,
        owner_key: row.get(2)?,
        host_id: row.get(3)?,
        vm_id: parse_optional_uuid_col(vm_id, 4)?,
        action: row.get(5)?,
        outcome: row.get(6)?,
        detail: row.get(7)?,
        created_at: parse_ts(&created_at)?,
    })
}

fn set_snapshot_head_in(
    conn: &Connection,
    owner_key: &str,
    vm_id: Uuid,
    snapshot_id: Uuid,
    now: Timestamp,
) -> Result<(), StoreError> {
    let changed = conn.execute(
        "INSERT INTO vm_snapshot_heads (vm_id, owner_key, snapshot_id, updated_at)
         VALUES (?1,?2,?3,?4)
         ON CONFLICT(vm_id) DO UPDATE SET
           snapshot_id = excluded.snapshot_id,
           updated_at = excluded.updated_at
         WHERE vm_snapshot_heads.owner_key = excluded.owner_key",
        params![
            vm_id.to_string(),
            owner_key,
            snapshot_id.to_string(),
            now.to_rfc3339(),
        ],
    )?;
    if changed != 1 {
        return Err(StoreError::Conflict(
            "snapshot head belongs to another tenant".into(),
        ));
    }
    Ok(())
}

fn parse_uuid_col(s: &str, column: usize) -> Result<Uuid, rusqlite::Error> {
    Uuid::parse_str(s).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(column, rusqlite::types::Type::Text, Box::new(e))
    })
}

fn parse_optional_uuid_col(
    value: Option<String>,
    column: usize,
) -> Result<Option<Uuid>, rusqlite::Error> {
    value
        .as_deref()
        .map(|s| parse_uuid_col(s, column))
        .transpose()
}

fn invalid_text_error(column: usize, message: String) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        column,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            message,
        )),
    )
}

fn invalid_integer_error(column: usize, message: &str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        column,
        rusqlite::types::Type::Integer,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            message,
        )),
    )
}

fn sql_i64_to_u64(value: i64, column: usize, message: &str) -> Result<u64, rusqlite::Error> {
    u64::try_from(value).map_err(|_| invalid_integer_error(column, message))
}

fn share_visibility_as_str(visibility: ShareVisibility) -> &'static str {
    match visibility {
        ShareVisibility::Public => "public",
        ShareVisibility::Private => "private",
    }
}

fn parse_share_visibility(
    visibility: &str,
    column: usize,
) -> Result<ShareVisibility, rusqlite::Error> {
    match visibility {
        "public" => Ok(ShareVisibility::Public),
        "private" => Ok(ShareVisibility::Private),
        _ => Err(invalid_text_error(
            column,
            format!("invalid share visibility: {visibility}"),
        )),
    }
}

fn u64_to_sql_i64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value)
        .map_err(|e| StoreError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e))))
}

fn share_error_from_sqlite(error: rusqlite::Error) -> StoreError {
    if matches!(
        &error,
        rusqlite::Error::SqliteFailure(db_error, _)
            if db_error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
                || db_error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
    ) {
        StoreError::ShareCollision("share slug already exists".into())
    } else {
        StoreError::Sqlite(error)
    }
}

fn constraint_conflict(error: rusqlite::Error, message: &str) -> StoreError {
    if matches!(
        &error,
        rusqlite::Error::SqliteFailure(db_error, _)
            if db_error.code == rusqlite::ErrorCode::ConstraintViolation
    ) {
        StoreError::Conflict(message.into())
    } else {
        StoreError::Sqlite(error)
    }
}

fn parse_ts(s: &str) -> Result<Timestamp, rusqlite::Error> {
    s.parse::<Timestamp>().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tarit_types::{ShareRecord, ShareVisibility, VmRuntimeLayout};

    #[test]
    fn bundled_sqlite_and_unsigned_integer_compatibility() {
        // Guard the bundled security floor and the fallible_uint feature:
        // counters remain INTEGERs, with checked bounds rather than wrapping.
        assert!(rusqlite::version_number() >= 3_054_000);
        let conn = Connection::open_in_memory().unwrap();
        conn.execute("CREATE TABLE counters (value INTEGER NOT NULL)", [])
            .unwrap();
        for value in [0_u64, i64::MAX as u64] {
            conn.execute("DELETE FROM counters", []).unwrap();
            conn.execute("INSERT INTO counters VALUES (?1)", [value])
                .unwrap();
            let actual: u64 = conn
                .query_row("SELECT value FROM counters", [], |row| row.get(0))
                .unwrap();
            assert_eq!(actual, value);
        }
        assert!(conn
            .execute("INSERT INTO counters VALUES (?1)", [i64::MAX as u64 + 1])
            .is_err());
        assert!(conn
            .query_row("SELECT -1", [], |row| row.get::<_, u64>(0))
            .is_err());
    }

    fn test_share(slug: &str, owner_key: &str) -> ShareRecord {
        let now = Timestamp::now();
        ShareRecord {
            id: Uuid::new_v4(),
            slug: slug.into(),
            owner_key: owner_key.into(),
            vm_id: Uuid::new_v4(),
            guest_port: 8080,
            visibility: ShareVisibility::Private,
            token_version: 2,
            revoked_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn test_vm(id: Uuid, owner_key: &str) -> VmRecord {
        let now = Timestamp::now();
        VmRecord {
            id,
            host_id: "host-a".into(),
            owner_key: Some(owner_key.into()),
            api_key_id: None,
            status: VmStatus::Creating,
            revision: 1,
            startup_path: Some(VmStartupPath::Cold),
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "/kernel".into(),
            rootfs_path: Some("/rootfs".into()),
            rootfs_read_only: false,
            cmdline: "console=ttyS0".into(),
            runtime_layout: None,
            socket_path: None,
            pid: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn test_artifact(owner_key: &str, locator: &str) -> ArtifactRecord {
        let now = Timestamp::now();
        ArtifactRecord {
            artifact_id: Uuid::new_v4(),
            owner_key: owner_key.into(),
            host_id: "host-a".into(),
            storage_locator: locator.into(),
            kind: ArtifactKind::VmSnapshot,
            status: ArtifactStatus::Available,
            content_digest: format!("sha256:{}", Uuid::new_v4()),
            size_bytes: 8192,
            immutable_image_digest: "sha256:image".into(),
            agent_digest: "sha256:agent".into(),
            boot_manifest_digest: "sha256:boot".into(),
            parent_artifact_id: None,
            source_vm_id: Some(Uuid::new_v4()),
            creation_revision: 1,
            integrity_manifest_digest: "sha256:manifest".into(),
            chunk_size_bytes: 4096,
            chunk_count: 2,
            replication_state: ArtifactReplicationState::Ready,
            reference_count: 0,
            created_at: now,
            updated_at: now,
        }
    }

    fn assert_share_eq(actual: &ShareRecord, expected: &ShareRecord) {
        assert_eq!(actual.id, expected.id);
        assert_eq!(actual.slug, expected.slug);
        assert_eq!(actual.owner_key, expected.owner_key);
        assert_eq!(actual.vm_id, expected.vm_id);
        assert_eq!(actual.guest_port, expected.guest_port);
        assert_eq!(actual.visibility, expected.visibility);
        assert_eq!(actual.token_version, expected.token_version);
        assert_eq!(actual.revoked_at, expected.revoked_at);
        assert_eq!(actual.created_at, expected.created_at);
        assert_eq!(actual.updated_at, expected.updated_at);
    }

    #[test]
    fn artifact_branch_cas_transfers_references_without_cross_tenant_leaks() {
        let store = Store::open(":memory:").unwrap();
        let first = test_artifact("tenant-a", "/private/first");
        let second = test_artifact("tenant-a", "/private/second");
        let foreign = test_artifact("tenant-b", "/private/foreign");
        store.insert_artifact(&first).unwrap();
        store.insert_artifact(&second).unwrap();
        store.insert_artifact(&foreign).unwrap();

        assert!(matches!(
            store.get_artifact("tenant-b", first.artifact_id),
            Err(StoreError::NotFound)
        ));
        let now = Timestamp::now();
        let branch = BranchRecord {
            branch_id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            name: "main".into(),
            head_artifact_id: first.artifact_id,
            source_vm_id: None,
            source_branch_id: None,
            revision: 1,
            created_at: now,
            updated_at: now,
        };
        store.insert_branch(&branch).unwrap();
        assert_eq!(
            store
                .get_artifact("tenant-a", first.artifact_id)
                .unwrap()
                .reference_count,
            1
        );

        let updated = store
            .update_branch_head(
                "tenant-a",
                branch.branch_id,
                1,
                second.artifact_id,
                Timestamp::now(),
            )
            .unwrap();
        assert_eq!(updated.revision, 2);
        assert_eq!(updated.head_artifact_id, second.artifact_id);
        assert_eq!(
            store
                .get_artifact("tenant-a", first.artifact_id)
                .unwrap()
                .reference_count,
            0
        );
        assert_eq!(
            store
                .get_artifact("tenant-a", second.artifact_id)
                .unwrap()
                .reference_count,
            1
        );
        assert!(matches!(
            store.update_branch_head(
                "tenant-a",
                branch.branch_id,
                1,
                first.artifact_id,
                Timestamp::now()
            ),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            store.update_branch_head(
                "tenant-a",
                branch.branch_id,
                2,
                foreign.artifact_id,
                Timestamp::now()
            ),
            Err(StoreError::NotFound)
        ));
        assert!(matches!(
            store.delete_artifact_if_unreferenced("tenant-a", second.artifact_id),
            Err(StoreError::Conflict(_))
        ));

        store.delete_branch("tenant-a", branch.branch_id).unwrap();
        assert_eq!(
            store
                .get_artifact("tenant-a", second.artifact_id)
                .unwrap()
                .reference_count,
            0
        );
        store
            .delete_artifact_if_unreferenced("tenant-a", second.artifact_id)
            .unwrap();
        assert!(matches!(
            store.get_artifact("tenant-a", second.artifact_id),
            Err(StoreError::NotFound)
        ));
    }

    #[test]
    fn artifact_parent_reference_prevents_premature_gc() {
        let store = Store::open(":memory:").unwrap();
        let parent = test_artifact("tenant-a", "/private/parent");
        store.insert_artifact(&parent).unwrap();
        let child = ArtifactRecord {
            parent_artifact_id: Some(parent.artifact_id),
            ..test_artifact("tenant-a", "/private/child")
        };
        store.insert_artifact(&child).unwrap();
        assert_eq!(
            store
                .get_artifact("tenant-a", parent.artifact_id)
                .unwrap()
                .reference_count,
            1
        );
        assert!(matches!(
            store.delete_artifact_if_unreferenced("tenant-a", parent.artifact_id),
            Err(StoreError::Conflict(_))
        ));
        store
            .delete_artifact_if_unreferenced("tenant-a", child.artifact_id)
            .unwrap();
        assert_eq!(
            store
                .get_artifact("tenant-a", parent.artifact_id)
                .unwrap()
                .reference_count,
            0
        );
    }

    #[test]
    fn artifact_insert_is_idempotent_and_replication_is_failure_domain_derived() {
        let store = Store::open(":memory:").unwrap();
        let mut artifact = test_artifact("tenant-a", "/private/primary");
        artifact.replication_state = ArtifactReplicationState::Pending;
        store.insert_artifact(&artifact).unwrap();
        store.insert_artifact(&artifact).unwrap();
        assert_eq!(
            store
                .list_artifact_replicas("tenant-a", artifact.artifact_id)
                .unwrap()
                .len(),
            1,
            "idempotent replay must not duplicate the primary replica"
        );

        let now = Timestamp::now();
        let replica = ArtifactReplicaRecord {
            artifact_id: artifact.artifact_id,
            owner_key: artifact.owner_key.clone(),
            host_id: "host-b".into(),
            failure_domain: "zone-b".into(),
            storage_locator: "/private/replica-b".into(),
            status: ArtifactReplicaStatus::Available,
            content_digest: artifact.content_digest.clone(),
            size_bytes: artifact.size_bytes,
            integrity_manifest_digest: artifact.integrity_manifest_digest.clone(),
            verified_at: Some(now),
            created_at: now,
            updated_at: now,
        };
        assert_eq!(
            store.upsert_artifact_replica(&replica, 2, 2).unwrap(),
            ArtifactReplicationState::Ready
        );
        assert_eq!(
            store
                .get_artifact("tenant-a", artifact.artifact_id)
                .unwrap()
                .replication_state,
            ArtifactReplicationState::Ready
        );

        let mut corrupt = replica.clone();
        corrupt.status = ArtifactReplicaStatus::Corrupt;
        corrupt.verified_at = None;
        corrupt.updated_at = Timestamp::now();
        assert_eq!(
            store.upsert_artifact_replica(&corrupt, 2, 2).unwrap(),
            ArtifactReplicationState::Degraded
        );
        let mut wrong = replica;
        wrong.host_id = "host-c".into();
        wrong.failure_domain = "zone-c".into();
        wrong.storage_locator = "/private/replica-c".into();
        wrong.content_digest = "sha256:wrong".into();
        assert!(matches!(
            store.upsert_artifact_replica(&wrong, 2, 2),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            store.list_artifact_replicas("tenant-b", artifact.artifact_id),
            Ok(replicas) if replicas.is_empty()
        ));
    }

    #[test]
    fn hibernation_lookup_is_tenant_scoped_and_protects_its_snapshot() {
        let store = Store::open(":memory:").unwrap();
        let vm_id = Uuid::new_v4();
        let snapshot = SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            path: "/private/hibernate.ram".into(),
            overlay_path: None,
            host_id: "host-a".into(),
            owner_key: Some("tenant-a".into()),
            api_key_id: Some("key-a".into()),
            vm_id,
            ephemeral_owner_vm_id: None,
            memory_mib: Some(256),
            vcpus: Some(1),
            kernel_path: Some("kernel".into()),
            rootfs_path: None,
            rootfs_read_only: Some(false),
            cmdline: Some("console=ttyS0".into()),
            content_digest: Some("sha256:test".into()),
            size_bytes: Some(42),
            allocated_bytes: None,
            created_at: Timestamp::now(),
        };
        store.insert_snapshot(&snapshot).unwrap();
        let record = HibernationRecord {
            vm_id,
            owner_key: "tenant-a".into(),
            snapshot_path: snapshot.path.clone(),
            created_at: Timestamp::now(),
            updated_at: Timestamp::now(),
        };
        store.upsert_hibernation(&record).unwrap();
        assert_eq!(store.get_hibernation("tenant-a", vm_id).unwrap(), record);
        let other = HibernationRecord {
            owner_key: "tenant-b".into(),
            ..record.clone()
        };
        assert!(matches!(
            store.upsert_hibernation(&other),
            Err(StoreError::Conflict(_))
        ));
        assert_eq!(store.get_hibernation("tenant-a", vm_id).unwrap(), record);
        store.upsert_hibernation(&record).unwrap();
        assert!(matches!(
            store.get_hibernation("tenant-b", vm_id),
            Err(StoreError::NotFound)
        ));
        assert!(matches!(
            store.delete_snapshot(&snapshot.path),
            Err(StoreError::Sqlite(_))
        ));
        store.delete_hibernation("tenant-a", vm_id).unwrap();
        store.delete_snapshot(&snapshot.path).unwrap();
    }

    #[test]
    fn activation_cleanup_uses_indexes_and_preserves_cross_vm_bindings() {
        let store = Store::open(":memory:").unwrap();
        let vm_id = Uuid::new_v4();
        let snapshot = SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            path: "/private/hibernate.ram".into(),
            overlay_path: None,
            host_id: "host-a".into(),
            owner_key: Some("tenant-a".into()),
            api_key_id: Some("key-a".into()),
            vm_id,
            ephemeral_owner_vm_id: Some(vm_id),
            memory_mib: Some(256),
            vcpus: Some(1),
            kernel_path: Some("kernel".into()),
            rootfs_path: None,
            rootfs_read_only: Some(false),
            cmdline: Some("console=ttyS0".into()),
            content_digest: Some("sha256:test".into()),
            size_bytes: Some(42),
            allocated_bytes: None,
            created_at: Timestamp::now(),
        };
        store.insert_snapshot(&snapshot).unwrap();
        assert_eq!(
            store
                .list_unbound_hibernation_snapshots_for_vm(vm_id)
                .unwrap(),
            vec![snapshot.clone()]
        );
        let bound_id = Uuid::new_v4();
        store
            .upsert_hibernation(&HibernationRecord {
                vm_id: bound_id,
                owner_key: "tenant-b".into(),
                snapshot_path: snapshot.path.clone(),
                created_at: Timestamp::now(),
                updated_at: Timestamp::now(),
            })
            .unwrap();
        assert!(store
            .list_unbound_hibernation_snapshots_for_vm(vm_id)
            .unwrap()
            .is_empty());
        store.delete_hibernation("tenant-b", bound_id).unwrap();
        let fork = SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            path: "/private/fork.ram".into(),
            vm_id: Uuid::new_v4(),
            ..snapshot.clone()
        };
        store.insert_snapshot(&fork).unwrap();
        assert_eq!(
            store
                .list_unbound_hibernation_snapshots_for_vm(vm_id)
                .unwrap(),
            vec![snapshot.clone()]
        );
        // Invalid unrelated timestamps prove activation does not decode the
        // full binding table. Live-fork images remain owned by the child.
        for _ in 0..2000 {
            store.conn.execute("INSERT INTO hibernations (vm_id, owner_key, snapshot_path, created_at, updated_at) VALUES (?1, 'other', ?2, 'invalid', 'invalid')",
                params![Uuid::new_v4().to_string(), fork.path]).unwrap();
        }
        assert!(store.list_hibernations().is_err());
        assert_eq!(
            store
                .list_unbound_hibernation_snapshots_for_vm(vm_id)
                .unwrap(),
            vec![snapshot]
        );
        let plan: Vec<String> = store
            .conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN {UNBOUND_HIBERNATION_SNAPSHOTS_QUERY}"
            ))
            .unwrap()
            .query_map(params![vm_id.to_string()], |row| row.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            plan.iter()
                .any(|step| step.contains("snapshots_ephemeral_owner")),
            "{plan:?}"
        );
        assert!(
            plan.iter()
                .any(|step| step.contains("hibernations_snapshot_path")),
            "{plan:?}"
        );
    }

    #[test]
    fn share_round_trips_and_slug_is_unique() {
        let store = Store::open(":memory:").unwrap();
        let share = test_share("calm-red-fox", "tenant-a");

        store.insert_share(&share).unwrap();
        assert_share_eq(&store.get_share(share.id).unwrap(), &share);
        assert_share_eq(
            &store.get_share_by_slug("calm-red-fox").unwrap().unwrap(),
            &share,
        );

        let duplicate = ShareRecord {
            id: Uuid::new_v4(),
            ..share
        };
        assert!(matches!(
            store.insert_share(&duplicate),
            Err(StoreError::ShareCollision(_))
        ));
    }

    #[test]
    fn share_slug_conflicts_do_not_change_other_sqlite_errors() {
        let store = Store::open(":memory:").unwrap();
        let share = test_share("conflicting-share", "tenant-a");
        store.insert_share(&share).unwrap();

        let duplicate_id = ShareRecord {
            slug: "different-share".into(),
            ..share.clone()
        };
        assert!(matches!(
            store.insert_share(&duplicate_id),
            Err(StoreError::ShareCollision(_))
        ));

        let duplicate_slug = ShareRecord {
            id: Uuid::new_v4(),
            ..share.clone()
        };
        assert!(matches!(
            store.insert_share(&duplicate_slug),
            Err(StoreError::ShareCollision(_))
        ));

        let invalid_port = ShareRecord {
            id: Uuid::new_v4(),
            slug: "invalid-port-share".into(),
            guest_port: 0,
            ..share.clone()
        };
        assert!(matches!(
            store.insert_share(&invalid_port),
            Err(StoreError::Sqlite(_))
        ));

        let key = SshKeyRecord {
            id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            fingerprint: "SHA256:conflict-test".into(),
            public_key: "ssh-ed25519 AAAA conflict-test".into(),
            key_type: "ssh-ed25519".into(),
            created_at: Timestamp::now(),
            is_active: true,
        };
        store.insert_ssh_key(&key).unwrap();
        assert!(matches!(
            store.insert_ssh_key(&key),
            Err(StoreError::Sqlite(_))
        ));
    }

    #[test]
    fn share_listing_is_tenant_scoped_ordered_and_updatable() {
        let store = Store::open(":memory:").unwrap();
        let mut older = test_share("older-share", "tenant-a");
        older.created_at -= time::SignedDuration::seconds(1);
        let mut newer = test_share("newer-share", "tenant-a");
        newer.revoked_at = Some(Timestamp::now());
        let other_tenant = test_share("other-tenant-share", "tenant-b");
        store.insert_share(&older).unwrap();
        store.insert_share(&newer).unwrap();
        store.insert_share(&other_tenant).unwrap();

        let shares = store.list_shares("tenant-a").unwrap();
        assert_eq!(shares.len(), 2);
        assert_eq!(shares[0].id, newer.id);
        assert_eq!(shares[1].id, older.id);
        assert_eq!(shares[0].revoked_at, newer.revoked_at);
        assert!(store
            .list_shares("tenant-b")
            .unwrap()
            .iter()
            .all(|s| s.id != older.id));

        newer.guest_port = 9090;
        newer.visibility = ShareVisibility::Public;
        newer.token_version += 1;
        newer.updated_at = Timestamp::now();
        newer.owner_key = "tenant-b".into();
        store.update_share(&newer).unwrap();
        let persisted = store.get_share(newer.id).unwrap();
        assert_eq!(persisted.owner_key, "tenant-a");
        newer.owner_key = "tenant-a".into();
        assert_share_eq(&persisted, &newer);

        assert!(matches!(
            store.get_share(Uuid::new_v4()),
            Err(StoreError::NotFound)
        ));
        assert!(store.get_share_by_slug("missing-share").unwrap().is_none());
        assert!(matches!(
            store.update_share(&test_share("missing-share", "tenant-a")),
            Err(StoreError::NotFound)
        ));
    }

    #[test]
    fn snapshot_ownership_round_trips_and_replaces() {
        let store = Store::open(":memory:").unwrap();
        let vm_id = Uuid::new_v4();
        let snap = SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            path: "/run/tarit/snap-1.snap".into(),
            overlay_path: Some("/run/tarit/snap-1.cow".into()),
            host_id: "node0".into(),
            owner_key: Some("tenant-a".into()),
            api_key_id: Some("key-1".into()),
            vm_id,
            ephemeral_owner_vm_id: None,
            memory_mib: Some(512),
            vcpus: Some(2),
            kernel_path: Some("/opt/tarit/vmlinux".into()),
            rootfs_path: Some("/opt/tarit/rootfs.ext4".into()),
            rootfs_read_only: Some(false),
            cmdline: Some("console=ttyS0".into()),
            content_digest: Some("sha256:test".into()),
            size_bytes: Some(42),
            allocated_bytes: Some(7),
            created_at: Timestamp::now(),
        };
        store.insert_snapshot(&snap).unwrap();
        assert_eq!(
            store.get_snapshot_by_id(snap.snapshot_id).unwrap().unwrap(),
            snap
        );
        assert_eq!(store.get_snapshot(&snap.path).unwrap(), Some(snap.clone()));
        assert_eq!(
            store.get_snapshot("/run/tarit/does-not-exist").unwrap(),
            None
        );

        // Re-snapshotting the same path replaces the owner record.
        let replaced = SnapshotRecord {
            owner_key: Some("tenant-b".into()),
            ..snap.clone()
        };
        store.insert_snapshot(&replaced).unwrap();
        assert_eq!(
            store.get_snapshot(&snap.path).unwrap().unwrap().owner_key,
            Some("tenant-b".into())
        );

        let child_id = Uuid::new_v4();
        let ephemeral = SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            path: "/run/tarit/fork-private.snap".into(),
            ephemeral_owner_vm_id: Some(child_id),
            ..snap
        };
        store.insert_snapshot(&ephemeral).unwrap();
        assert_eq!(
            store.list_ephemeral_snapshots_for_vm(child_id).unwrap(),
            vec![ephemeral]
        );
        assert!(store
            .list_ephemeral_snapshots_for_vm(Uuid::new_v4())
            .unwrap()
            .is_empty());

        store
            .bind_snapshot_ephemeral_owner(&replaced.path, child_id)
            .unwrap();
        store
            .bind_snapshot_ephemeral_owner(&replaced.path, child_id)
            .expect("replaying the same lifecycle owner is idempotent");
        assert_eq!(
            store
                .get_snapshot(&replaced.path)
                .unwrap()
                .unwrap()
                .ephemeral_owner_vm_id,
            Some(child_id)
        );
        assert!(matches!(
            store.bind_snapshot_ephemeral_owner(&replaced.path, Uuid::new_v4()),
            Err(StoreError::Conflict(_))
        ));
    }

    /// `snapshot_id` is unique, so `INSERT OR REPLACE` would delete whichever
    /// row already holds the id. Another tenant's row must make the insert
    /// fail instead; the same tenant may still move its id to a new path.
    #[test]
    fn snapshot_insert_never_replaces_another_tenants_snapshot_id() {
        let store = Store::open(":memory:").unwrap();
        let owned = SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            path: "/run/tarit/tenant-a.snap".into(),
            overlay_path: None,
            host_id: "node0".into(),
            owner_key: Some("tenant-a".into()),
            api_key_id: None,
            vm_id: Uuid::new_v4(),
            ephemeral_owner_vm_id: None,
            memory_mib: Some(256),
            vcpus: Some(1),
            kernel_path: None,
            rootfs_path: None,
            rootfs_read_only: None,
            cmdline: None,
            content_digest: None,
            size_bytes: Some(1),
            allocated_bytes: None,
            created_at: Timestamp::now(),
        };
        store.insert_snapshot(&owned).unwrap();
        let foreign = SnapshotRecord {
            path: "/run/tarit/tenant-b.snap".into(),
            owner_key: Some("tenant-b".into()),
            vm_id: Uuid::new_v4(),
            ..owned.clone()
        };
        assert!(matches!(
            store.insert_snapshot(&foreign),
            Err(StoreError::Conflict(_))
        ));
        assert_eq!(
            store.get_snapshot(&owned.path).unwrap(),
            Some(owned.clone())
        );
        assert_eq!(store.get_snapshot(&foreign.path).unwrap(), None);

        let moved = SnapshotRecord {
            path: "/run/tarit/tenant-a-localized.snap".into(),
            ..owned.clone()
        };
        store.insert_snapshot(&moved).unwrap();
        assert_eq!(
            store.get_snapshot_by_id(owned.snapshot_id).unwrap(),
            Some(moved)
        );
    }

    #[test]
    fn quota_reservation_distinguishes_limit_from_id_conflict_and_expires() {
        let store = Store::open(":memory:").unwrap();
        let owner = "tenant-a";
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let expiry = Timestamp::now() + time::SignedDuration::minutes(1);

        assert_eq!(
            store.reserve_vm_quota(owner, first, 1, expiry).unwrap(),
            VmQuotaReservationOutcome::Reserved
        );
        assert_eq!(
            store.reserve_vm_quota(owner, first, 1, expiry).unwrap(),
            VmQuotaReservationOutcome::IdConflict
        );
        assert_eq!(
            store.reserve_vm_quota(owner, second, 1, expiry).unwrap(),
            VmQuotaReservationOutcome::QuotaExceeded
        );

        store.release_vm_quota(owner, first).unwrap();
        assert_eq!(
            store.reserve_vm_quota(owner, second, 1, expiry).unwrap(),
            VmQuotaReservationOutcome::Reserved
        );
        store.release_vm_quota(owner, second).unwrap();

        let expired = Timestamp::now() - time::SignedDuration::seconds(1);
        assert_eq!(
            store
                .reserve_vm_quota(owner, Uuid::new_v4(), 1, expired)
                .unwrap(),
            VmQuotaReservationOutcome::Reserved
        );
        assert_eq!(
            store
                .reserve_vm_quota(owner, Uuid::new_v4(), 1, expiry)
                .unwrap(),
            VmQuotaReservationOutcome::Reserved
        );
    }

    /// The statements of a create stay prepared from one create to the next,
    /// also when other cached statements run in between.
    #[cfg(feature = "statement-trace")]
    #[test]
    fn a_create_prepares_its_statements_once() {
        const ROUNDS: i32 = 5;
        let mut store = Store::open(":memory:").unwrap();
        let traced = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        store.trace_statements(Some(traced.clone())).unwrap();
        let labels = [("team".to_owned(), "blue".to_owned())].into();
        for _ in 0..ROUNDS {
            let now = Timestamp::now();
            let (vm, quota) = (test_vm(Uuid::new_v4(), "tenant-a"), Uuid::new_v4());
            let expiry = now + time::SignedDuration::minutes(5);
            store
                .reserve_vm_quota("tenant-a", quota, 100, expiry)
                .unwrap();
            store.begin_create_operations(&[vm.id], now).unwrap();
            assert!(matches!(store.get_vm(vm.id), Err(StoreError::NotFound)));
            store.insert_vm(&vm).unwrap();
            store
                .update_egress_policy("tenant-a", vm.id, 1, &["192.0.2.1".into()], false, now)
                .unwrap();
            store
                .set_vm_labels("tenant-a", vm.id, &labels, now)
                .unwrap();
            store
                .set_vm_labels("tenant-a", vm.id, &Default::default(), now)
                .unwrap();
            store.finish_create_operations(&[vm.id]).unwrap();
            store.release_vm_quota("tenant-a", quota).unwrap();
            // More distinct statements than rusqlite keeps by default.
            for n in 0..20 {
                let sql = format!("SELECT {n}");
                let mut other = store.conn.prepare_cached(&sql).unwrap();
                other.query_row([], |_| Ok(())).unwrap();
            }
        }
        store.trace_statements(None).unwrap();
        let mut statements = std::mem::take(&mut *traced.lock().unwrap());
        statements.retain(|sql| !["BEGIN", "COMMIT"].iter().any(|word| sql.starts_with(word)));
        statements.sort();
        statements.dedup();
        assert!(statements.len() > 30, "{statements:?}");
        for sql in statements {
            // A statement that was prepared again has not run yet.
            let statement = store.conn.prepare_cached(&sql).unwrap();
            let runs = statement.get_status(rusqlite::StatementStatus::Run);
            assert!(runs >= ROUNDS, "ran {runs} times: {sql}");
        }
    }

    #[test]
    fn stale_high_revision_cannot_overwrite_a_reused_vm_incarnation() {
        let store = Store::open(":memory:").unwrap();
        let current = test_vm(Uuid::new_v4(), "tenant-a");
        store.insert_vm(&current).unwrap();
        for change_host in [false, true] {
            let mut stale = current.clone();
            stale.revision += 100;
            stale.status = VmStatus::Error;
            if change_host {
                stale.host_id.push_str("-previous");
            } else {
                stale.created_at -= time::SignedDuration::days(1);
            }
            assert!(matches!(
                store.update_vm(&stale),
                Err(StoreError::Conflict(_))
            ));
            assert_eq!(store.get_vm(current.id).unwrap(), current);
        }
    }

    #[test]
    fn a_vm_exit_is_stored_per_tenant_and_dropped_when_the_vm_stops() {
        let store = Store::open(":memory:").unwrap();
        let mut vm = test_vm(Uuid::new_v4(), "tenant-a");
        store.insert_vm(&vm).unwrap();
        store
            .set_vm_exit("tenant-a", vm.id, Some("static-a"), Timestamp::now())
            .unwrap();
        assert_eq!(
            store.get_vm_exit("tenant-a", vm.id).unwrap().as_deref(),
            Some("static-a")
        );
        assert!(store.get_vm_exit("tenant-b", vm.id).unwrap().is_none());
        // Another tenant cannot move it.
        assert!(matches!(
            store.set_vm_exit("tenant-b", vm.id, Some("static-b"), Timestamp::now()),
            Err(StoreError::NotFound)
        ));
        assert_eq!(
            store.get_vm_exit("tenant-a", vm.id).unwrap().as_deref(),
            Some("static-a")
        );
        assert_eq!(
            store.list_vm_exits().unwrap(),
            [(vm.id, "static-a".to_owned())]
        );
        vm.status = VmStatus::Stopped;
        vm.revision += 1;
        store.update_vm(&vm).unwrap();
        assert!(store.list_vm_exits().unwrap().is_empty());
        // A write that lost a race with the stop does not bring the row back.
        assert!(matches!(
            store.set_vm_exit("tenant-a", vm.id, Some("static-a"), Timestamp::now()),
            Err(StoreError::NotFound)
        ));
        assert!(store.list_vm_exits().unwrap().is_empty());
        let unknown = Uuid::new_v4();
        assert!(matches!(
            store.set_vm_exit("tenant-a", unknown, Some("static-a"), Timestamp::now()),
            Err(StoreError::NotFound)
        ));
    }

    /// The record that a guest has the proxy's setup outlives a hibernation
    /// (the VM has not stopped) and goes with the VM; a write that lost a
    /// race with the stop, or names no VM, leaves nothing.
    #[test]
    fn a_proxy_guest_setup_is_kept_until_cleared_or_the_vm_stops() {
        let store = Store::open(":memory:").unwrap();
        let mut vm = test_vm(Uuid::new_v4(), "tenant-a");
        store.insert_vm(&vm).unwrap();
        store
            .mark_proxy_guest_setup(vm.id, Timestamp::now())
            .unwrap();
        store
            .mark_proxy_guest_setup(vm.id, Timestamp::now())
            .unwrap();
        assert!(store.has_proxy_guest_setup(vm.id).unwrap());
        vm.status = VmStatus::Hibernated;
        vm.revision += 1;
        store.update_vm(&vm).unwrap();
        assert_eq!(store.list_proxy_guest_setups().unwrap(), [vm.id]);
        store.clear_proxy_guest_setup(vm.id).unwrap();
        assert!(!store.has_proxy_guest_setup(vm.id).unwrap());
        store
            .mark_proxy_guest_setup(vm.id, Timestamp::now())
            .unwrap();
        vm.status = VmStatus::Stopped;
        vm.revision += 1;
        store.update_vm(&vm).unwrap();
        assert!(store.list_proxy_guest_setups().unwrap().is_empty());
        store
            .mark_proxy_guest_setup(vm.id, Timestamp::now())
            .unwrap();
        store
            .mark_proxy_guest_setup(Uuid::new_v4(), Timestamp::now())
            .unwrap();
        assert!(store.list_proxy_guest_setups().unwrap().is_empty());
    }

    #[test]
    fn a_create_operation_is_listed_until_it_finishes() {
        let store = Store::open(":memory:").unwrap();
        let (one, two) = (Uuid::new_v4(), Uuid::new_v4());
        store
            .begin_create_operations(&[one, two], Timestamp::now())
            .unwrap();
        store
            .begin_create_operations(&[two], Timestamp::now())
            .unwrap();
        store
            .begin_create_operations(&[two], Timestamp::now())
            .unwrap();
        let mut listed = store.list_create_operations().unwrap();
        listed.sort();
        let mut expected = vec![one, two];
        expected.sort();
        assert_eq!(listed, expected);
        store.finish_create_operations(&[one]).unwrap();
        store.finish_create_operations(&[one]).unwrap();
        assert_eq!(store.list_create_operations().unwrap(), [two]);
        store
            .begin_create_operations(&[one], Timestamp::now())
            .unwrap();
        let snapshot = Uuid::new_v4();
        store
            .begin_batch_fork(&[one, two], Timestamp::now(), snapshot, "tenant")
            .unwrap();
        // If SQLite fails partway through the group, the entire group
        // remains eligible for recovery (never just one surviving child).
        store
            .conn
            .execute_batch(&format!(
                "CREATE TEMP TRIGGER batch_clear_failure BEFORE DELETE ON create_operations
             WHEN old.vm_id = '{two}'
             BEGIN SELECT RAISE(ABORT, 'simulated failed batch commit'); END;"
            ))
            .unwrap();
        assert!(store.finish_batch_fork(&[one, two], snapshot).is_err());
        assert_eq!(
            store.list_batch_fork_captures().unwrap(),
            [(snapshot, "tenant".into())]
        );
        assert_eq!(store.list_create_operations().unwrap().len(), 2);
        store
            .conn
            .execute_batch("DROP TRIGGER batch_clear_failure")
            .unwrap();
        store.finish_batch_fork(&[one, two], snapshot).unwrap();
        assert!(store.list_create_operations().unwrap().is_empty());
        assert!(store.list_batch_fork_captures().unwrap().is_empty());
    }

    #[test]
    fn every_status_change_of_a_tenant_vm_is_one_event() {
        let store = Store::open(":memory:").unwrap();
        // A warm VM has no tenant yet: nothing to report.
        let mut warm = test_vm(Uuid::new_v4(), "unused");
        warm.owner_key = None;
        warm.status = VmStatus::Running;
        store.insert_vm(&warm).unwrap();
        assert!(store.list_vm_events(None, None, 0, 100).unwrap().is_empty());
        // Claimed by a tenant: it appears, with no previous status.
        warm.owner_key = Some("tenant-a".into());
        warm.revision += 1;
        store.update_vm(&warm).unwrap();

        let mut vm = test_vm(Uuid::new_v4(), "tenant-a");
        store.insert_vm(&vm).unwrap();
        for status in [VmStatus::Running, VmStatus::Hibernated, VmStatus::Running] {
            vm.status = status;
            vm.revision += 1;
            store.update_vm(&vm).unwrap();
        }
        // A write that does not change the status is not an event.
        vm.pid = Some(42);
        vm.revision += 1;
        store.update_vm(&vm).unwrap();
        let other = test_vm(Uuid::new_v4(), "tenant-b");
        store.insert_vm(&other).unwrap();

        let events = store
            .list_vm_events(Some("tenant-a"), None, 0, 100)
            .unwrap();
        let seen = events
            .iter()
            .map(|event| {
                (
                    event.vm_id,
                    event.previous_status.as_deref(),
                    event.status.as_str(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            seen,
            [
                (warm.id, None, "running"),
                (vm.id, None, "creating"),
                (vm.id, Some("creating"), "running"),
                (vm.id, Some("running"), "hibernated"),
                (vm.id, Some("hibernated"), "running"),
            ]
        );
        assert!(events
            .windows(2)
            .all(|pair| pair[0].cursor < pair[1].cursor));
        // Cursors, a VM filter and a limit.
        let after = store
            .list_vm_events(Some("tenant-a"), Some(vm.id), events[2].cursor, 1)
            .unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].status, "hibernated");
        assert_eq!(store.list_vm_events(None, None, 0, 100).unwrap().len(), 6);
        assert_eq!(
            store
                .list_vm_events(Some("tenant-b"), None, 0, 100)
                .unwrap()
                .len(),
            1
        );

        let (newest, oldest) = store.vm_event_bounds().unwrap();
        assert_eq!((newest - oldest), 5);
        // Keep the newest two.
        assert_eq!(store.prune_vm_events(Timestamp::MIN, 2).unwrap(), 4);
        assert_eq!(store.vm_event_bounds().unwrap(), (newest, newest - 1));
        assert_eq!(
            store
                .prune_vm_events(Timestamp::now() + time::SignedDuration::seconds(1), 100)
                .unwrap(),
            2
        );
        // With every event dropped, the feed still knows how far it went:
        // everything through the newest cursor is gone.
        assert_eq!(store.vm_event_bounds().unwrap(), (newest, newest + 1));
        assert_eq!(store.newest_vm_event().unwrap(), newest);
    }

    #[test]
    fn vm_env_belongs_to_one_tenant_and_goes_with_the_vm() {
        let store = Store::open(":memory:").unwrap();
        let mut vm = test_vm(Uuid::new_v4(), "tenant-a");
        store.insert_vm(&vm).unwrap();
        let env = std::collections::BTreeMap::from([("A".to_owned(), "1".to_owned())]);
        store
            .set_vm_env("tenant-a", vm.id, vm.created_at, &env, Timestamp::now())
            .unwrap();
        assert_eq!(store.get_vm_env("tenant-a", vm.id).unwrap(), env);
        assert!(store.get_vm_env("tenant-b", vm.id).unwrap().is_empty());
        assert!(matches!(
            store.set_vm_env("tenant-b", vm.id, vm.created_at, &env, Timestamp::now()),
            Err(StoreError::NotFound)
        ));
        // Another incarnation with the same id is not this one.
        let earlier = Timestamp::now() - time::SignedDuration::days(1);
        assert!(matches!(
            store.set_vm_env("tenant-a", vm.id, earlier, &env, Timestamp::now()),
            Err(StoreError::NotFound)
        ));
        vm.status = VmStatus::Stopped;
        vm.revision += 1;
        store.update_vm(&vm).unwrap();
        assert!(store.get_vm_env("tenant-a", vm.id).unwrap().is_empty());
        // A write that lost a race with the stop leaves nothing behind.
        assert!(matches!(
            store.set_vm_env("tenant-a", vm.id, vm.created_at, &env, Timestamp::now()),
            Err(StoreError::NotFound)
        ));
        assert!(store.get_vm_env("tenant-a", vm.id).unwrap().is_empty());
    }

    #[test]
    fn vm_labels_are_listed_per_tenant_and_kept_until_the_vm_row_goes() {
        let store = Store::open(":memory:").unwrap();
        let mut vm = test_vm(Uuid::new_v4(), "tenant-a");
        store.insert_vm(&vm).unwrap();
        let other = test_vm(Uuid::new_v4(), "tenant-b");
        store.insert_vm(&other).unwrap();
        let labels = std::collections::BTreeMap::from([("team".to_owned(), "a".to_owned())]);
        store
            .set_vm_labels("tenant-a", vm.id, &labels, Timestamp::now())
            .unwrap();
        store
            .set_vm_labels("tenant-b", other.id, &labels, Timestamp::now())
            .unwrap();
        assert_eq!(store.get_vm_labels("tenant-a", vm.id).unwrap(), labels);
        assert!(store.get_vm_labels("tenant-b", vm.id).unwrap().is_empty());
        assert_eq!(store.list_vm_labels(Some("tenant-a")).unwrap().len(), 1);
        assert_eq!(store.list_vm_labels(None).unwrap().len(), 2);
        assert!(matches!(
            store.set_vm_labels("tenant-b", vm.id, &labels, Timestamp::now()),
            Err(StoreError::Conflict(_))
        ));
        // A stopped VM keeps its labels, so its record still says what it was.
        vm.status = VmStatus::Stopped;
        vm.revision += 1;
        store.update_vm(&vm).unwrap();
        assert_eq!(store.get_vm_labels("tenant-a", vm.id).unwrap(), labels);
        store.delete_vm(vm.id).unwrap();
        assert!(store.get_vm_labels("tenant-a", vm.id).unwrap().is_empty());
    }

    #[test]
    fn recordings_are_listed_newest_first_and_expire_by_age_and_count() {
        let store = Store::open(":memory:").unwrap();
        let vm = Uuid::new_v4();
        assert_eq!(store.vm_recording("tenant-a", vm).unwrap(), None);
        store
            .set_vm_recording("tenant-a", vm, Some(false), Timestamp::now())
            .unwrap();
        assert_eq!(store.vm_recording("tenant-a", vm).unwrap(), Some(false));
        assert_eq!(store.vm_recording("tenant-b", vm).unwrap(), None);
        store
            .set_vm_recording("tenant-a", vm, Some(true), Timestamp::now())
            .unwrap();
        assert_eq!(store.vm_recording("tenant-a", vm).unwrap(), Some(true));
        let now = Timestamp::now();
        let record = |kind: &str, age_secs: i64| RecordingRecord {
            id: Uuid::new_v4(),
            vm_id: vm,
            owner_key: "tenant-a".into(),
            kind: kind.into(),
            summary: "echo hi".into(),
            started_at: now - time::SignedDuration::seconds(age_secs),
            ended_at: None,
            bytes: 0,
            truncated: false,
        };
        let old = record("exec", 3600);
        let middle = record("pty", 60);
        let newest = record("exec", 1);
        for recording in [&old, &middle, &newest] {
            store.insert_recording(recording).unwrap();
        }
        store.finish_recording(newest.id, now, 42, true).unwrap();
        let listed = store.list_recordings("tenant-a", vm, None, 10).unwrap();
        assert_eq!(
            listed.iter().map(|item| item.id).collect::<Vec<_>>(),
            [newest.id, middle.id, old.id]
        );
        assert_eq!((listed[0].bytes, listed[0].truncated), (42, true));
        assert!(listed[0].ended_at.is_some());
        assert_eq!(
            store
                .list_recordings("tenant-a", vm, Some("pty"), 10)
                .unwrap()
                .len(),
            1
        );
        assert!(store
            .list_recordings("tenant-b", vm, None, 10)
            .unwrap()
            .is_empty());
        assert!(store
            .get_recording("tenant-b", newest.id)
            .unwrap()
            .is_none());
        // Older than 10 minutes, or beyond the newest two.
        let expired = store
            .expired_recordings(now - time::SignedDuration::seconds(600), 2)
            .unwrap();
        assert_eq!(
            expired.iter().map(|item| item.id).collect::<Vec<_>>(),
            [old.id]
        );
        store.delete_recording(old.id).unwrap();
        assert_eq!(
            store
                .list_recordings("tenant-a", vm, None, 10)
                .unwrap()
                .len(),
            2
        );
        store
            .set_vm_recording("tenant-a", vm, None, Timestamp::now())
            .unwrap();
        assert_eq!(store.vm_recording("tenant-a", vm).unwrap(), None);
    }

    #[test]
    fn a_copying_volume_cannot_be_attached_and_is_released_at_startup() {
        let store = Store::open(":memory:").unwrap();
        let vm = test_vm(Uuid::new_v4(), "tenant-a");
        store.insert_vm(&vm).unwrap();
        let now = Timestamp::now();
        let volume = VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            name: "workspace".into(),
            provider: "local_block".into(),
            storage_class: VolumeStorageClass::Block,
            size_bytes: 4 * 1024 * 1024,
            status: VolumeStatus::Available,
            capabilities: VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: false,
                clones: true,
            },
            host_id: Some("host-a".into()),
            region: None,
            zone: None,
            generation: 1,
            revision: 1,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint: None,
            backing_key: None,
        };
        store.insert_volume(&volume).unwrap();
        let copying = store
            .transition_volume(
                "tenant-a",
                volume.id,
                VolumeTransition {
                    expected_status: VolumeStatus::Available,
                    expected_revision: volume.revision,
                    status: VolumeStatus::Copying,
                    last_error: None,
                    updated_at: Timestamp::now(),
                    expected_backing_key: None,
                },
            )
            .unwrap();
        let attach = VmVolumeAttachmentRecord {
            vm_id: vm.id,
            volume_id: volume.id,
            device_index: 0,
            owner_key: "tenant-a".into(),
            mode: VolumeAttachmentMode::ReadWrite,
            volume_generation: copying.generation,
            created_at: Timestamp::now(),
            backing_key: None,
        };
        assert!(store
            .bind_vm_volumes(std::slice::from_ref(&attach), true)
            .is_err());
        assert_eq!(
            store
                .release_copying_volumes("host-b", Timestamp::now())
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .release_copying_volumes("host-a", Timestamp::now())
                .unwrap(),
            1
        );
        assert_eq!(
            store.get_volume("tenant-a", volume.id).unwrap().status,
            VolumeStatus::Available
        );
        store.bind_vm_volumes(&[attach], true).unwrap();
    }

    #[test]
    fn stopped_vm_shares_are_revoked_before_uuid_reuse_and_stale_publication_fails() {
        let store = Store::open(":memory:").unwrap();
        let mut vm = test_vm(Uuid::new_v4(), "tenant-a");
        vm.status = VmStatus::Running;
        vm.created_at = Timestamp::now() - time::SignedDuration::days(3);
        store.insert_vm(&vm).unwrap();
        let share = ShareRecord {
            vm_id: vm.id,
            revoked_at: None,
            ..test_share("lifetime-test", "tenant-a")
        };
        store.insert_share_for_vm(&share, &vm).unwrap();
        vm.status = VmStatus::Stopped;
        vm.revision += 1;
        store.update_vm(&vm).unwrap();
        assert!(store.get_share(share.id).unwrap().revoked_at.is_some());
        assert!(store
            .insert_share_for_vm(
                &ShareRecord {
                    id: Uuid::new_v4(),
                    slug: "late-share".into(),
                    ..share.clone()
                },
                &vm
            )
            .is_err());
        vm = store.get_vm(vm.id).unwrap();
        vm.updated_at = Timestamp::now() - time::SignedDuration::days(2);
        vm.revision += 1;
        store.insert_vm(&vm).unwrap();
        // Legacy/orphaned shares created before the fix are also fenced by deletion.
        let legacy = ShareRecord {
            id: Uuid::new_v4(),
            slug: "legacy-share".into(),
            ..share.clone()
        };
        store.insert_share(&legacy).unwrap();
        assert_eq!(
            store
                .prune_stopped_vms(Timestamp::now() - time::SignedDuration::days(1), 10)
                .unwrap(),
            1
        );
        assert!(store.get_share(legacy.id).unwrap().revoked_at.is_some());
        let replacement = VmRecord {
            status: VmStatus::Running,
            ..test_vm(vm.id, "tenant-a")
        };
        store.insert_vm(&replacement).unwrap();
        let fresh = ShareRecord {
            id: Uuid::new_v4(),
            slug: "new-incarnation".into(),
            ..share.clone()
        };
        assert!(store.insert_share_for_vm(&fresh, &vm).is_err());
        store.insert_share_for_vm(&fresh, &replacement).unwrap();
        assert!(store
            .update_share_for_vm_if_current(&share, share.token_version, &replacement)
            .is_err());
        store.delete_vm(replacement.id).unwrap();
        assert!(store.get_share(fresh.id).unwrap().revoked_at.is_some());
    }

    #[test]
    fn stopped_vms_past_retention_are_pruned_unless_still_referenced() {
        let store = Store::open(":memory:").unwrap();
        let now = Timestamp::now();
        let old = now - time::SignedDuration::days(2);
        let insert = |id: Uuid, status: VmStatus, updated_at: Timestamp| {
            let vm = VmRecord {
                status,
                updated_at,
                created_at: updated_at,
                ..test_vm(id, "tenant-a")
            };
            store.insert_vm(&vm).unwrap();
            vm.id
        };
        let expired = insert(Uuid::new_v4(), VmStatus::Stopped, old);
        let recent = insert(
            Uuid::new_v4(),
            VmStatus::Stopped,
            now - time::SignedDuration::hours(1),
        );
        let running = insert(Uuid::new_v4(), VmStatus::Running, old);
        // A fork that never committed still names its child.
        let forking = Uuid::new_v4();
        let operation = ForkOperationRecord {
            child_vm_id: forking,
            source_vm_id: running,
            owner_key: "tenant-a".into(),
            source_host_id: "host-a".into(),
            target_host_id: "host-a".into(),
            target_boot_session_id: None,
            status: ForkOperationStatus::Preparing,
            child_created_at: None,
            created_at: old,
            updated_at: old,
        };
        let expiry = now + time::SignedDuration::minutes(1);
        store
            .claim_fork_operation(&operation, usize::MAX, expiry)
            .unwrap();
        store.release_vm_quota("tenant-a", forking).unwrap();
        insert(forking, VmStatus::Stopped, old);

        let cutoff = now - time::SignedDuration::days(1);
        assert_eq!(store.prune_stopped_vms(cutoff, 10).unwrap(), 1);
        assert!(matches!(store.get_vm(expired), Err(StoreError::NotFound)));
        for kept in [recent, running, forking] {
            store.get_vm(kept).unwrap();
        }
        assert_eq!(store.prune_stopped_vms(cutoff, 10).unwrap(), 0);
        // Once the record is gone its id is free again.
        assert_eq!(
            store
                .reserve_vm_quota("tenant-a", expired, usize::MAX, expiry)
                .unwrap(),
            VmQuotaReservationOutcome::Reserved
        );
    }

    #[test]
    fn committed_fork_records_are_pruned_only_after_their_child() {
        let store = Store::open(":memory:").unwrap();
        let now = Timestamp::now();
        let old = now - time::SignedDuration::days(2);
        let child = VmRecord {
            status: VmStatus::Stopped,
            created_at: old,
            updated_at: old,
            ..test_vm(Uuid::new_v4(), "tenant-a")
        };
        let operation = ForkOperationRecord {
            child_vm_id: child.id,
            source_vm_id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            source_host_id: "host-a".into(),
            target_host_id: "host-a".into(),
            target_boot_session_id: None,
            status: ForkOperationStatus::Preparing,
            child_created_at: None,
            created_at: old,
            updated_at: old,
        };
        let expiry = now + time::SignedDuration::minutes(1);
        store
            .claim_fork_operation(&operation, usize::MAX, expiry)
            .unwrap();
        store
            .commit_fork_operation(
                child.id,
                operation.source_vm_id,
                "tenant-a",
                child.created_at,
                old,
            )
            .unwrap();
        store.release_vm_quota("tenant-a", child.id).unwrap();
        store.insert_vm(&child).unwrap();

        let cutoff = now - time::SignedDuration::days(1);
        assert_eq!(store.prune_finished_fork_operations(cutoff, 10).unwrap(), 0);
        assert_eq!(store.prune_stopped_vms(cutoff, 10).unwrap(), 1);
        assert_eq!(store.prune_finished_fork_operations(cutoff, 10).unwrap(), 1);
        assert!(store.get_fork_operation(child.id).unwrap().is_none());
    }

    #[test]
    fn failed_fork_expires_and_its_id_is_reusable_after_child_deletion() {
        let store = Store::open(":memory:").unwrap();
        let now = Timestamp::now();
        let old = now - time::SignedDuration::days(2);
        let mut child = VmRecord {
            status: VmStatus::Error,
            created_at: old,
            updated_at: old,
            ..test_vm(Uuid::new_v4(), "tenant-a")
        };
        let operation = ForkOperationRecord {
            child_vm_id: child.id,
            source_vm_id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            source_host_id: child.host_id.clone(),
            target_host_id: child.host_id.clone(),
            target_boot_session_id: None,
            status: ForkOperationStatus::Preparing,
            child_created_at: None,
            created_at: old,
            updated_at: old,
        };
        let expiry = now + time::SignedDuration::minutes(1);
        store.claim_fork_operation(&operation, 2, expiry).unwrap();
        store.insert_vm(&child).unwrap();
        store.release_vm_quota("tenant-a", child.id).unwrap();

        let failed = store.get_fork_operation(child.id).unwrap().unwrap();
        assert_eq!(failed.status, ForkOperationStatus::Failed);
        assert_eq!(failed.child_created_at, Some(child.created_at));
        assert!(matches!(
            store.claim_fork_operation(&operation, 2, expiry),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            store.commit_fork_operation(child.id, operation.source_vm_id, "tenant-a", old, now),
            Err(StoreError::Conflict(_))
        ));
        assert_eq!(store.prune_finished_fork_operations(old, 10).unwrap(), 0);
        assert_eq!(store.prune_finished_fork_operations(now, 10).unwrap(), 1);
        assert!(store.get_fork_operation(child.id).unwrap().is_none());
        assert!(matches!(
            store.claim_fork_operation(&operation, 2, expiry),
            Err(StoreError::Conflict(_))
        ));

        child.status = VmStatus::Stopped;
        child.revision += 1;
        store.insert_vm(&child).unwrap();
        assert_eq!(store.prune_stopped_vms(now, 10).unwrap(), 1);
        assert_eq!(
            store.claim_fork_operation(&operation, 2, expiry).unwrap(),
            ForkOperationClaimOutcome::New
        );
    }

    #[test]
    fn legacy_fork_migration_recognizes_only_a_matching_errored_child() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE vm_fork_operations (
               child_vm_id TEXT PRIMARY KEY, source_vm_id TEXT, owner_key TEXT, source_host_id TEXT,
               target_host_id TEXT, status TEXT CHECK (status IN ('preparing','committed')),
               child_created_at TEXT, created_at TEXT, updated_at TEXT
             );
             CREATE TABLE vms (id TEXT, owner_key TEXT, host_id TEXT, status TEXT, created_at TEXT, updated_at TEXT);
             INSERT INTO vms VALUES ('a', 'owner', 'host', 'error', '1', '2'),
                                    ('b', 'other', 'host', 'error', '1', '2'),
                                    ('c', 'owner', 'other', 'error', '1', '2'),
                                    ('d', 'owner', 'host', 'creating', '1', '2');
             INSERT INTO vm_fork_operations SELECT id, 'source', 'owner', 'host', 'host',
                    'preparing', NULL, '0', '0' FROM vms;",
        ).unwrap();
        migrate_fork_operations(&conn).unwrap();
        migrate_fork_operations(&conn).unwrap();
        let statuses: Vec<String> = conn
            .prepare("SELECT status FROM vm_fork_operations ORDER BY child_vm_id")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(statuses, ["failed", "preparing", "preparing", "preparing"]);
    }

    #[test]
    fn fork_operation_is_source_bound_recoverable_and_incarnation_fenced() {
        let store = Store::open(":memory:").unwrap();
        let now = Timestamp::now();
        let operation = ForkOperationRecord {
            child_vm_id: Uuid::new_v4(),
            source_vm_id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            source_host_id: "host-a".into(),
            target_host_id: "host-b".into(),
            target_boot_session_id: Some(Uuid::new_v4()),
            status: ForkOperationStatus::Preparing,
            child_created_at: None,
            created_at: now,
            updated_at: now,
        };
        let expiry = now + time::SignedDuration::minutes(1);

        assert_eq!(
            store.claim_fork_operation(&operation, 2, expiry).unwrap(),
            ForkOperationClaimOutcome::New
        );
        assert_eq!(
            store.claim_fork_operation(&operation, 2, expiry).unwrap(),
            ForkOperationClaimOutcome::InProgress
        );

        let restarted_operation = ForkOperationRecord {
            target_boot_session_id: Some(Uuid::new_v4()),
            updated_at: now + time::SignedDuration::seconds(1),
            ..operation.clone()
        };
        assert_eq!(
            store
                .claim_fork_operation(&restarted_operation, 2, expiry)
                .unwrap(),
            ForkOperationClaimOutcome::Resumed
        );
        assert_eq!(
            store
                .claim_fork_operation(&restarted_operation, 2, expiry)
                .unwrap(),
            ForkOperationClaimOutcome::InProgress
        );
        assert_eq!(
            store
                .get_fork_operation(operation.child_vm_id)
                .unwrap()
                .unwrap()
                .target_boot_session_id,
            restarted_operation.target_boot_session_id
        );

        let wrong_source = ForkOperationRecord {
            source_vm_id: Uuid::new_v4(),
            ..operation.clone()
        };
        assert!(matches!(
            store.claim_fork_operation(&wrong_source, 2, expiry),
            Err(StoreError::Conflict(_))
        ));

        store
            .release_vm_quota(&operation.owner_key, operation.child_vm_id)
            .unwrap();
        assert_eq!(
            store.claim_fork_operation(&operation, 2, expiry).unwrap(),
            ForkOperationClaimOutcome::Resumed
        );

        let child_created_at = now + time::SignedDuration::seconds(1);
        store
            .commit_fork_operation(
                operation.child_vm_id,
                operation.source_vm_id,
                &operation.owner_key,
                child_created_at,
                Timestamp::now(),
            )
            .unwrap();
        let committed = store
            .get_fork_operation(operation.child_vm_id)
            .unwrap()
            .unwrap();
        assert_eq!(committed.status, ForkOperationStatus::Committed);
        assert_eq!(committed.child_created_at, Some(child_created_at));
        assert!(matches!(
            store.commit_fork_operation(
                operation.child_vm_id,
                operation.source_vm_id,
                &operation.owner_key,
                Timestamp::now(),
                Timestamp::now(),
            ),
            Err(StoreError::Conflict(_))
        ));

        store
            .release_vm_quota(&operation.owner_key, operation.child_vm_id)
            .unwrap();
        assert_eq!(
            store
                .reserve_vm_quota(
                    &operation.owner_key,
                    operation.child_vm_id,
                    usize::MAX,
                    expiry,
                )
                .unwrap(),
            VmQuotaReservationOutcome::IdConflict,
            "a committed fork id must not be recycled while its record is kept"
        );
    }

    #[test]
    fn image_registry_crud_round_trips_records() {
        let store = Store::open(":memory:").unwrap();
        let created_at = Timestamp::now();
        let image = ImageRecord {
            name: "node".into(),
            tag: "20".into(),
            rootfs_path: "target/tarit-store-test/node__20.ext4".into(),
            created_at,
            size_bytes: 42,
            source_ref: "node:20-slim".into(),
            source_digest: Some(format!("sha256:{}", "1".repeat(64))),
            rootfs_digest: Some(format!("sha256:{}", "2".repeat(64))),
            agent_digest: Some(format!("sha256:{}", "3".repeat(64))),
            provenance_key_digest: None,
            provenance_verified_at: None,
            golden_snapshot_path: Some("target/tarit-store-test/node__20.snap".into()),
            prewarm: Some("node -e 0".into()),
            operator_base: true,
        };

        store.upsert_image(&image).unwrap();
        assert_eq!(store.get_image("node", "20").unwrap(), image);
        assert_eq!(store.list_images().unwrap().len(), 1);

        let updated = ImageRecord {
            size_bytes: 84,
            golden_snapshot_path: None,
            prewarm: None,
            ..image.clone()
        };
        store.upsert_image(&updated).unwrap();
        assert_eq!(store.get_image("node", "20").unwrap(), updated);

        let deleted = store.delete_image("node", "20").unwrap();
        assert_eq!(deleted, updated);
        assert!(matches!(
            store.get_image("node", "20"),
            Err(StoreError::NotFound)
        ));
    }

    #[test]
    fn finished_executions_past_retention_are_pruned_in_batches() {
        let store = Store::open(":memory:").unwrap();
        let now = Timestamp::now();
        let record = |age_hours: i64, status: ExecutionStatus| {
            let at = now - time::SignedDuration::hours(age_hours);
            let exec = ExecutionRecord {
                id: Uuid::new_v4(),
                vm_id: Uuid::new_v4(),
                owner_key: Some("tenant-a".into()),
                vm_created_at: Some(now),
                command: "true".into(),
                timeout_ms: 1000,
                status,
                exit_code: Some(0),
                stdout: Some("out".into()),
                stderr: None,
                duration_ms: Some(1),
                error: None,
                created_at: at,
                updated_at: at,
            };
            store.insert_execution(&exec).unwrap();
            exec.id
        };
        let old: Vec<Uuid> = (0..5)
            .map(|_| record(48, ExecutionStatus::Completed))
            .chain([record(48, ExecutionStatus::Failed)])
            .collect();
        let old_running = record(48, ExecutionStatus::Running);
        let recent = record(1, ExecutionStatus::Completed);

        let cutoff = now - time::SignedDuration::hours(24);
        assert_eq!(store.prune_finished_executions(cutoff, 4).unwrap(), 4);
        assert_eq!(store.prune_finished_executions(cutoff, 4).unwrap(), 2);
        assert_eq!(store.prune_finished_executions(cutoff, 4).unwrap(), 0);
        for id in old {
            assert!(matches!(store.get_execution(id), Err(StoreError::NotFound)));
        }
        assert!(
            store.get_execution(old_running).is_ok(),
            "a running execution stays"
        );
        assert!(
            store.get_execution(recent).is_ok(),
            "a recent execution stays"
        );
    }

    #[test]
    fn the_tenant_vm_count_reads_an_index_not_the_table() {
        let store = Store::open(":memory:").unwrap();
        let plan: Vec<String> = store
            .conn
            .prepare(
                "EXPLAIN QUERY PLAN SELECT id FROM vms
                  WHERE owner_key = 'tenant' AND status IN ('creating','running','paused','suspended')",
            )
            .unwrap()
            .query_map([], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            plan.iter().any(|step| step.contains("vms_owner_status")),
            "tenant count plan: {plan:?}"
        );
    }

    #[test]
    fn an_image_table_from_before_prewarm_gains_the_column() {
        let dir = std::env::temp_dir().join(format!("tarit-store-prewarm-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fleet.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE images (
                   name TEXT NOT NULL, tag TEXT NOT NULL, rootfs_path TEXT NOT NULL,
                   created_at TEXT NOT NULL, size_bytes INTEGER NOT NULL,
                   source_ref TEXT NOT NULL, source_digest TEXT, rootfs_digest TEXT,
                   agent_digest TEXT, provenance_key_digest TEXT,
                   provenance_verified_at TEXT, golden_snapshot_path TEXT,
                   PRIMARY KEY (name, tag));
                 INSERT INTO images VALUES ('py', '1', '/images/py.ext4',
                   '2026-11-01T00:00:00+00:00', 7, 'docker://python:3.12-slim',
                   NULL, NULL, NULL, NULL, NULL, NULL);
                 INSERT INTO images VALUES
                   ('peer-6f1c2d4e-0000-4000-8000-000000000001', 'immutable',
                    '/images/peer-boot-inputs/rootfs-a.ext4',
                    '2026-11-01T00:00:00+00:00', 7, 'docker://node:22', NULL, NULL,
                    NULL, NULL, NULL, NULL),
                   ('node', '22', '/images/peer-boot-inputs/rootfs-b.ext4',
                    '2026-11-01T00:00:00+00:00', 7, 'docker://node:22', NULL, NULL,
                    NULL, NULL, NULL, NULL);",
            )
            .unwrap();
        }
        let store = Store::open(path.to_str().unwrap()).unwrap();
        assert_eq!(store.get_image("py", "1").unwrap().prewarm, None);
        let mut image = store.get_image("py", "1").unwrap();
        assert!(
            image.operator_base,
            "an image the operator builder registered before the column stays usable"
        );
        for (name, tag) in [
            ("peer-6f1c2d4e-0000-4000-8000-000000000001", "immutable"),
            ("node", "22"),
        ] {
            assert!(
                !store.get_image(name, tag).unwrap().operator_base,
                "a peer-localized image must never become a base: {name}:{tag}"
            );
        }
        // The carry-forward happens only when the column is added.
        image.operator_base = false;
        store.upsert_image(&image).unwrap();
        drop(store);
        let store = Store::open(path.to_str().unwrap()).unwrap();
        let mut image = store.get_image("py", "1").unwrap();
        assert!(
            !image.operator_base,
            "a reopen must not promote images again"
        );
        image.prewarm = Some("python3 -c pass".into());
        store.upsert_image(&image).unwrap();
        assert_eq!(
            store.get_image("py", "1").unwrap().prewarm.as_deref(),
            Some("python3 -c pass")
        );
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn volume_crud_is_tenant_scoped_idempotent_and_revision_fenced() {
        let store = Store::open(":memory:").unwrap();
        let now = Timestamp::now();
        let volume = VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            name: "workspace".into(),
            provider: "local_block".into(),
            storage_class: VolumeStorageClass::Block,
            size_bytes: 4 * 1024 * 1024,
            status: VolumeStatus::Creating,
            capabilities: VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: false,
                clones: false,
            },
            host_id: Some("host-a".into()),
            region: None,
            zone: None,
            generation: 1,
            revision: 1,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint: None,
            backing_key: None,
        };
        assert_eq!(store.insert_volume(&volume).unwrap(), volume);
        assert_eq!(store.insert_volume(&volume).unwrap(), volume);
        assert!(matches!(
            store.insert_volume(&VolumeRecord {
                size_bytes: volume.size_bytes * 2,
                ..volume.clone()
            }),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            store.get_volume("tenant-b", volume.id),
            Err(StoreError::NotFound)
        ));
        assert_eq!(
            store.list_volumes("tenant-a").unwrap(),
            vec![volume.clone()]
        );

        let available = store
            .transition_volume(
                "tenant-a",
                volume.id,
                VolumeTransition {
                    expected_status: VolumeStatus::Creating,
                    expected_revision: 1,
                    status: VolumeStatus::Available,
                    last_error: None,
                    updated_at: now,
                    expected_backing_key: None,
                },
            )
            .unwrap();
        assert_eq!(available.revision, 2);
        assert_eq!(available.status, VolumeStatus::Available);
        assert!(matches!(
            store.transition_volume(
                "tenant-a",
                volume.id,
                VolumeTransition {
                    expected_status: VolumeStatus::Available,
                    expected_revision: 1,
                    status: VolumeStatus::Deleting,
                    last_error: None,
                    updated_at: now,
                    expected_backing_key: None,
                },
            ),
            Err(StoreError::Conflict(_))
        ));
        let deleting = store
            .transition_volume(
                "tenant-a",
                volume.id,
                VolumeTransition {
                    expected_status: VolumeStatus::Available,
                    expected_revision: 2,
                    status: VolumeStatus::Deleting,
                    last_error: None,
                    updated_at: now,
                    expected_backing_key: None,
                },
            )
            .unwrap();
        assert!(matches!(
            store.delete_volume_metadata("tenant-a", volume.id, 2, None),
            Err(StoreError::Conflict(_))
        ));
        store
            .delete_volume_metadata("tenant-a", volume.id, deleting.revision, None)
            .unwrap();
        assert!(matches!(
            store.get_volume("tenant-a", volume.id),
            Err(StoreError::NotFound)
        ));
    }

    /// SQLite lets any value into the nullable TEXT column. A value that is
    /// not text reads as a row without a fingerprint, so the volume stays
    /// readable, listable and replayable.
    #[test]
    fn a_volume_fingerprint_that_is_not_text_reads_as_unmarked() {
        let store = Store::open(":memory:").unwrap();
        let now = Timestamp::now();
        let volume = VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            name: "odd".into(),
            provider: "local_block".into(),
            storage_class: VolumeStorageClass::Block,
            size_bytes: 4 * 1024 * 1024,
            status: VolumeStatus::Available,
            capabilities: VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: true,
                clones: true,
            },
            host_id: Some("host-a".into()),
            region: Some("local".into()),
            zone: Some("local".into()),
            generation: 1,
            revision: 1,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint: Some("v1;kind=blank;source=;vm=;snapshot=0".into()),
            backing_key: None,
        };
        store.insert_volume(&volume).unwrap();
        let unmarked = VolumeRecord {
            init_fingerprint: None,
            ..volume.clone()
        };
        for stored in ["X'FF'", "X'7631'", "42", "4.5", "CAST(X'FF' AS TEXT)"] {
            store
                .conn
                .execute(
                    &format!("UPDATE volumes SET init_fingerprint = {stored} WHERE id = ?1"),
                    params![volume.id.to_string()],
                )
                .unwrap();
            let expected = match stored {
                "42" | "4.5" => VolumeRecord {
                    init_fingerprint: Some(stored.into()),
                    ..volume.clone()
                },
                _ => unmarked.clone(),
            };
            assert_eq!(store.get_volume("tenant-a", volume.id).unwrap(), expected);
            assert_eq!(
                store.get_volume_by_name("tenant-a", "odd").unwrap(),
                expected
            );
            assert_eq!(
                store.list_volumes("tenant-a").unwrap(),
                vec![expected.clone()]
            );
            assert_eq!(store.insert_volume(&volume).unwrap(), expected, "{stored}");
        }
    }

    /// An attachment replay matches the existing attachment only if it
    /// names the incarnation that attachment recorded, on a node's own rows
    /// and on a fleet worker's copy.
    #[test]
    fn attachment_replays_name_the_recorded_incarnation() {
        let store = Store::open(":memory:").unwrap();
        let now = Timestamp::now();
        let key = Some(Uuid::new_v4());
        let volume = VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            name: "disk".into(),
            provider: "local_block".into(),
            storage_class: VolumeStorageClass::Block,
            size_bytes: 4 * 1024 * 1024,
            status: VolumeStatus::Available,
            capabilities: VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: true,
                clones: true,
            },
            host_id: Some("host-a".into()),
            region: None,
            zone: None,
            generation: 1,
            revision: 1,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint: None,
            backing_key: key,
        };
        let vm = Uuid::new_v4();
        store.insert_vm(&test_vm(vm, "tenant-a")).unwrap();
        store.insert_volume(&volume).unwrap();
        let attachment = |backing_key| VmVolumeAttachmentRecord {
            vm_id: vm,
            volume_id: volume.id,
            device_index: 0,
            owner_key: "tenant-a".into(),
            mode: VolumeAttachmentMode::ReadOnly,
            volume_generation: 1,
            created_at: now,
            backing_key,
        };
        store.bind_vm_volumes(&[attachment(key)], true).unwrap();
        store.bind_vm_volumes(&[attachment(key)], true).unwrap();
        for other in [None, Some(Uuid::new_v4())] {
            assert!(matches!(
                store.bind_vm_volumes(&[attachment(other)], false),
                Err(StoreError::Conflict(_))
            ));
        }
        let replaced = Some(Uuid::new_v4());
        store
            .conn
            .execute(
                "UPDATE volumes SET backing_key = ?1 WHERE id = ?2",
                params![replaced.map(|k| k.to_string()), volume.id.to_string()],
            )
            .unwrap();
        assert!(matches!(
            store.bind_vm_volumes(&[attachment(replaced)], true),
            Err(StoreError::Conflict(_))
        ));
    }

    /// Every change to a volume row names the incarnation it expects: a
    /// row with another key, or with none, is not changed.
    #[test]
    fn volume_changes_require_the_expected_incarnation() {
        let store = Store::open(":memory:").unwrap();
        let now = Timestamp::now();
        let key = Some(Uuid::new_v4());
        let volume = VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            name: "disk".into(),
            provider: "local_block".into(),
            storage_class: VolumeStorageClass::Block,
            size_bytes: 4 * 1024 * 1024,
            status: VolumeStatus::Creating,
            capabilities: VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: true,
                clones: true,
            },
            host_id: Some("host-a".into()),
            region: None,
            zone: None,
            generation: 1,
            revision: 1,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint: None,
            backing_key: key,
        };
        store.insert_volume(&volume).unwrap();
        let publish = |expected_backing_key| VolumeTransition {
            expected_status: VolumeStatus::Creating,
            expected_revision: 1,
            expected_backing_key,
            status: VolumeStatus::Available,
            last_error: None,
            updated_at: now,
        };
        let others = [None, Some(Uuid::new_v4())];
        for other in others {
            assert!(store
                .transition_volume("tenant-a", volume.id, publish(other))
                .is_err());
        }
        let available = store
            .transition_volume("tenant-a", volume.id, publish(key))
            .unwrap();
        for other in others {
            assert!(store
                .begin_volume_delete(
                    "tenant-a",
                    volume.id,
                    VolumeStatus::Available,
                    available.revision,
                    other,
                    now,
                )
                .is_err());
        }
        let deleting = store
            .begin_volume_delete(
                "tenant-a",
                volume.id,
                VolumeStatus::Available,
                available.revision,
                key,
                now,
            )
            .unwrap();
        for other in others {
            assert!(matches!(
                store.delete_volume_metadata("tenant-a", volume.id, deleting.revision, other),
                Err(StoreError::Conflict(_))
            ));
        }
        assert_eq!(store.get_volume("tenant-a", volume.id).unwrap(), deleting);
        store
            .delete_volume_metadata("tenant-a", volume.id, deleting.revision, key)
            .unwrap();
    }

    /// `backing_key` is an added nullable column on volumes and attachments:
    /// a key round-trips, a row written without one (as v0.2.0 writes it)
    /// reads as legacy, reopening migrates nothing twice, and a value that
    /// is not a canonical UUID fails the row instead of reading as legacy.
    #[test]
    fn volume_backing_keys_round_trip_and_fail_closed() {
        let path = std::env::current_dir()
            .unwrap()
            .join(format!("target/store-backing-keys-{}.db", Uuid::new_v4()));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let now = Timestamp::now();
        let volume = |backing_key: Option<Uuid>| VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            name: format!("disk-{}", Uuid::new_v4().simple()),
            provider: "local_block".into(),
            storage_class: VolumeStorageClass::Block,
            size_bytes: 4 * 1024 * 1024,
            status: VolumeStatus::Available,
            capabilities: VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: true,
                clones: true,
            },
            host_id: Some("host-a".into()),
            region: None,
            zone: None,
            generation: 1,
            revision: 1,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint: None,
            backing_key,
        };
        let (keyed, legacy) = (volume(Some(Uuid::new_v4())), volume(None));
        let vm = Uuid::new_v4();
        let attachment = |volume: &VolumeRecord, device_index| VmVolumeAttachmentRecord {
            vm_id: vm,
            volume_id: volume.id,
            device_index,
            owner_key: "tenant-a".into(),
            mode: VolumeAttachmentMode::ReadOnly,
            volume_generation: 1,
            created_at: now,
            backing_key: volume.backing_key,
        };
        {
            let store = Store::open(&path).unwrap();
            store.insert_vm(&test_vm(vm, "tenant-a")).unwrap();
            assert_eq!(store.insert_volume(&keyed).unwrap(), keyed);
            assert_eq!(store.insert_volume(&legacy).unwrap(), legacy);
            store
                .bind_vm_volumes(&[attachment(&keyed, 0), attachment(&legacy, 1)], true)
                .unwrap();
        }
        // Reopening runs the migration again over the same rows.
        let store = Store::open(&path).unwrap();
        assert_eq!(store.get_volume("tenant-a", keyed.id).unwrap(), keyed);
        assert_eq!(store.get_volume("tenant-a", legacy.id).unwrap(), legacy);
        assert_eq!(
            store.list_vm_volume_attachments("tenant-a", vm).unwrap(),
            vec![attachment(&keyed, 0), attachment(&legacy, 1)]
        );
        let key = keyed.backing_key.unwrap();
        for bad in [
            "not-a-key".to_owned(),
            key.to_string().to_uppercase(),
            key.simple().to_string(),
            String::new(),
        ] {
            store
                .conn
                .execute(
                    "UPDATE volumes SET backing_key = ?1 WHERE id = ?2",
                    params![bad, keyed.id.to_string()],
                )
                .unwrap();
            assert!(store.get_volume("tenant-a", keyed.id).is_err(), "{bad:?}");
            assert!(store.list_volumes("tenant-a").is_err(), "{bad:?}");
            store
                .conn
                .execute(
                    "UPDATE vm_volume_attachments SET backing_key = ?1 WHERE volume_id = ?2",
                    params![bad, keyed.id.to_string()],
                )
                .unwrap();
            assert!(
                store.list_vm_volume_attachments("tenant-a", vm).is_err(),
                "{bad:?}"
            );
        }
        store
            .conn
            .execute(
                "UPDATE volumes SET backing_key = 7 WHERE id = ?1",
                params![keyed.id.to_string()],
            )
            .unwrap();
        assert!(store.get_volume("tenant-a", keyed.id).is_err());
        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    /// `init_fingerprint` is an added nullable column: a database from
    /// v0.2.0 opens with its rows unmarked, and the statements v0.2.0 runs
    /// on `volumes` (copied from that release) still work on the new schema
    /// without disturbing a marked row.
    #[test]
    fn volume_init_fingerprint_is_additive_and_v0_2_0_statements_still_work() {
        const V0_2_0_INSERT: &str = "INSERT INTO volumes (
               id, owner_key, name, provider, storage_class, size_bytes, status,
               read_only_many, read_write_once, read_write_many, snapshots, clones,
               host_id, region, zone, generation, revision, last_error, created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)
             ON CONFLICT DO NOTHING";
        const V0_2_0_GET: &str = "SELECT id, owner_key, name, provider, storage_class, size_bytes, status,
                        read_only_many, read_write_once, read_write_many, snapshots, clones,
                        host_id, region, zone, generation, revision, last_error, created_at, updated_at
                 FROM volumes WHERE id = ?1 AND owner_key = ?2";
        const V0_2_0_LIST: &str =
            "SELECT id, owner_key, name, provider, storage_class, size_bytes, status,
                    read_only_many, read_write_once, read_write_many, snapshots, clones,
                    host_id, region, zone, generation, revision, last_error, created_at, updated_at
             FROM volumes WHERE owner_key = ?1 ORDER BY created_at, id";
        const V0_2_0_TRANSITION: &str = "UPDATE volumes
             SET status = ?5, revision = revision + 1, last_error = ?6, updated_at = ?7
             WHERE id = ?1 AND owner_key = ?2 AND status = ?3 AND revision = ?4";
        const V0_2_0_RELEASE_COPYING: &str =
            "UPDATE volumes SET status = 'available', revision = revision + 1, updated_at = ?2
              WHERE status = 'copying' AND (host_id = ?1 OR host_id IS NULL)";
        const V0_2_0_BEGIN_DELETE: &str =
            "UPDATE volumes SET status = 'deleting', revision = ?1, last_error = NULL,
             updated_at = ?2 WHERE id = ?3 AND owner_key = ?4 AND status = ?5 AND revision = ?6";
        const V0_2_0_DELETE: &str = "DELETE FROM volumes
             WHERE id = ?1 AND owner_key = ?2 AND status = 'deleting' AND revision = ?3";
        fn v0_2_0_insert(conn: &Connection, volume: &VolumeRecord) -> usize {
            conn.execute(
                V0_2_0_INSERT,
                params![
                    volume.id.to_string(),
                    volume.owner_key,
                    volume.name,
                    volume.provider,
                    volume.storage_class.as_str(),
                    u64_to_sql_i64(volume.size_bytes).unwrap(),
                    volume.status.as_str(),
                    volume.capabilities.read_only_many as i64,
                    volume.capabilities.read_write_once as i64,
                    volume.capabilities.read_write_many as i64,
                    volume.capabilities.snapshots as i64,
                    volume.capabilities.clones as i64,
                    volume.host_id,
                    volume.region,
                    volume.zone,
                    u64_to_sql_i64(volume.generation).unwrap(),
                    u64_to_sql_i64(volume.revision).unwrap(),
                    volume.last_error,
                    volume.created_at.to_rfc3339(),
                    volume.updated_at.to_rfc3339(),
                ],
            )
            .unwrap()
        }
        let path = std::env::current_dir()
            .unwrap()
            .join(format!("target/store-v0-2-0-volumes-{}.db", Uuid::new_v4()));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let now = Timestamp::now();
        let volume = |name: &str, init_fingerprint: Option<&str>| VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            name: name.into(),
            provider: "local_block".into(),
            storage_class: VolumeStorageClass::Block,
            size_bytes: 4 * 1024 * 1024,
            status: VolumeStatus::Creating,
            capabilities: VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: true,
                clones: true,
            },
            host_id: Some("host-a".into()),
            region: Some("local".into()),
            zone: Some("local".into()),
            generation: 1,
            revision: 1,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint: init_fingerprint.map(str::to_owned),
            backing_key: None,
        };
        let legacy = volume("legacy", None);
        {
            // The v0.2.0 `volumes` table, with a row written by v0.2.0.
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS volumes (
               id TEXT PRIMARY KEY NOT NULL,
               owner_key TEXT NOT NULL,
               name TEXT NOT NULL,
               provider TEXT NOT NULL,
               storage_class TEXT NOT NULL,
               size_bytes INTEGER NOT NULL,
               status TEXT NOT NULL,
               read_only_many INTEGER NOT NULL,
               read_write_once INTEGER NOT NULL,
               read_write_many INTEGER NOT NULL,
               snapshots INTEGER NOT NULL,
               clones INTEGER NOT NULL,
               host_id TEXT,
               region TEXT,
               zone TEXT,
               generation INTEGER NOT NULL,
               revision INTEGER NOT NULL,
               last_error TEXT,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL,
               UNIQUE(owner_key, name)
             );",
            )
            .unwrap();
            assert_eq!(v0_2_0_insert(&conn, &legacy), 1);
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.get_volume("tenant-a", legacy.id).unwrap(), legacy);

        let blank = "v1;kind=blank;source=;vm=;snapshot=0";
        let marked = volume("marked", Some(blank));
        assert_eq!(store.insert_volume(&marked).unwrap(), marked);
        assert_eq!(store.get_volume("tenant-a", marked.id).unwrap(), marked);
        // Only the creating insert writes it: a replay that names another
        // source neither replaces it nor is refused by the store.
        let replay = VolumeRecord {
            init_fingerprint: Some(format!(
                "v1;kind=volume;source={};vm=;snapshot=0",
                legacy.id
            )),
            ..marked.clone()
        };
        assert_eq!(store.insert_volume(&replay).unwrap(), marked);
        let mut listed = store.list_volumes("tenant-a").unwrap();
        listed.sort_by_key(|volume| volume.name.clone());
        assert_eq!(listed, vec![legacy.clone(), marked.clone()]);
        let available = store
            .transition_volume(
                "tenant-a",
                marked.id,
                VolumeTransition {
                    expected_status: VolumeStatus::Creating,
                    expected_revision: 1,
                    status: VolumeStatus::Available,
                    last_error: None,
                    updated_at: now,
                    expected_backing_key: None,
                },
            )
            .unwrap();
        assert_eq!(available.init_fingerprint.as_deref(), Some(blank));

        // What a v0.2.0 taritd does with the same database.
        let written_by_old = volume("written-by-v0-2-0", None);
        assert_eq!(v0_2_0_insert(&store.conn, &written_by_old), 1);
        assert_eq!(
            store.get_volume("tenant-a", written_by_old.id).unwrap(),
            written_by_old
        );
        let old_row = store
            .conn
            .query_row(
                V0_2_0_GET,
                params![marked.id.to_string(), "tenant-a"],
                |row| {
                    Ok((
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, i64>(16)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(old_row, ("marked".into(), "available".into(), 2));
        let listed: Vec<String> = store
            .conn
            .prepare(V0_2_0_LIST)
            .unwrap()
            .query_map(params!["tenant-a"], |row| row.get(2))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(listed.len(), 3);
        let at = now.to_rfc3339();
        let id = marked.id.to_string();
        let changed =
            |sql: &str, params: &[&dyn rusqlite::ToSql]| store.conn.execute(sql, params).unwrap();
        assert_eq!(
            changed(
                V0_2_0_TRANSITION,
                params![
                    id,
                    "tenant-a",
                    "available",
                    2,
                    "copying",
                    None::<String>,
                    at
                ]
            ),
            1
        );
        assert_eq!(changed(V0_2_0_RELEASE_COPYING, params!["host-a", at]), 1);
        assert_eq!(
            changed(
                V0_2_0_BEGIN_DELETE,
                params![5, at, id, "tenant-a", "available", 4]
            ),
            1
        );
        let deleting = store.get_volume("tenant-a", marked.id).unwrap();
        assert_eq!(deleting.status, VolumeStatus::Deleting);
        assert_eq!(deleting.init_fingerprint.as_deref(), Some(blank));
        assert_eq!(changed(V0_2_0_DELETE, params![id, "tenant-a", 5]), 1);
        assert!(matches!(
            store.get_volume("tenant-a", marked.id),
            Err(StoreError::NotFound)
        ));
        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
    }

    #[test]
    fn volume_attachments_are_atomic_tenant_scoped_and_single_writer_fenced() {
        let store = Store::open(":memory:").unwrap();
        let now = Timestamp::now();
        let volume = VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            name: "data".into(),
            provider: "local_block".into(),
            storage_class: VolumeStorageClass::Block,
            size_bytes: 4 * 1024 * 1024,
            status: VolumeStatus::Available,
            capabilities: VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: false,
                clones: false,
            },
            host_id: Some("host-a".into()),
            region: None,
            zone: None,
            generation: 7,
            revision: 1,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint: None,
            backing_key: None,
        };
        let first_vm = Uuid::new_v4();
        let second_vm = Uuid::new_v4();
        store.insert_vm(&test_vm(first_vm, "tenant-a")).unwrap();
        store.insert_vm(&test_vm(second_vm, "tenant-a")).unwrap();
        store.insert_volume(&volume).unwrap();

        let first = VmVolumeAttachmentRecord {
            vm_id: first_vm,
            volume_id: volume.id,
            device_index: 0,
            owner_key: "tenant-a".into(),
            mode: VolumeAttachmentMode::ReadWrite,
            volume_generation: 7,
            created_at: now,
            backing_key: None,
        };
        let foreign_vm = Uuid::new_v4();
        store.insert_vm(&test_vm(foreign_vm, "tenant-b")).unwrap();
        for mode in [
            VolumeAttachmentMode::ReadOnly,
            VolumeAttachmentMode::ReadWrite,
        ] {
            let binding = VmVolumeAttachmentRecord {
                vm_id: foreign_vm,
                mode,
                ..first.clone()
            };
            assert!(matches!(
                store.bind_vm_volumes(&[binding], true),
                Err(StoreError::NotFound)
            ));
        }
        store
            .bind_vm_volumes(std::slice::from_ref(&first), true)
            .unwrap();
        store
            .bind_vm_volumes(std::slice::from_ref(&first), true)
            .unwrap();
        // Granting the writer advanced the revision once; the replay did not.
        assert_eq!(store.get_volume("tenant-a", volume.id).unwrap().revision, 2);
        assert_eq!(
            store
                .list_vm_volume_attachments("tenant-a", first_vm)
                .unwrap(),
            vec![first]
        );
        assert!(store
            .list_vm_volume_attachments("tenant-b", first_vm)
            .unwrap()
            .is_empty());

        let second = VmVolumeAttachmentRecord {
            vm_id: second_vm,
            volume_id: volume.id,
            device_index: 0,
            owner_key: "tenant-a".into(),
            mode: VolumeAttachmentMode::ReadOnly,
            volume_generation: 7,
            created_at: now,
            backing_key: None,
        };
        assert!(matches!(
            store.bind_vm_volumes(&[second], true),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            store.begin_volume_delete("tenant-a", volume.id, VolumeStatus::Available, 2, None, now),
            Err(StoreError::Conflict(_))
        ));

        store.unbind_vm_volumes("tenant-a", first_vm).unwrap();
        let deleting = store
            .begin_volume_delete("tenant-a", volume.id, VolumeStatus::Available, 2, None, now)
            .unwrap();
        assert_eq!(deleting.status, VolumeStatus::Deleting);
    }

    #[test]
    fn read_write_many_volume_allows_multiple_writers() {
        let store = Store::open(":memory:").unwrap();
        let now = Timestamp::now();
        let first_vm = Uuid::new_v4();
        let second_vm = Uuid::new_v4();
        store.insert_vm(&test_vm(first_vm, "tenant-a")).unwrap();
        store.insert_vm(&test_vm(second_vm, "tenant-a")).unwrap();
        let volume = VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            name: "shared-data".into(),
            provider: "test_rwx".into(),
            storage_class: VolumeStorageClass::Filesystem,
            size_bytes: 4 * 1024 * 1024,
            status: VolumeStatus::Available,
            capabilities: VolumeCapabilities {
                read_only_many: true,
                read_write_once: false,
                read_write_many: true,
                snapshots: false,
                clones: false,
            },
            host_id: None,
            region: None,
            zone: None,
            generation: 3,
            revision: 1,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint: None,
            backing_key: None,
        };
        store.insert_volume(&volume).unwrap();
        for vm_id in [first_vm, second_vm] {
            store
                .bind_vm_volumes(
                    &[VmVolumeAttachmentRecord {
                        vm_id,
                        volume_id: volume.id,
                        device_index: 0,
                        owner_key: "tenant-a".into(),
                        mode: VolumeAttachmentMode::ReadWrite,
                        volume_generation: 3,
                        created_at: now,
                        backing_key: None,
                    }],
                    true,
                )
                .unwrap();
        }
        assert_eq!(
            store
                .volume_attachment_count("tenant-a", volume.id)
                .unwrap(),
            2
        );
    }

    #[test]
    fn ssh_key_crud_is_scoped_by_owner() {
        let store = Store::open(":memory:").unwrap();
        let key = SshKeyRecord {
            id: Uuid::new_v4(),
            owner_key: "owner-a".into(),
            fingerprint: "SHA256:test".into(),
            public_key: "ssh-ed25519 AAAA test".into(),
            key_type: "ssh-ed25519".into(),
            created_at: Timestamp::now(),
            is_active: true,
        };
        store.insert_ssh_key(&key).unwrap();

        assert_eq!(store.list_ssh_keys("owner-a").unwrap().len(), 1);
        assert!(store.list_ssh_keys("owner-b").unwrap().is_empty());
        assert!(matches!(
            store.delete_ssh_key("owner-b", key.id),
            Err(StoreError::NotFound)
        ));

        store.delete_ssh_key("owner-a", key.id).unwrap();
        assert!(store.list_ssh_keys("owner-a").unwrap().is_empty());
    }

    #[test]
    fn ssh_key_lookup_by_fingerprint_only_returns_active_keys() {
        let store = Store::open(":memory:").unwrap();
        let key = SshKeyRecord {
            id: Uuid::new_v4(),
            owner_key: "owner-a".into(),
            fingerprint: "SHA256:test".into(),
            public_key: "ssh-ed25519 AAAA test".into(),
            key_type: "ssh-ed25519".into(),
            created_at: Timestamp::now(),
            is_active: true,
        };
        store.insert_ssh_key(&key).unwrap();

        let found = store
            .get_active_ssh_key_for_owner("owner-a", "SHA256:test")
            .unwrap()
            .unwrap();
        assert_eq!(found.owner_key, "owner-a");
        let other = SshKeyRecord {
            id: Uuid::new_v4(),
            owner_key: "owner-b".into(),
            created_at: key.created_at + time::SignedDuration::seconds(1),
            ..key.clone()
        };
        store.insert_ssh_key(&other).unwrap();
        assert_eq!(
            store
                .get_active_ssh_key_for_owner("owner-a", "SHA256:test")
                .unwrap()
                .unwrap()
                .id,
            key.id
        );
        assert_eq!(
            store
                .get_active_ssh_key_for_owner("owner-b", "SHA256:test")
                .unwrap()
                .unwrap()
                .id,
            other.id
        );
        assert!(store
            .get_active_ssh_key_for_owner("owner-c", "SHA256:test")
            .unwrap()
            .is_none());

        store.delete_ssh_key("owner-a", key.id).unwrap();
        assert!(store
            .get_active_ssh_key_for_owner("owner-a", "SHA256:test")
            .unwrap()
            .is_none());
    }

    #[test]
    fn batched_writes_commit_together_and_a_refused_one_spares_the_rest() {
        let store = Store::open(":memory:").unwrap();
        let (first, second) = (
            test_vm(Uuid::new_v4(), "owner-a"),
            test_vm(Uuid::new_v4(), "owner-a"),
        );
        // The same revision with other contents is refused.
        let mut conflicting = first.clone();
        conflicting.vcpus += 1;
        let results = store
            .in_one_transaction(|store| {
                assert!(!store.conn.is_autocommit());
                [&first, &conflicting, &second].map(|vm| store.insert_vm(vm))
            })
            .unwrap();
        assert!(results[0].is_ok() && results[2].is_ok());
        assert!(matches!(results[1], Err(StoreError::Conflict(_))));
        assert_eq!(store.get_vm(first.id).unwrap().vcpus, first.vcpus);
        assert!(store.get_vm(second.id).is_ok());
        assert!(store.conn.is_autocommit());
    }

    #[test]
    fn a_batch_sqlite_rolls_back_is_an_error_and_can_be_written_again() {
        let store = Store::open(":memory:").unwrap();
        let vm = test_vm(Uuid::new_v4(), "owner-a");
        let rolled_back = store.in_one_transaction(|store| {
            store.insert_vm(&vm).unwrap();
            // As SQLite does by itself when the disk or memory runs out.
            store.conn.execute_batch("ROLLBACK").unwrap();
        });
        assert!(rolled_back.is_err());
        assert!(matches!(store.get_vm(vm.id), Err(StoreError::NotFound)));
        store.insert_vm(&vm).unwrap();
        assert!(store.get_vm(vm.id).is_ok());
    }

    #[test]
    fn the_checkpointer_empties_the_log_beside_a_store_in_use() {
        let dir = std::env::temp_dir().join(format!("tarit-checkpoint-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.sqlite");
        let store = Store::open(&path).unwrap();
        store.defer_checkpoints().unwrap();
        let checkpointer = Checkpointer::open(&path).unwrap();
        while checkpointer.run_if_due().unwrap() {}
        assert!(!checkpointer.run_if_due().unwrap(), "nothing is due yet");
        let mut ids = Vec::new();
        let logged = |store: &Store| -> i64 {
            store
                .conn
                .query_row("PRAGMA wal_checkpoint(NOOP)", [], |row| {
                    Ok(row.get::<_, i64>(1)? - row.get::<_, i64>(2)?)
                })
                .unwrap()
        };
        while logged(&store) < CHECKPOINT_PAGES {
            let vm = test_vm(Uuid::new_v4(), "owner-a");
            store.insert_vm(&vm).unwrap();
            ids.push(vm.id);
        }
        // An uncommitted write neither blocks the checkpoint nor is lost.
        let late = test_vm(Uuid::new_v4(), "owner-a");
        store
            .in_one_transaction(|store| {
                store.insert_vm(&late).unwrap();
                assert!(checkpointer.run_if_due().unwrap());
            })
            .unwrap();
        ids.push(late.id);
        assert!(logged(&store) < CHECKPOINT_PAGES);
        drop((store, checkpointer));
        let reopened = Store::open(&path).unwrap();
        for id in ids {
            assert!(reopened.get_vm(id).is_ok());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_commit_log_is_the_file_that_holds_a_commit() {
        assert!(Store::open(":memory:").unwrap().commit_log().is_none());
        let dir = std::env::temp_dir().join(format!("tarit-commit-log-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.sqlite");
        let store = Store::open(&path).unwrap();
        store.defer_checkpoints().unwrap();
        let vm = test_vm(Uuid::new_v4(), "owner-a");
        store.insert_vm(&vm).unwrap();
        let log = store.commit_log().unwrap();
        // The commit is in this file and not yet in the database.
        let holds = |path: &Path| {
            let id = vm.id.to_string();
            let bytes = std::fs::read(path).unwrap();
            bytes.windows(id.len()).any(|part| part == id.as_bytes())
        };
        assert!(holds(&log.path));
        assert!(!holds(&path));
        // Others keep reading and writing the store while it is synced.
        store
            .in_one_transaction(|store| {
                store.insert_vm(&vm).unwrap();
                log.sync().unwrap();
            })
            .unwrap();
        drop(store);
        // The last connection removed the log after moving it to the database.
        assert!(!log.path.exists() && holds(&path));
        log.sync().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn usage_and_audit_outboxes_round_trip_and_mark_sent() {
        let store = Store::open(":memory:").unwrap();
        let now = Timestamp::now();
        let vm_id = Uuid::new_v4();
        let usage = UsageEvent {
            id: Uuid::new_v4(),
            api_key_id: "api-key-a".into(),
            owner_key: "owner-a".into(),
            host_id: "host-a".into(),
            vm_id,
            kind: UsageKind::VmRuntime,
            seconds: Some(12.5),
            duration_ms: None,
            window_start: now,
            window_end: now,
            created_at: now,
            memory_mib: None,
            vcpus: None,
        };
        let audit = AuditEvent {
            id: Uuid::new_v4(),
            api_key_id: "api-key-a".into(),
            owner_key: "owner-a".into(),
            host_id: "host-a".into(),
            vm_id: Some(vm_id),
            action: "create".into(),
            outcome: "ok".into(),
            detail: Some("{\"vm\":\"created\"}".into()),
            created_at: now,
        };

        store.enqueue_usage(&usage).unwrap();
        store.enqueue_usage(&usage).unwrap();
        store.enqueue_audit(&audit).unwrap();
        store.enqueue_audit(&audit).unwrap();

        let usage_rows = store.list_unsent_usage(10).unwrap();
        assert_eq!(usage_rows.len(), 1);
        assert_eq!(usage_rows[0].id, usage.id);
        assert_eq!(usage_rows[0].api_key_id, usage.api_key_id);
        assert_eq!(usage_rows[0].kind, UsageKind::VmRuntime);
        assert_eq!(usage_rows[0].seconds, Some(12.5));

        let audit_rows = store.list_unsent_audit(10).unwrap();
        assert_eq!(audit_rows.len(), 1);
        assert_eq!(audit_rows[0].id, audit.id);
        assert_eq!(audit_rows[0].vm_id, Some(vm_id));
        assert_eq!(audit_rows[0].action, "create");
        assert_eq!(audit_rows[0].detail, audit.detail);

        store.mark_usage_sent(&[usage.id]).unwrap();
        store.mark_audit_sent(&[audit.id]).unwrap();
        assert!(store.list_unsent_usage(10).unwrap().is_empty());
        assert!(store.list_unsent_audit(10).unwrap().is_empty());
    }

    #[test]
    fn local_outbox_serves_usage_and_audit_without_a_fleet() {
        let store = Store::open(":memory:").unwrap();
        let now = Timestamp::now();
        let vm_id = Uuid::new_v4();
        let usage = |key: &str, kind, seconds, duration_ms, at| UsageEvent {
            id: Uuid::new_v4(),
            api_key_id: key.into(),
            owner_key: "owner".into(),
            host_id: "host".into(),
            vm_id,
            kind,
            seconds,
            duration_ms,
            window_start: at,
            window_end: at,
            created_at: at,
            memory_mib: None,
            vcpus: None,
        };
        let old = now - time::SignedDuration::days(40);
        store
            .enqueue_usage(&usage("a", UsageKind::VmRuntime, Some(10.0), None, now))
            .unwrap();
        store
            .enqueue_usage(&usage("a", UsageKind::VmRuntime, Some(2.5), None, now))
            .unwrap();
        store
            .enqueue_usage(&usage("a", UsageKind::Exec, None, Some(7), now))
            .unwrap();
        store
            .enqueue_usage(&usage("b", UsageKind::Exec, None, Some(3), now))
            .unwrap();
        store
            .enqueue_usage(&usage("a", UsageKind::VmRuntime, Some(99.0), None, old))
            .unwrap();

        let from = now - time::SignedDuration::days(30);
        let to = now + time::SignedDuration::seconds(1);
        let by_key = |key| UsageFilter {
            api_key_id: key,
            ..UsageFilter::default()
        };
        let all = store.local_usage_summary(by_key(None), from, to).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].api_key_id, "a");
        assert_eq!(all[0].vm_runtime_seconds, 12.5);
        assert_eq!((all[0].exec_count, all[0].exec_duration_ms), (1, 7));
        assert_eq!((all[1].vm_runtime_seconds, all[1].exec_count), (0.0, 1));
        let only_b = store
            .local_usage_summary(by_key(Some("b")), from, to)
            .unwrap();
        assert_eq!(only_b.len(), 1);
        assert_eq!(only_b[0].api_key_id, "b");
        assert!(all.iter().all(|row| row.vm_id.is_none()));
        // Per VM: another VM of key a is its own row; a VM filter keeps one.
        let other_vm = Uuid::new_v4();
        store
            .enqueue_usage(&UsageEvent {
                vm_id: other_vm,
                ..usage("a", UsageKind::VmRuntime, Some(4.0), None, now)
            })
            .unwrap();
        let per_vm = store
            .local_usage_summary(
                UsageFilter {
                    api_key_id: Some("a"),
                    per_vm: true,
                    ..UsageFilter::default()
                },
                from,
                to,
            )
            .unwrap();
        let mut seen = per_vm
            .iter()
            .map(|row| (row.vm_id.unwrap(), row.vm_runtime_seconds))
            .collect::<Vec<_>>();
        seen.sort_by_key(|(vm, _)| *vm);
        let mut wanted = vec![(vm_id, 12.5), (other_vm, 4.0)];
        wanted.sort_by_key(|(vm, _)| *vm);
        assert_eq!(seen, wanted);
        let one = store
            .local_usage_summary(
                UsageFilter {
                    vm_id: Some(other_vm),
                    per_vm: true,
                    ..UsageFilter::default()
                },
                from,
                to,
            )
            .unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(
            (one[0].vm_id, one[0].vm_runtime_seconds),
            (Some(other_vm), 4.0)
        );
        // Usage belongs to the key that caused it: runtime to the key that
        // made the VM, a command to the key that ran it. One VM that two keys
        // used has a row for each, and together they are the VM's usage.
        let mut split = store
            .local_usage_summary(
                UsageFilter {
                    vm_id: Some(vm_id),
                    per_vm: true,
                    ..UsageFilter::default()
                },
                from,
                to,
            )
            .unwrap()
            .into_iter()
            .map(|row| (row.api_key_id, row.vm_runtime_seconds, row.exec_count))
            .collect::<Vec<_>>();
        split.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(split, [("a".to_owned(), 12.5, 1), ("b".to_owned(), 0.0, 1)]);
        assert_eq!(
            store
                .local_usage_summary(by_key(Some("a")), from, to)
                .unwrap()[0]
                .vm_runtime_seconds,
            16.5
        );
        // A shaped window counts toward vCPU and memory time; an unshaped one
        // is reported apart.
        let shaped_vm = Uuid::new_v4();
        store
            .enqueue_usage(&UsageEvent {
                vm_id: shaped_vm,
                memory_mib: Some(2048),
                vcpus: Some(2),
                ..usage("c", UsageKind::VmRuntime, Some(10.0), None, now)
            })
            .unwrap();
        store
            .enqueue_usage(&UsageEvent {
                vm_id: shaped_vm,
                window_end: now + time::SignedDuration::milliseconds(1),
                ..usage("c", UsageKind::VmRuntime, Some(5.0), None, now)
            })
            .unwrap();
        let shaped = store
            .local_usage_summary(by_key(Some("c")), from, to)
            .unwrap();
        assert_eq!(
            (
                shaped[0].vm_runtime_seconds,
                shaped[0].vcpu_seconds,
                shaped[0].memory_mib_seconds,
                shaped[0].unshaped_runtime_seconds
            ),
            (15.0, 20.0, 20480.0, 5.0)
        );

        let audit = |key: &str, vm: Option<Uuid>, action: &str, at| AuditEvent {
            id: Uuid::new_v4(),
            api_key_id: key.into(),
            owner_key: "owner".into(),
            host_id: "host".into(),
            vm_id: vm,
            action: action.into(),
            outcome: "ok".into(),
            detail: None,
            created_at: at,
        };
        store
            .enqueue_audit(&audit("a", Some(vm_id), "create", old))
            .unwrap();
        store
            .enqueue_audit(&audit("a", Some(vm_id), "exec", now))
            .unwrap();
        store.enqueue_audit(&audit("b", None, "ssh", now)).unwrap();
        let newest = store.list_local_audit(Some("a"), None, 10).unwrap();
        assert_eq!(
            newest.iter().map(|e| e.action.as_str()).collect::<Vec<_>>(),
            ["exec", "create"]
        );
        assert_eq!(
            store.list_local_audit(None, Some(vm_id), 1).unwrap()[0].action,
            "exec"
        );

        store
            .prune_local_outbox(now - time::SignedDuration::days(30))
            .unwrap();
        assert_eq!(store.list_local_audit(None, None, 10).unwrap().len(), 2);
        let wide = store
            .local_usage_summary(by_key(Some("a")), old - time::SignedDuration::days(1), to)
            .unwrap();
        assert_eq!(wide[0].vm_runtime_seconds, 16.5);
    }

    #[test]
    fn billing_activation_is_durable_and_does_not_reset_on_live_updates() {
        let store = Store::open(":memory:").unwrap();
        let mut vm = test_vm(Uuid::new_v4(), "owner");
        vm.created_at = Timestamp::now() - time::SignedDuration::days(7);
        store.insert_vm(&vm).unwrap();
        assert_eq!(store.get_billing_watermark(vm.id).unwrap(), None);
        vm.status = VmStatus::Running;
        vm.revision += 1;
        store.insert_vm(&vm).unwrap();
        assert_eq!(
            store.get_billing_watermark(vm.id).unwrap(),
            Some(vm.updated_at)
        );
        let advanced = vm.updated_at + time::SignedDuration::seconds(5);
        store.set_billing_watermark(vm.id, advanced).unwrap();
        vm.status = VmStatus::Paused;
        vm.revision += 1;
        store.insert_vm(&vm).unwrap();
        store.insert_vm(&vm).unwrap();
        assert_eq!(store.get_billing_watermark(vm.id).unwrap(), Some(advanced));
        vm.status = VmStatus::Hibernated;
        vm.revision += 1;
        store.insert_vm(&vm).unwrap();
        assert_eq!(store.get_billing_watermark(vm.id).unwrap(), None);
        // A new node has no local runtime history. Importing the durable
        // Hibernated record must wait for a successful Running publication.
        let destination = Store::open(":memory:").unwrap();
        vm.host_id = "host-b".into();
        destination.insert_vm(&vm).unwrap();
        assert_eq!(destination.get_billing_watermark(vm.id).unwrap(), None);
        vm.status = VmStatus::Running;
        vm.revision += 1;
        vm.updated_at = advanced + time::SignedDuration::hours(1);
        destination.insert_vm(&vm).unwrap();
        assert_eq!(
            destination.get_billing_watermark(vm.id).unwrap(),
            Some(vm.updated_at)
        );
    }

    #[test]
    fn final_billing_reads_existing_sqlite_timestamp_text() {
        let store = Store::open(":memory:").unwrap();
        let mut vm = test_vm(Uuid::new_v4(), "owner");
        vm.api_key_id = Some("key".into());
        vm.status = VmStatus::Running;
        store.insert_vm(&vm).unwrap();

        // Literal rows in the format written by releases before the time migration.
        let id = vm.id.to_string();
        store.conn.execute(
            "UPDATE billing_watermark SET last_billed_at = '2026-01-01T23:59:59.100+00:00' WHERE vm_id = ?1", [&id],
        ).unwrap();
        store.conn.execute(
            "INSERT INTO billing_runtime_end (vm_id, ended_at) VALUES (?1, '2026-01-02T00:00:09.225+00:00')", [&id],
        ).unwrap();
        vm.status = VmStatus::Stopped;
        vm.revision += 1;
        vm.updated_at = "2026-01-02T12:00:00Z".parse().unwrap();
        store.update_vm(&vm).unwrap();

        let events = store.list_unsent_usage(10).unwrap();
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(
            serde_json::to_value(event.window_start).unwrap(),
            "2026-01-01T23:59:59.100Z"
        );
        assert_eq!(
            serde_json::to_value(event.window_end).unwrap(),
            "2026-01-02T00:00:09.225Z"
        );
        assert_eq!(event.seconds, Some(10.125));
        assert_eq!(store.get_billing_watermark(vm.id).unwrap(), None);
    }

    #[test]
    fn inactive_transition_and_delete_finalize_frozen_usage_atomically() {
        for delete in [false, true] {
            let store = Store::open(":memory:").unwrap();
            let mut vm = test_vm(Uuid::new_v4(), "owner");
            vm.api_key_id = Some("key".into());
            vm.status = VmStatus::Running;
            vm.updated_at = Timestamp::now() - time::SignedDuration::hours(2);
            let start = vm.updated_at;
            let end = start + time::SignedDuration::seconds(10);
            store.insert_vm(&vm).unwrap();
            store.freeze_billing_end(vm.id, end).unwrap();
            store.conn.execute_batch("CREATE TRIGGER reject_final_usage BEFORE INSERT ON usage_outbox BEGIN SELECT RAISE(ABORT, 'injected failure'); END;").unwrap();
            let close = || {
                if delete {
                    store.delete_vm(vm.id)
                } else {
                    let mut hibernated = vm.clone();
                    hibernated.status = VmStatus::Hibernated;
                    hibernated.revision += 1;
                    hibernated.updated_at = Timestamp::now();
                    store.update_vm(&hibernated)
                }
            };
            assert!(close().is_err());
            assert_eq!(store.get_vm(vm.id).unwrap().status, VmStatus::Running);
            assert_eq!(store.get_billing_watermark(vm.id).unwrap(), Some(start));
            assert_eq!(store.get_billing_end(vm.id).unwrap(), Some(end));
            store
                .conn
                .execute_batch("DROP TRIGGER reject_final_usage")
                .unwrap();
            close().unwrap();
            let events = store.list_unsent_usage(10).unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].window_start, start);
            assert_eq!(events[0].window_end, end);
            assert_eq!(events[0].seconds, Some(10.0));
            assert_eq!(store.get_billing_watermark(vm.id).unwrap(), None);
            if !delete {
                let mut errored = vm.clone();
                errored.status = VmStatus::Error;
                errored.revision += 2;
                errored.updated_at = Timestamp::now();
                store.update_vm(&errored).unwrap();
                assert_eq!(store.list_unsent_usage(10).unwrap().len(), 1);
            }
        }
    }

    #[test]
    fn billing_event_and_watermark_rollback_together() {
        let store = Store::open(":memory:").unwrap();
        let id = Uuid::new_v4();
        let start = Timestamp::now() - time::SignedDuration::seconds(5);
        let end = Timestamp::now();
        store.set_billing_watermark(id, start).unwrap();
        let event = UsageEvent {
            id: Uuid::new_v4(),
            api_key_id: "key".into(),
            owner_key: "owner".into(),
            host_id: "host-a".into(),
            vm_id: id,
            kind: UsageKind::VmRuntime,
            seconds: Some(5.0),
            duration_ms: None,
            window_start: start,
            window_end: end,
            created_at: end,
            memory_mib: None,
            vcpus: None,
        };
        assert_eq!(store.freeze_billing_end(id, end).unwrap(), Some(end));
        store.conn.execute_batch("CREATE TRIGGER reject_billing_close BEFORE DELETE ON billing_watermark BEGIN SELECT RAISE(ABORT, 'injected failure'); END;").unwrap();
        assert!(store.commit_runtime_usage(&event, true).is_err());
        assert!(store.list_unsent_usage(100).unwrap().is_empty());
        assert_eq!(store.get_billing_watermark(id).unwrap(), Some(start));
        // Advancing retry time cannot bill the stopped gap, even though the
        // final outbox transaction rolled back and its watermark remains open.
        let retried_end = store
            .freeze_billing_end(id, end + time::SignedDuration::hours(8))
            .unwrap()
            .unwrap();
        assert_eq!(retried_end, end);
        store
            .conn
            .execute_batch("DROP TRIGGER reject_billing_close")
            .unwrap();
        store.commit_runtime_usage(&event, true).unwrap();
        let events = store.list_unsent_usage(100).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].window_end, end);
        assert_eq!(store.get_billing_watermark(id).unwrap(), None);
        assert_eq!(store.get_billing_end(id).unwrap(), None);
    }

    #[test]
    fn restart_preserves_guest_stop_before_and_after_final_usage_commit() {
        for settled in [false, true] {
            let path = std::env::temp_dir().join(format!("tarit-cutoff-{}.sqlite", Uuid::new_v4()));
            let id = Uuid::new_v4();
            let mut vm = test_vm(id, "owner");
            let start = Timestamp::now() - time::SignedDuration::seconds(30);
            let end = start + time::SignedDuration::seconds(5);
            vm.status = VmStatus::Running;
            vm.api_key_id = Some("key".into());
            vm.updated_at = start;
            let store = Store::open(&path).unwrap();
            store.insert_vm(&vm).unwrap();
            store.freeze_billing_end(id, end).unwrap();
            if settled {
                let event = UsageEvent {
                    id: Uuid::new_v4(),
                    api_key_id: "key".into(),
                    owner_key: "owner".into(),
                    host_id: vm.host_id.clone(),
                    vm_id: id,
                    kind: UsageKind::VmRuntime,
                    seconds: Some(5.0),
                    duration_ms: None,
                    window_start: start,
                    window_end: end,
                    created_at: end,
                    memory_mib: None,
                    vcpus: None,
                };
                store.commit_runtime_usage(&event, true).unwrap();
            }
            drop(store);
            let store = Store::open(&path).unwrap();
            assert_eq!(store.get_billing_end(id).unwrap(), Some(end));
            assert_eq!(
                store.get_billing_watermark(id).unwrap(),
                (!settled).then_some(start)
            );
            vm.status = VmStatus::Stopped;
            vm.updated_at = Timestamp::now();
            vm.revision += 1;
            store.update_vm(&vm).unwrap();
            let events = store.list_unsent_usage(10).unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!((events[0].window_start, events[0].window_end), (start, end));
            assert_eq!(store.get_billing_end(id).unwrap(), None);
            drop(store);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn billing_restart_preserves_live_progress_and_fences_unknown_history() {
        let path = std::env::temp_dir().join(format!("tarit-billing-{}.sqlite", Uuid::new_v4()));
        let id = Uuid::new_v4();
        let store = Store::open(&path).unwrap();
        let mut vm = test_vm(id, "owner");
        vm.status = VmStatus::Running;
        vm.created_at = Timestamp::now() - time::SignedDuration::days(30);
        store.insert_vm(&vm).unwrap();
        let billed = Timestamp::now() - time::SignedDuration::seconds(2);
        store.set_billing_watermark(id, billed).unwrap();
        drop(store);
        let store = Store::open(&path).unwrap();
        assert_eq!(store.get_billing_watermark(id).unwrap(), Some(billed));
        store.clear_billing_watermark(id).unwrap();
        drop(store);
        let observation = Timestamp::now();
        let store = Store::open(&path).unwrap();
        assert!(store.get_billing_watermark(id).unwrap().unwrap() >= observation);
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn billing_watermark_round_trips_and_clears() {
        let store = Store::open(":memory:").unwrap();
        let vm_id = Uuid::new_v4();
        let ts = Timestamp::now();

        assert_eq!(store.get_billing_watermark(vm_id).unwrap(), None);
        store.set_billing_watermark(vm_id, ts).unwrap();
        assert_eq!(store.get_billing_watermark(vm_id).unwrap(), Some(ts));
        store.clear_billing_watermark(vm_id).unwrap();
        assert_eq!(store.get_billing_watermark(vm_id).unwrap(), None);
    }

    #[test]
    fn vm_api_key_id_round_trips() {
        let store = Store::open(":memory:").unwrap();
        let now = Timestamp::now();
        let vm = VmRecord {
            id: Uuid::new_v4(),
            host_id: "host-a".into(),
            owner_key: Some("owner-a".into()),
            api_key_id: Some("api-key-a".into()),
            status: VmStatus::Running,
            revision: 1,
            startup_path: Some(VmStartupPath::Cold),
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "vmlinux".into(),
            rootfs_path: Some("rootfs.ext4".into()),
            rootfs_read_only: true,
            cmdline: "console=ttyS0".into(),
            runtime_layout: Some(VmRuntimeLayout {
                overlay_path: Some("/run/tarit/overlays/vm.cow".into()),
                jail_path: Some("/srv/tarit/jails/tarit-vm".into()),
                artifact_paths: vec![
                    "/run/tarit/overlays/vm.cow".into(),
                    "/srv/tarit/jails/tarit-vm".into(),
                ],
            }),
            socket_path: Some("vm.sock".into()),
            pid: Some(42),
            created_at: now,
            updated_at: now,
        };

        store.insert_vm(&vm).unwrap();
        assert_eq!(
            store.get_vm(vm.id).unwrap().api_key_id,
            Some("api-key-a".into())
        );
        assert!(store.get_vm(vm.id).unwrap().rootfs_read_only);
        assert_eq!(
            store.get_vm(vm.id).unwrap().runtime_layout,
            vm.runtime_layout
        );

        let mut updated = vm.clone();
        updated.api_key_id = Some("api-key-b".into());
        updated.revision += 1;
        updated.updated_at += time::SignedDuration::milliseconds(1);
        store.update_vm(&updated).unwrap();
        assert_eq!(
            store.list_vms().unwrap()[0].api_key_id,
            Some("api-key-b".into())
        );

        let mut conflicting_retry = updated.clone();
        conflicting_retry.cmdline = "different".into();
        assert!(matches!(
            store.update_vm(&conflicting_retry),
            Err(StoreError::Conflict(_))
        ));

        let mut stale = vm.clone();
        stale.status = VmStatus::Paused;
        store.update_vm(&stale).unwrap();
        assert_eq!(store.get_vm(vm.id).unwrap(), updated);
    }

    #[test]
    fn legacy_snapshot_null_rootfs_mode_is_backfilled_read_only() {
        let path = std::env::current_dir().unwrap().join(format!(
            "target/store-legacy-snapshot-{}.db",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let created_at = Timestamp::now();
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE snapshots (
                   path TEXT PRIMARY KEY NOT NULL,
                   overlay_path TEXT,
                   host_id TEXT NOT NULL,
                   owner_key TEXT,
                   api_key_id TEXT,
                   vm_id TEXT NOT NULL,
                   memory_mib INTEGER,
                   vcpus INTEGER,
                   kernel_path TEXT,
                   rootfs_path TEXT,
                   rootfs_read_only INTEGER,
                   cmdline TEXT,
                   size_bytes INTEGER,
                   created_at TEXT NOT NULL
                 );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO snapshots (
                   path, host_id, vm_id, memory_mib, vcpus, kernel_path, rootfs_path,
                   rootfs_read_only, cmdline, created_at, size_bytes
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,NULL,?8,?9,4096)",
                params![
                    "legacy.ram",
                    "host-a",
                    Uuid::new_v4().to_string(),
                    256u64,
                    1u8,
                    "kernel",
                    "rootfs",
                    "console=ttyS0",
                    created_at.to_rfc3339(),
                ],
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        let snapshot = store.get_snapshot("legacy.ram").unwrap().unwrap();
        assert_eq!(snapshot.rootfs_read_only, Some(true));
        // Taken before the space on disk was measured: not known, not zero.
        assert_eq!(snapshot.size_bytes, Some(4096));
        assert_eq!(snapshot.allocated_bytes, None);
        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
    }

    #[test]
    fn host_boot_session_round_trips_and_is_replaced_by_new_heartbeat() {
        let store = Store::open(":memory:").unwrap();
        let first_session = Uuid::new_v4();
        let mut host = HostRecord {
            host_id: "node-a".into(),
            boot_session_id: Some(first_session),
            peer_certificate_sha256: Some("certificate-a".into()),
            rpc_addr: Some("https://node-a.internal:8443".into()),
            sandbox_count: 1,
            free_vcpus: 7,
            free_memory_mib: 4096,
            healthy: true,
            last_heartbeat: Timestamp::now(),
            serves_sandbox_routes: false,
        };
        store.upsert_host(&host).unwrap();
        assert_eq!(
            store.list_hosts().unwrap()[0].boot_session_id,
            Some(first_session)
        );
        assert_eq!(
            store.list_hosts().unwrap()[0]
                .peer_certificate_sha256
                .as_deref(),
            Some("certificate-a")
        );

        let replacement = Uuid::new_v4();
        host.boot_session_id = Some(replacement);
        host.peer_certificate_sha256 = Some("certificate-b".into());
        store.upsert_host(&host).unwrap();
        let hosts = store.list_hosts().unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].boot_session_id, Some(replacement));
        assert_eq!(
            hosts[0].peer_certificate_sha256.as_deref(),
            Some("certificate-b")
        );
    }

    #[test]
    fn terminal_guest_cleanup_retires_policy_before_uuid_reuse() {
        let store = Store::open(":memory:").unwrap();
        let id = Uuid::new_v4();
        let mut vm = test_vm(id, "first");
        vm.status = VmStatus::Running;
        store.insert_vm(&vm).unwrap();
        store
            .update_egress_policy("first", id, 1, &[], false, Timestamp::now())
            .unwrap();
        vm.status = VmStatus::Stopped;
        vm.revision += 1;
        store.update_vm(&vm).unwrap();
        assert!(store.get_egress_policy("first", id).unwrap().is_none());
        store.delete_vm(id).unwrap();
        store.insert_vm(&test_vm(id, "second")).unwrap();
        store
            .update_egress_policy("second", id, 1, &[], false, Timestamp::now())
            .unwrap();
    }

    #[test]
    fn snapshot_lineage_follows_each_vm_and_closes_over_deleted_nodes() {
        let store = Store::open(":memory:").unwrap();
        let now = Timestamp::now();
        let (vm, fork) = (Uuid::new_v4(), Uuid::new_v4());
        let [a, b, c, d] = [(); 4].map(|_| Uuid::new_v4());
        let record = |vm, snapshot, name| {
            store
                .record_snapshot_lineage("tenant-a", vm, snapshot, name, now)
                .unwrap()
        };
        // Each snapshot of a VM hangs under the one before it.
        assert_eq!(record(vm, a, Some("clean")), None);
        assert_eq!(record(vm, b, None), Some(a));
        assert_eq!(store.get_snapshot_head("tenant-a", vm).unwrap(), Some(b));
        // Another tenant sees neither the head nor the tree.
        assert_eq!(store.get_snapshot_head("tenant-b", vm).unwrap(), None);
        assert!(store
            .list_snapshot_lineage(Some("tenant-b"))
            .unwrap()
            .is_empty());
        assert!(matches!(
            store.set_snapshot_head("tenant-b", vm, Some(a), now),
            Err(StoreError::Conflict(_))
        ));

        // After a rollback to `a`, the next snapshot branches from `a`; a VM
        // restored from `b` continues from `b`.
        store
            .set_snapshot_head("tenant-a", vm, Some(a), now)
            .unwrap();
        assert_eq!(record(vm, c, None), Some(a));
        store
            .set_snapshot_head("tenant-a", fork, Some(b), now)
            .unwrap();
        assert_eq!(record(fork, d, None), Some(b));

        // Deleting `b` moves its child and any VM resting on it up to `a`.
        store
            .set_snapshot_head("tenant-a", fork, Some(b), now)
            .unwrap();
        store.delete_snapshot_lineage(b).unwrap();
        assert_eq!(store.get_snapshot_head("tenant-a", fork).unwrap(), Some(a));
        let tree = store.list_snapshot_lineage(Some("tenant-a")).unwrap();
        let parent = |id| {
            tree.iter()
                .find(|node| node.snapshot_id == id)
                .unwrap()
                .parent_snapshot_id
        };
        assert_eq!(tree.len(), 3);
        assert_eq!(parent(d), Some(a));
        assert_eq!(parent(c), Some(a));
        assert_eq!(
            tree.iter().find(|node| node.snapshot_id == a).unwrap().name,
            Some("clean".into())
        );

        // Deleting a root leaves its children as roots and drops heads on it.
        store
            .set_snapshot_head("tenant-a", fork, Some(a), now)
            .unwrap();
        store.delete_snapshot_lineage(a).unwrap();
        assert_eq!(store.get_snapshot_head("tenant-a", fork).unwrap(), None);
        let tree = store.list_snapshot_lineage(None).unwrap();
        assert!(tree.iter().all(|node| node.parent_snapshot_id.is_none()));
        store.set_snapshot_head("tenant-a", vm, None, now).unwrap();
        assert_eq!(store.get_snapshot_head("tenant-a", vm).unwrap(), None);
    }

    #[test]
    fn idle_timeout_is_tenant_scoped_and_clearable() {
        let store = Store::open(":memory:").unwrap();
        let vm = Uuid::new_v4();
        let now = Timestamp::now();
        assert_eq!(store.get_idle_timeout("tenant-a", vm).unwrap(), None);
        store
            .set_idle_timeout("tenant-a", vm, Some(300), now)
            .unwrap();
        store
            .set_idle_timeout("tenant-a", vm, Some(60), now)
            .unwrap();
        assert_eq!(store.get_idle_timeout("tenant-a", vm).unwrap(), Some(60));
        // Another tenant can neither read, replace nor clear it.
        assert_eq!(store.get_idle_timeout("tenant-b", vm).unwrap(), None);
        assert!(matches!(
            store.set_idle_timeout("tenant-b", vm, Some(5), now),
            Err(StoreError::Conflict(_))
        ));
        store.set_idle_timeout("tenant-b", vm, None, now).unwrap();
        assert_eq!(
            store.list_idle_timeouts().unwrap(),
            vec![(vm, "tenant-a".to_string(), 60)]
        );
        assert!(matches!(
            store.set_idle_timeout("tenant-a", vm, Some(0), now),
            Err(StoreError::Conflict(_))
        ));
        store.set_idle_timeout("tenant-a", vm, None, now).unwrap();
        assert!(store.list_idle_timeouts().unwrap().is_empty());
    }

    #[test]
    fn secrets_are_tenant_scoped_and_versioned_and_seal_with_their_version() {
        let store = Store::open(":memory:").unwrap();
        let spec = SecretSpec {
            hosts: vec!["api.example.com".into()],
            header: "authorization".into(),
            format: "Bearer {value}".into(),
        };
        let sealed = |version: u64| SealedValue {
            nonce: vec![version as u8; 12],
            ciphertext: vec![1, 2, 3],
        };
        let first = store
            .put_secret("tenant-a", "llm", &spec, Timestamp::now(), |version| {
                Ok(sealed(version))
            })
            .unwrap();
        assert_eq!(first.version, 1);
        let mut seen = 0;
        let second = store
            .put_secret("tenant-a", "llm", &spec, Timestamp::now(), |version| {
                seen = version;
                Ok(sealed(version))
            })
            .unwrap();
        assert_eq!((second.version, seen), (2, 2));
        assert_eq!(second.created_at, first.created_at);
        let read = store.get_secret("tenant-a", "llm").unwrap().unwrap();
        assert_eq!(read.version, 2);
        assert_eq!(read.sealed, sealed(2));
        assert_eq!(read.spec, spec);
        assert!(store.get_secret("tenant-b", "llm").unwrap().is_none());
        assert!(store.list_secrets("tenant-b").unwrap().is_empty());
        assert_eq!(store.list_secrets("tenant-a").unwrap().len(), 1);
        // A failed seal stores nothing.
        assert!(store
            .put_secret("tenant-a", "other", &spec, Timestamp::now(), |_| Err(
                "no".into()
            ))
            .is_err());
        assert!(store.get_secret("tenant-a", "other").unwrap().is_none());
        assert!(matches!(
            store.delete_secret("tenant-b", "llm"),
            Err(StoreError::NotFound)
        ));
        store.delete_secret("tenant-a", "llm").unwrap();
        assert!(store.get_secret("tenant-a", "llm").unwrap().is_none());
    }

    #[test]
    fn vm_credentials_belong_to_one_tenant_and_go_with_the_vm() {
        let store = Store::open(":memory:").unwrap();
        let mut record = test_vm(Uuid::new_v4(), "tenant-a");
        store.insert_vm(&record).unwrap();
        let vm = record.id;
        let born = record.created_at;
        let now = Timestamp::now();
        assert!(store.get_vm_credentials("tenant-a", vm).unwrap().is_empty());
        store
            .set_vm_credentials("tenant-a", vm, born, &["llm".into(), "git".into()], now)
            .unwrap();
        assert_eq!(
            store.get_vm_credentials("tenant-a", vm).unwrap(),
            ["llm", "git"]
        );
        assert!(store.get_vm_credentials("tenant-b", vm).unwrap().is_empty());
        assert!(matches!(
            store.set_vm_credentials("tenant-b", vm, born, &["x".into()], now),
            Err(StoreError::NotFound)
        ));
        // Another incarnation with the same id is not this one.
        let earlier = born - time::SignedDuration::days(1);
        assert!(matches!(
            store.set_vm_credentials("tenant-a", vm, earlier, &["x".into()], now),
            Err(StoreError::NotFound)
        ));
        assert_eq!(store.list_vm_credentials().unwrap().len(), 1);
        store
            .set_vm_credentials("tenant-a", vm, born, &[], now)
            .unwrap();
        assert!(store.list_vm_credentials().unwrap().is_empty());
        // A write that lost a race with the stop leaves nothing behind.
        record.status = VmStatus::Stopped;
        record.revision += 1;
        store.update_vm(&record).unwrap();
        assert!(matches!(
            store.set_vm_credentials("tenant-a", vm, born, &["llm".into()], now),
            Err(StoreError::NotFound)
        ));
        assert!(store.list_vm_credentials().unwrap().is_empty());
    }

    /// A binding change commits only over the bindings it started from: a
    /// change that lost a race to another writer writes nothing.
    #[test]
    fn replacing_vm_credentials_compares_with_what_the_change_started_from() {
        let store = Store::open(":memory:").unwrap();
        let record = test_vm(Uuid::new_v4(), "tenant-a");
        store.insert_vm(&record).unwrap();
        let (vm, born, now) = (record.id, record.created_at, Timestamp::now());
        let llm = ["llm".to_string()];
        let git = ["git".to_string()];
        // From nothing to llm.
        assert!(store
            .replace_vm_credentials("tenant-a", vm, born, &[], &llm, now)
            .unwrap());
        // Another writer moved it to git meanwhile: a change from llm loses.
        store
            .set_vm_credentials("tenant-a", vm, born, &git, now)
            .unwrap();
        assert!(!store
            .replace_vm_credentials("tenant-a", vm, born, &llm, &[], now)
            .unwrap());
        assert_eq!(store.get_vm_credentials("tenant-a", vm).unwrap(), git);
        // An unbinding that started from git applies.
        assert!(store
            .replace_vm_credentials("tenant-a", vm, born, &git, &[], now)
            .unwrap());
        assert!(store.get_vm_credentials("tenant-a", vm).unwrap().is_empty());
        // Incarnation and tenant checks still apply after the comparison.
        let earlier = born - time::SignedDuration::days(1);
        assert!(matches!(
            store.replace_vm_credentials("tenant-a", vm, earlier, &[], &llm, now),
            Err(StoreError::NotFound)
        ));
    }

    #[test]
    fn a_vm_never_has_two_secrets_for_one_host() {
        let store = Store::open(":memory:").unwrap();
        let record = test_vm(Uuid::new_v4(), "tenant-a");
        store.insert_vm(&record).unwrap();
        let now = Timestamp::now();
        let put = |name: &str, hosts: &[&str]| {
            store.put_secret(
                "tenant-a",
                name,
                &SecretSpec {
                    hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
                    header: "authorization".into(),
                    format: "Bearer {value}".into(),
                },
                now,
                |_| {
                    Ok(SealedValue {
                        nonce: vec![0; 12],
                        ciphertext: vec![1],
                    })
                },
            )
        };
        put("llm", &["api.example.com"]).unwrap();
        put("git", &["git.example.com"]).unwrap();
        put("other", &["api.example.com"]).unwrap();
        // Binding two secrets for one host is refused.
        assert!(matches!(
            store.set_vm_credentials(
                "tenant-a",
                record.id,
                record.created_at,
                &["llm".into(), "other".into()],
                now
            ),
            Err(StoreError::Conflict(_))
        ));
        store
            .set_vm_credentials(
                "tenant-a",
                record.id,
                record.created_at,
                &["llm".into(), "git".into()],
                now,
            )
            .unwrap();
        // So is changing a bound secret to take another bound secret's host.
        assert!(matches!(
            put("git", &["git.example.com", "api.example.com"]),
            Err(StoreError::Conflict(_))
        ));
        assert_eq!(
            store
                .get_secret("tenant-a", "git")
                .unwrap()
                .unwrap()
                .spec
                .hosts,
            ["git.example.com"]
        );
        // A secret no VM binds with it may take the host.
        put("other", &["api.example.com", "x.example.com"]).unwrap();
    }

    #[test]
    fn the_first_egress_ca_written_is_the_one_kept() {
        let store = Store::open(":memory:").unwrap();
        assert!(store.get_egress_ca().unwrap().is_none());
        let key = |byte| SealedValue {
            nonce: vec![byte; 12],
            ciphertext: vec![byte; 40],
        };
        let first = store
            .insert_egress_ca("PEM-A", &key(1), Timestamp::now())
            .unwrap();
        let second = store
            .insert_egress_ca("PEM-B", &key(2), Timestamp::now())
            .unwrap();
        assert_eq!(first, ("PEM-A".to_owned(), key(1)));
        assert_eq!(second, first);
    }

    #[test]
    fn a_damaged_egress_policy_reads_as_deny_all_and_can_be_replaced() {
        let rules = vec!["1.1.1.1".to_string()];
        for (column, value, revision) in [
            ("allowlist_json", "'not json'", 2),
            ("allowlist_json", "'{}'", 2),
            ("allowlist_json", "x'ff'", 2),
            ("allow_existing", "'maybe'", 2),
            ("updated_at", "'never'", 2),
            ("revision", "'two'", UNREADABLE_EGRESS_REVISION),
        ] {
            let store = Store::open(":memory:").unwrap();
            let [damaged, intact] = [Uuid::new_v4(), Uuid::new_v4()];
            for id in [damaged, intact] {
                store
                    .update_egress_policy("tenant-a", id, 1, &rules, true, Timestamp::now())
                    .unwrap();
            }
            store
                .conn
                .execute(
                    &format!("UPDATE vm_egress_policies SET {column} = {value} WHERE vm_id = ?1"),
                    params![damaged.to_string()],
                )
                .unwrap();
            let (read, damage) = store
                .read_egress_policy("tenant-a", damaged)
                .unwrap()
                .unwrap();
            assert!(damage.is_some(), "{column}");
            assert!(read.allowlist.is_empty() && !read.allow_existing);
            assert_eq!(read.revision, revision, "{column}");
            // One damaged row does not hide the others, even if it does not
            // say whose it is.
            store
                .conn
                .execute(
                    "INSERT INTO vm_egress_policies
                     SELECT ?1, x'ff', revision, allowlist_json, allow_existing, created_at,
                            updated_at
                     FROM vm_egress_policies WHERE vm_id = ?2",
                    params![Uuid::new_v4().to_string(), intact.to_string()],
                )
                .unwrap();
            assert_eq!(store.list_egress_policies().unwrap().len(), 2);
            let (_, damage) = store
                .read_egress_policy("tenant-a", intact)
                .unwrap()
                .unwrap();
            assert_eq!(damage, None);

            // Replaced like any other, by its owner and at its revision.
            for (owner, expected) in [("tenant-a", revision + 1), ("tenant-b", revision)] {
                assert!(store
                    .update_egress_policy(owner, damaged, expected, &rules, true, Timestamp::now())
                    .is_err());
            }
            let set = store
                .update_egress_policy(
                    "tenant-a",
                    damaged,
                    revision,
                    &rules,
                    true,
                    Timestamp::now(),
                )
                .unwrap();
            assert_eq!(set.revision, revision + 1);
            assert_eq!(
                store.read_egress_policy("tenant-a", damaged).unwrap(),
                Some((set, None))
            );
        }
    }

    #[test]
    fn egress_policy_is_tenant_scoped_revisioned_and_deletable() {
        let store = Store::open(":memory:").unwrap();
        let vm_id = Uuid::new_v4();
        let now = Timestamp::now();
        assert_eq!(store.get_egress_policy("tenant-a", vm_id).unwrap(), None);

        let first = store
            .update_egress_policy(
                "tenant-a",
                vm_id,
                1,
                &["1.1.1.1:443/tcp".into()],
                false,
                now,
            )
            .unwrap();
        assert_eq!(first.revision, 2);
        assert_eq!(first.allowlist, vec!["1.1.1.1:443/tcp"]);
        assert!(matches!(
            store.update_egress_policy("tenant-a", vm_id, 1, &[], false, Timestamp::now()),
            Err(StoreError::Conflict(_))
        ));
        assert_eq!(store.get_egress_policy("tenant-b", vm_id).unwrap(), None);
        assert!(matches!(
            store.update_egress_policy("tenant-b", vm_id, 1, &[], false, Timestamp::now()),
            Err(StoreError::NotFound)
        ));

        let second = store
            .update_egress_policy(
                "tenant-a",
                vm_id,
                first.revision,
                &["10.0.0.0/8".into()],
                true,
                Timestamp::now(),
            )
            .unwrap();
        assert_eq!(second.revision, 3);
        assert!(second.allow_existing);
        store.delete_egress_policy("tenant-a", vm_id).unwrap();
        assert_eq!(store.get_egress_policy("tenant-a", vm_id).unwrap(), None);
        let recovered = EgressPolicyRecord {
            vm_id,
            owner_key: "tenant-a".into(),
            revision: 7,
            allowlist: vec!["203.0.113.9/32:443/tcp".into()],
            allow_existing: false,
            created_at: now,
            updated_at: Timestamp::now(),
        };
        store.upsert_recovered_egress_policy(&recovered).unwrap();
        assert_eq!(
            store.get_egress_policy("tenant-a", vm_id).unwrap(),
            Some(recovered.clone())
        );
        assert!(matches!(
            store.upsert_recovered_egress_policy(&EgressPolicyRecord {
                owner_key: "tenant-b".into(),
                ..recovered
            }),
            Err(StoreError::Conflict(_))
        ));
    }
}
