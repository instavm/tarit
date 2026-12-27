//! Global control-plane store backed by PostgreSQL.
//!
//! Uses `tokio-postgres` + `deadpool-postgres` (both MIT OR Apache-2.0).

use deadpool_postgres::{
    Config as PoolConfig, Manager, ManagerConfig, Pool, RecyclingMethod, Runtime,
};
use rustls::{ClientConfig, RootCertStore};
use std::collections::HashSet;
use std::time::Duration;
use tarit_store::{HostRecord, SnapshotRecord, VolumeTransition};
use tarit_types::Timestamp;
use tarit_types::{
    ArtifactKind, ArtifactRecord, ArtifactReplicaRecord, ArtifactReplicaStatus,
    ArtifactReplicationState, ArtifactStatus, AuditEvent, BranchRecord, EgressPolicyRecord,
    ExecutionRecord, ExecutionStatus, ForkOperationRecord, ForkOperationStatus, ShareRecord,
    ShareVisibility, UsageEvent, UsageFilter, UsageSummary, VmRecord, VmStartupPath, VmStatus,
    VmVolumeAttachmentRecord, VolumeAttachmentMode, VolumeCapabilities, VolumeRecord, VolumeStatus,
    VolumeStorageClass,
};
use tokio_postgres_rustls::MakeRustlsConnect;
use uuid::Uuid;

/// Common fleet heartbeat window. `now` must come from the registry database
/// when evaluating a PostgreSQL host row. Keep the existing five-second future
/// guard for legacy rows and database clock adjustments; writers use DB time.
pub fn host_heartbeat_is_fresh(last_heartbeat: Timestamp, now: Timestamp) -> bool {
    let age = now - last_heartbeat;
    age >= -time::SignedDuration::seconds(5) && age < time::SignedDuration::seconds(15)
}

fn row_to_host(row: &tokio_postgres::Row) -> HostRecord {
    HostRecord {
        host_id: row.get(0),
        boot_session_id: row.get(1),
        peer_certificate_sha256: row.get(2),
        rpc_addr: row.get(3),
        sandbox_count: row.get::<_, i64>(4) as usize,
        free_vcpus: row.get::<_, i64>(5) as u64,
        free_memory_mib: row.get::<_, i64>(6) as u64,
        healthy: row.get(7),
        last_heartbeat: row.get(8),
        serves_sandbox_routes: row.get(10),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FleetError {
    #[error("postgres: {0}")]
    Postgres(#[from] tokio_postgres::Error),
    #[error("pool: {0}")]
    Pool(#[from] deadpool_postgres::PoolError),
    #[error("config: {0}")]
    Config(String),
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    /// An artifact cannot be deleted while something holds a reference on it.
    #[error("conflict: artifact has {0} references")]
    ArtifactReferenced(u64),
    #[error("conflict: {0}")]
    ShareCollision(String),
    #[error("conflict: share target VM changed or is not running")]
    ShareTargetChanged,
    #[error("tenant {owner_key} VM quota exceeded (max {max_vms})")]
    QuotaExceeded { owner_key: String, max_vms: usize },
    #[error("invalid fleet share row: {0}")]
    InvalidShareRow(String),
}

/// What [`PostgresFleet::release_own_vm_artifact_ref`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmArtifactRefRelease {
    /// The VM's binding was released, or it had none.
    Released,
    /// The binding belongs to another incarnation of the id; it is untouched.
    OtherIncarnation,
}

/// Tries of the startup schema migration when PostgreSQL picks it as a
/// deadlock victim.
const SCHEMA_MIGRATION_ATTEMPTS: u64 = 5;

/// One node as `taritd node ls` and `taritd node drain` see it.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct NodeState {
    pub host_id: String,
    /// Healthy with a heartbeat in the last 15 seconds.
    pub live: bool,
    pub heartbeat_age_secs: f64,
    pub schedulable: bool,
    pub cordon_reason: Option<String>,
    /// VMs creating, running, paused or suspended on the node.
    pub active_vms: u64,
    pub hibernated_vms: u64,
}

/// How long a caller waits for a pooled connection, and how long opening or
/// checking one may take. Without these a pool whose database is gone waits
/// forever and every request that needs the fleet store hangs with it.
const POOL_TIMEOUT: Duration = Duration::from_secs(5);
/// Defaults for connections whose URL does not set its own. A database host
/// that stops answering is detected by keepalives on an idle connection and
/// by the TCP user timeout on a connection with a query in flight, instead of
/// after the kernel's retransmission limit (about 15 minutes on Linux).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_USER_TIMEOUT: Duration = Duration::from_secs(10);
const KEEPALIVES_IDLE: Duration = Duration::from_secs(10);
const KEEPALIVES_INTERVAL: Duration = Duration::from_secs(2);
const KEEPALIVES_RETRIES: u32 = 3;
/// Server-side limits for connections whose URL sets no `options`. Socket
/// timeouts do not fire while the server acknowledges traffic, so a statement
/// stuck behind a lock or a wedged backend is cancelled by the server instead
/// of holding a pooled connection. The schema migration lifts both (see
/// `PostgresFleet::migrate`).
const SESSION_OPTIONS: &str = "-c statement_timeout=5000 -c lock_timeout=5000";

impl FleetError {
    /// The fleet store could not be reached or stopped answering, as opposed
    /// to rejecting the request. Callers report this as a temporary outage.
    pub fn is_unavailable(&self) -> bool {
        match self {
            Self::Pool(deadpool_postgres::PoolError::Backend(error)) | Self::Postgres(error) => {
                postgres_error_is_unavailable(error)
            }
            Self::Pool(
                deadpool_postgres::PoolError::Timeout(_) | deadpool_postgres::PoolError::Closed,
            ) => true,
            _ => false,
        }
    }
}

fn postgres_error_is_unavailable(error: &tokio_postgres::Error) -> bool {
    if error.is_closed() {
        return true;
    }
    if let Some(code) = error.code() {
        return postgres_error_is_unavailable_code(code);
    }
    // Connect failures, timeouts and broken sockets carry an I/O error.
    std::error::Error::source(error).is_some_and(|source| source.is::<std::io::Error>())
}

fn postgres_error_is_unavailable_code(code: &tokio_postgres::error::SqlState) -> bool {
    use tokio_postgres::error::SqlState;
    // Class 08 is connection exceptions; the next four mean the server is
    // shutting down, restarting or full. QUERY_CANCELED and LOCK_NOT_AVAILABLE
    // are what `statement_timeout` and `lock_timeout` raise: the store did not
    // answer in time.
    code.code().starts_with("08")
        || [
            SqlState::ADMIN_SHUTDOWN,
            SqlState::CRASH_SHUTDOWN,
            SqlState::CANNOT_CONNECT_NOW,
            SqlState::TOO_MANY_CONNECTIONS,
            SqlState::QUERY_CANCELED,
            SqlState::LOCK_NOT_AVAILABLE,
        ]
        .contains(code)
}

/// Parse `database_url` and fill in the connection timeouts and server-side
/// statement limits it leaves unset.
fn fleet_pg_config(database_url: &str) -> Result<tokio_postgres::Config, FleetError> {
    let mut cfg = PoolConfig::new();
    // Supply the idle default first. The PostgreSQL parser applies later
    // parameters in order, even if the operator chose its built-in 7200s.
    let idle = KEEPALIVES_IDLE.as_secs();
    cfg.url = Some(
        if database_url.starts_with("postgres://") || database_url.starts_with("postgresql://") {
            let (url, options) = database_url.split_once('?').unwrap_or((database_url, ""));
            format!("{url}?keepalives_idle={idle}&{options}")
        } else {
            format!("keepalives_idle={idle} {database_url}")
        },
    );
    let mut pg = cfg
        .get_pg_config()
        .map_err(|e| FleetError::Config(e.to_string()))?;
    if pg.get_connect_timeout().is_none() {
        pg.connect_timeout(CONNECT_TIMEOUT);
    }
    if pg.get_tcp_user_timeout().is_none() {
        pg.tcp_user_timeout(TCP_USER_TIMEOUT);
    }
    if pg.get_keepalives_interval().is_none() {
        pg.keepalives_interval(KEEPALIVES_INTERVAL);
    }
    if pg.get_keepalives_retries().is_none() {
        pg.keepalives_retries(KEEPALIVES_RETRIES);
    }
    if pg.get_options().is_none() {
        pg.options(SESSION_OPTIONS);
    }
    Ok(pg)
}

/// A caller that gives up on a query (a request deadline) drops its future,
/// but the query stays queued on the connection. Checking the connection with
/// an empty query before reuse waits for that answer, and the pool's recycle
/// timeout discards a connection whose server is silent instead of handing it
/// to the next caller.
fn fleet_manager_config() -> ManagerConfig {
    ManagerConfig {
        recycling_method: RecyclingMethod::Verified,
    }
}

fn fleet_pool(database_url: &str) -> Result<Pool, FleetError> {
    let manager = Manager::from_config(
        fleet_pg_config(database_url)?,
        make_rustls_connector()?,
        fleet_manager_config(),
    );
    Pool::builder(manager)
        .runtime(Runtime::Tokio1)
        .wait_timeout(Some(POOL_TIMEOUT))
        .create_timeout(Some(POOL_TIMEOUT))
        .recycle_timeout(Some(POOL_TIMEOUT))
        .build()
        .map_err(|e| FleetError::Config(e.to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotLocation {
    pub snapshot_id: Uuid,
    pub host_id: String,
    pub owner_key: String,
    pub snapshot_path: String,
}

/// Durable control-plane binding used to recover the same logical hibernated
/// VM on a surviving host. Physical paths remain in the replica table and are
/// never stored here or exposed publicly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetHibernationRecord {
    pub vm_id: Uuid,
    pub owner_key: String,
    pub artifact_id: Uuid,
    pub egress_policy: EgressPolicyRecord,
    /// The VM's idle timeout, so the node that wakes it keeps hibernating it
    /// when idle. Absent on rows written before idle timeouts existed.
    pub idle_timeout_secs: Option<u64>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

pub struct PostgresFleet {
    pool: Pool,
    min_artifact_replicas: u64,
    min_artifact_failure_domains: u64,
}

#[derive(Debug, Clone)]
pub struct FleetExecutionRecord {
    pub record: ExecutionRecord,
    pub owner_key: String,
    pub api_key_id: String,
    pub host_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkOperationClaimOutcome {
    New,
    Resumed,
    InProgress,
    Committed,
}

impl PostgresFleet {
    pub async fn connect(database_url: &str) -> Result<Self, FleetError> {
        let production = std::env::var("TARIT_PRODUCTION").ok().is_some_and(|value| {
            matches!(
                value.to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        });
        let default_minimum = if production { 2 } else { 1 };
        let min_replicas = env_positive_u64("TARIT_ARTIFACT_MIN_REPLICAS", default_minimum)?;
        let min_failure_domains =
            env_positive_u64("TARIT_ARTIFACT_MIN_FAILURE_DOMAINS", default_minimum)?;
        Self::connect_with_replication_policy(database_url, min_replicas, min_failure_domains).await
    }

    /// A handle whose pool connects on first use and whose schema is never
    /// migrated, so a URL nothing listens on yields a store that is down.
    /// Only for tests of how callers handle an unreachable store.
    #[cfg(any(test, feature = "test-util"))]
    pub fn unmigrated(database_url: &str) -> Result<Self, FleetError> {
        Ok(Self {
            pool: fleet_pool(database_url)?,
            min_artifact_replicas: 1,
            min_artifact_failure_domains: 1,
        })
    }

    /// The heartbeat of a v0.2.0 worker: its literal statement, which names
    /// only the columns that release knew. For mixed-version tests.
    #[cfg(any(test, feature = "test-util"))]
    pub async fn upsert_host_as_v0_2_0(&self, host: &HostRecord) -> Result<(), FleetError> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO fleet_hosts (host_id, boot_session_id, peer_certificate_sha256, rpc_addr, sandbox_count, free_vcpus, free_memory_mib, healthy, last_heartbeat, required_hook_session)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,statement_timestamp(),$9)
                 ON CONFLICT (host_id) DO UPDATE SET
                   boot_session_id = EXCLUDED.boot_session_id,
                   required_hook_session = EXCLUDED.required_hook_session,
                   peer_certificate_sha256 = EXCLUDED.peer_certificate_sha256,
                   rpc_addr = EXCLUDED.rpc_addr,
                   sandbox_count = EXCLUDED.sandbox_count,
                   free_vcpus = EXCLUDED.free_vcpus,
                   free_memory_mib = EXCLUDED.free_memory_mib,
                   healthy = EXCLUDED.healthy,
                   last_heartbeat = EXCLUDED.last_heartbeat",
                &[
                    &host.host_id,
                    &host.boot_session_id,
                    &host.peer_certificate_sha256,
                    &host.rpc_addr,
                    &(host.sandbox_count as i64),
                    &(host.free_vcpus as i64),
                    &(host.free_memory_mib as i64),
                    &host.healthy,
                    &None::<Uuid>,
                ],
            )
            .await?;
        Ok(())
    }

    /// Hold an exclusive lock on `table` until the returned sender fires or
    /// is dropped, so a test can stop a request at the first statement that
    /// reads the table. Returns once the lock is held. Only for tests.
    #[cfg(any(test, feature = "test-util"))]
    pub async fn lock_table_for_test(
        &self,
        table: &str,
    ) -> Result<tokio::sync::oneshot::Sender<()>, FleetError> {
        let mut client = self.pool.get().await?;
        let sql = format!("LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE");
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let (held, acquired) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let tx = match client.transaction().await {
                Ok(tx) => tx,
                Err(error) => return drop(held.send(Err(error))),
            };
            if let Err(error) = tx.batch_execute(&sql).await {
                return drop(held.send(Err(error)));
            }
            let _ = held.send(Ok(()));
            let _ = released.await;
            let _ = tx.rollback().await;
        });
        acquired
            .await
            .map_err(|_| FleetError::Config("table lock task ended".into()))??;
        Ok(release)
    }

    /// How many sessions wait for a lock on `table`. Only for tests.
    #[cfg(any(test, feature = "test-util"))]
    pub async fn table_lock_waiters_for_test(&self, table: &str) -> Result<i64, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT COUNT(*) FROM pg_locks WHERE NOT granted AND relation = $1::text::regclass",
                &[&table],
            )
            .await?;
        Ok(row.get(0))
    }

    /// Unexpired VM quota reservations a tenant holds. Only for tests.
    #[cfg(any(test, feature = "test-util"))]
    pub async fn count_vm_reservations_for_test(&self, owner_key: &str) -> Result<i64, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT COUNT(*) FROM tenant_vm_reservations
                 WHERE owner_key = $1 AND expires_at > NOW()",
                &[&owner_key],
            )
            .await?;
        Ok(row.get(0))
    }

    pub async fn connect_with_replication_policy(
        database_url: &str,
        min_artifact_replicas: u64,
        min_artifact_failure_domains: u64,
    ) -> Result<Self, FleetError> {
        if min_artifact_replicas == 0
            || min_artifact_failure_domains == 0
            || min_artifact_failure_domains > min_artifact_replicas
        {
            return Err(FleetError::Config(
                "artifact replication minima must be positive and failure domains cannot exceed replicas"
                    .into(),
            ));
        }
        let pool = fleet_pool(database_url)?;
        // Nodes that start together contend here: the advisory lock below
        // orders the migrations, but a node that has finished migrating already
        // writes rows while the next one's ALTER TABLE ... IF NOT EXISTS waits
        // for an exclusive table lock. PostgreSQL resolves that cycle by aborting
        // one transaction, which is safe to run again from the start.
        let mut attempt: u64 = 1;
        loop {
            match Self::migrate(&pool, min_artifact_replicas, min_artifact_failure_domains).await {
                Err(FleetError::Postgres(error))
                    if attempt < SCHEMA_MIGRATION_ATTEMPTS
                        && error.code()
                            == Some(&tokio_postgres::error::SqlState::T_R_DEADLOCK_DETECTED) =>
                {
                    tracing::warn!(attempt, "fleet schema migration deadlocked; retrying");
                    tokio::time::sleep(std::time::Duration::from_millis(100 * attempt)).await;
                    attempt += 1;
                }
                result => break result?,
            }
        }
        Ok(Self {
            pool,
            min_artifact_replicas,
            min_artifact_failure_domains,
        })
    }

    async fn migrate(
        pool: &Pool,
        min_artifact_replicas: u64,
        min_artifact_failure_domains: u64,
    ) -> Result<(), FleetError> {
        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        // The pool's connections carry short statement and lock timeouts for
        // request traffic. The migration waits on the advisory lock for other
        // nodes' migrations and takes table locks that live traffic may hold,
        // so it lifts both for this transaction only; SET LOCAL ends with it
        // and the pooled connection goes back with its own limits.
        tx.batch_execute("SET LOCAL statement_timeout = 0; SET LOCAL lock_timeout = 0")
            .await?;
        // Every node may start concurrently. The transaction-scoped advisory
        // lock serializes schema migration without leaving a session lock behind
        // when startup fails.
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended('tarit-fleet-schema', 0))",
            &[],
        )
        .await?;
        tx.batch_execute(FLEET_SCHEMA).await?;
        tx.batch_execute(
            "ALTER TABLE fleet_vms ADD COLUMN IF NOT EXISTS owner_key TEXT;
             ALTER TABLE fleet_vms ADD COLUMN IF NOT EXISTS api_key_id TEXT;
             ALTER TABLE fleet_executions ADD COLUMN IF NOT EXISTS vm_created_at TIMESTAMPTZ;
             ALTER TABLE fleet_vms ADD COLUMN IF NOT EXISTS revision BIGINT NOT NULL DEFAULT 1;
             ALTER TABLE fleet_vms ADD COLUMN IF NOT EXISTS startup_path TEXT;
             ALTER TABLE fleet_vms ADD COLUMN IF NOT EXISTS rootfs_read_only BOOLEAN NOT NULL DEFAULT FALSE;
             ALTER TABLE fleet_vms ADD COLUMN IF NOT EXISTS generation BIGINT NOT NULL DEFAULT 1;
             ALTER TABLE fleet_vm_fork_operations ADD COLUMN IF NOT EXISTS target_boot_session_id UUID;
             ALTER TABLE usage_events ADD COLUMN IF NOT EXISTS memory_mib BIGINT;
             ALTER TABLE usage_events ADD COLUMN IF NOT EXISTS vcpus INTEGER;
             -- A volume being copied is 'copying'; databases made before that
             -- state existed refuse it.
             ALTER TABLE fleet_volumes ADD COLUMN IF NOT EXISTS copy_host_id TEXT;
             ALTER TABLE fleet_volumes ADD COLUMN IF NOT EXISTS init_fingerprint TEXT;
             ALTER TABLE fleet_volumes ADD COLUMN IF NOT EXISTS backing_key UUID;
             ALTER TABLE fleet_vm_volume_attachments ADD COLUMN IF NOT EXISTS backing_key UUID;
             ALTER TABLE fleet_volumes DROP CONSTRAINT IF EXISTS fleet_volumes_status_check;
             ALTER TABLE fleet_volumes ADD CONSTRAINT fleet_volumes_status_check
               CHECK (status IN ('creating','available','copying','deleting','error'));
             CREATE INDEX IF NOT EXISTS fleet_vms_owner_status ON fleet_vms (owner_key, status);
             CREATE TABLE IF NOT EXISTS fleet_schema_migrations (
               version BIGINT PRIMARY KEY,
               applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
             );
             INSERT INTO fleet_schema_migrations (version) VALUES (1)
               ON CONFLICT (version) DO NOTHING;",
        )
        .await?;
        tx.execute(
            "WITH health AS (
               SELECT artifact.artifact_id, artifact.owner_key, artifact.status,
                      COUNT(replica.artifact_id) FILTER (
                        WHERE replica.status = 'available'
                          AND replica.verified_at IS NOT NULL
                          AND host.healthy = TRUE
                          AND host.last_heartbeat > statement_timestamp() - INTERVAL '15 seconds'
                          AND host.last_heartbeat <= statement_timestamp() + INTERVAL '5 seconds'
                      ) AS available,
                      COUNT(DISTINCT replica.failure_domain) FILTER (
                        WHERE replica.status = 'available'
                          AND replica.verified_at IS NOT NULL
                          AND host.healthy = TRUE
                          AND host.last_heartbeat > statement_timestamp() - INTERVAL '15 seconds'
                          AND host.last_heartbeat <= statement_timestamp() + INTERVAL '5 seconds'
                      ) AS failure_domains
                 FROM fleet_artifacts artifact
                 LEFT JOIN fleet_artifact_replicas replica
                   ON replica.artifact_id = artifact.artifact_id
                  AND replica.owner_key = artifact.owner_key
                 LEFT JOIN fleet_hosts host ON host.host_id = replica.host_id
                GROUP BY artifact.artifact_id, artifact.owner_key, artifact.status
             )
             UPDATE fleet_artifacts artifact
                SET replication_state = CASE
                  WHEN health.status <> 'available' OR health.available = 0 THEN 'pending'
                  WHEN health.available >= $1 AND health.failure_domains >= $2 THEN 'ready'
                  ELSE 'degraded'
                END
               FROM health
              WHERE artifact.artifact_id = health.artifact_id
                AND artifact.owner_key = health.owner_key",
            &[
                &u64_to_sql_i64(min_artifact_replicas)?,
                &u64_to_sql_i64(min_artifact_failure_domains)?,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn upsert_host(&self, host: &HostRecord) -> Result<(), FleetError> {
        self.upsert_host_with_repair_policy(host, false).await
    }

    pub async fn upsert_host_with_repair_policy(
        &self,
        host: &HostRecord,
        require_post_fork_hook: bool,
    ) -> Result<(), FleetError> {
        let hook_session = host.boot_session_id.filter(|_| require_post_fork_hook);
        // Bound to the session like the hook: a v0.2.0 heartbeat replaces
        // boot_session_id but leaves this column as the last process left it.
        let routes_session = host.boot_session_id.filter(|_| host.serves_sandbox_routes);
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO fleet_hosts (host_id, boot_session_id, peer_certificate_sha256, rpc_addr, sandbox_count, free_vcpus, free_memory_mib, healthy, last_heartbeat, required_hook_session, sandbox_routes_session)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,statement_timestamp(),$9,$10)
                 ON CONFLICT (host_id) DO UPDATE SET
                   boot_session_id = EXCLUDED.boot_session_id,
                   required_hook_session = EXCLUDED.required_hook_session,
                   sandbox_routes_session = EXCLUDED.sandbox_routes_session,
                   peer_certificate_sha256 = EXCLUDED.peer_certificate_sha256,
                   rpc_addr = EXCLUDED.rpc_addr,
                   sandbox_count = EXCLUDED.sandbox_count,
                   free_vcpus = EXCLUDED.free_vcpus,
                   free_memory_mib = EXCLUDED.free_memory_mib,
                   healthy = EXCLUDED.healthy,
                   last_heartbeat = EXCLUDED.last_heartbeat",
                &[
                    &host.host_id,
                    &host.boot_session_id,
                    &host.peer_certificate_sha256,
                    &host.rpc_addr,
                    &(host.sandbox_count as i64),
                    &(host.free_vcpus as i64),
                    &(host.free_memory_mib as i64),
                    &host.healthy,
                    &hook_session,
                    &routes_session,
                ],
            )
            .await?;
        Ok(())
    }

    /// An older writer can replace boot_session_id without clearing new columns.
    /// Only accept an advertisement made by the exact process the RPC is signed for.
    pub async fn peer_requires_post_fork_hook(
        &self,
        host_id: &str,
        session: Uuid,
    ) -> Result<bool, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM fleet_hosts WHERE host_id = $1
                AND boot_session_id = $2 AND required_hook_session = $2)",
                &[&host_id, &session],
            )
            .await?;
        Ok(row.get(0))
    }

    pub async fn list_hosts(&self) -> Result<Vec<HostRecord>, FleetError> {
        self.list_hosts_with_clock().await.map(|(_, hosts)| hosts)
    }

    /// Observe membership and its freshness clock in the same database query.
    pub async fn list_hosts_with_clock(&self) -> Result<(Timestamp, Vec<HostRecord>), FleetError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT host_id, boot_session_id, peer_certificate_sha256, rpc_addr,
                    sandbox_count, free_vcpus, free_memory_mib, healthy, last_heartbeat,
                    statement_timestamp(), COALESCE(sandbox_routes_session = boot_session_id, FALSE)
               FROM (SELECT 1) clock LEFT JOIN fleet_hosts ON TRUE ORDER BY host_id",
                &[],
            )
            .await?;
        // The left join returns the clock even when the registry is empty.
        let now = rows[0].get(9);
        let hosts = rows
            .iter()
            .filter(|row| row.get::<_, Option<String>>(0).is_some())
            .map(row_to_host)
            .collect();
        Ok((now, hosts))
    }

    /// Atomically claim a VM id or update the same resource incarnation.
    ///
    /// `(host_id, created_at)` is the fencing identity already carried by every
    /// `VmRecord`; `generation` is advanced for each accepted transition. A
    /// different host or a reused UUID with a different creation timestamp can
    /// never steal the row. Older lifecycle writes also cannot regress state.
    pub async fn upsert_vm(&self, vm: &VmRecord) -> Result<u64, FleetError> {
        // PostgreSQL TIMESTAMPTZ and the postgres wire protocol preserve
        // microseconds, while API timestamps can carry nanoseconds. Compare retries
        // against the same representation that PostgreSQL persists so an
        // identical retry cannot become a false same-revision conflict.
        let vm = normalize_vm_timestamps_for_postgres(vm);
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let row = tx
            .query_opt(
                "INSERT INTO fleet_vms (
                   id, host_id, owner_key, api_key_id, status, revision, startup_path, memory_mib, vcpus,
                   kernel_path, rootfs_path, rootfs_read_only, cmdline, created_at, updated_at,
                   generation
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,1)
                 ON CONFLICT (id) DO UPDATE SET
                   owner_key = EXCLUDED.owner_key,
                   api_key_id = EXCLUDED.api_key_id,
                   status = EXCLUDED.status,
                   revision = EXCLUDED.revision,
                   startup_path = EXCLUDED.startup_path,
                   memory_mib = EXCLUDED.memory_mib,
                   vcpus = EXCLUDED.vcpus,
                   kernel_path = EXCLUDED.kernel_path,
                   rootfs_path = EXCLUDED.rootfs_path,
                   rootfs_read_only = EXCLUDED.rootfs_read_only,
                   cmdline = EXCLUDED.cmdline,
                   updated_at = EXCLUDED.updated_at,
                   generation = fleet_vms.generation + 1
                 WHERE fleet_vms.host_id = EXCLUDED.host_id
                   AND fleet_vms.created_at = EXCLUDED.created_at
                   AND fleet_vms.revision < EXCLUDED.revision
                 RETURNING generation",
                &[
                    &vm.id,
                    &vm.host_id,
                    &vm.owner_key,
                    &vm.api_key_id,
                    &vm.status.as_str(),
                    &i64::try_from(vm.revision)
                        .map_err(|_| FleetError::Config("VM revision exceeds PostgreSQL BIGINT".into()))?,
                    &vm.startup_path.map(VmStartupPath::as_str),
                    &(vm.memory_mib as i64),
                    &(vm.vcpus as i16),
                    &vm.kernel_path,
                    &vm.rootfs_path,
                    &vm.rootfs_read_only,
                    &vm.cmdline,
                    &vm.created_at,
                    &vm.updated_at,
                ],
            )
            .await?;
        let row = match row {
            Some(row) => row,
            None => {
                let existing = tx
                    .query_opt(
                        "SELECT id, host_id, owner_key, api_key_id, status, revision, startup_path,
                                memory_mib, vcpus, kernel_path, rootfs_path, rootfs_read_only,
                                cmdline, created_at, updated_at, generation
                           FROM fleet_vms WHERE id = $1",
                        &[&vm.id],
                    )
                    .await?
                    .ok_or(FleetError::NotFound)?;
                let existing_vm = row_to_vm(&existing)?;
                if existing_vm.host_id != vm.host_id || existing_vm.created_at != vm.created_at {
                    return Err(FleetError::Conflict(format!(
                        "VM {} is owned by another resource incarnation",
                        vm.id
                    )));
                }
                let mut expected = vm.clone();
                expected.runtime_layout = None;
                expected.socket_path = None;
                expected.pid = None;
                if existing_vm.revision == vm.revision && existing_vm != expected {
                    return Err(FleetError::Conflict(format!(
                        "VM {} has two different records at revision {}",
                        vm.id, vm.revision
                    )));
                }
                tx.commit().await?;
                return u64::try_from(existing.get::<_, i64>(15))
                    .map_err(|_| FleetError::Config("negative VM generation".into()));
            }
        };
        if let Some(owner_key) = vm.owner_key.as_deref() {
            tx.execute(
                "DELETE FROM tenant_vm_reservations WHERE id = $1 AND owner_key = $2",
                &[&vm.id, &owner_key],
            )
            .await?;
        }
        let generation = u64::try_from(row.get::<_, i64>(0))
            .map_err(|_| FleetError::Config("negative VM generation".into()))?;
        tx.commit().await?;
        Ok(generation)
    }

    pub async fn list_vms(&self, owner_key: Option<&str>) -> Result<Vec<VmRecord>, FleetError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, host_id, owner_key, api_key_id, status, revision, startup_path,
                        memory_mib, vcpus, kernel_path, rootfs_path, rootfs_read_only, cmdline,
                        created_at, updated_at
                   FROM fleet_vms
                 WHERE ($1::TEXT IS NULL OR owner_key = $1)
                   AND status <> 'stopped'
                  ORDER BY created_at DESC",
                &[&owner_key],
            )
            .await?;
        rows.iter().map(row_to_vm).collect()
    }

    /// Replace a VM's environment variables for the whole fleet. An empty
    /// map is kept as a row, so it overrides an older copy on some node.
    pub async fn set_vm_env(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        env: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), FleetError> {
        self.write_vm_env(owner_key, vm_id, env, true).await
    }

    /// Publish a node's variables for a VM the fleet has none for. Used once
    /// at startup for VMs given variables before they were kept in the fleet.
    pub async fn seed_vm_env(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        env: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), FleetError> {
        self.write_vm_env(owner_key, vm_id, env, false).await
    }

    async fn write_vm_env(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        env: &std::collections::BTreeMap<String, String>,
        replace: bool,
    ) -> Result<(), FleetError> {
        let client = self.pool.get().await?;
        let json = serde_json::to_string(env)
            .map_err(|error| FleetError::Config(format!("encode VM env: {error}")))?;
        // Only for a VM the fleet still has for this tenant: a write that
        // lost a race with deletion must not leave a row for a reused id.
        client
            .execute(
                "INSERT INTO fleet_vm_env (vm_id, owner_key, env_json, updated_at)
                 SELECT $1, $2, $3, now() WHERE EXISTS (
                   SELECT 1 FROM fleet_vms
                    WHERE id = $1 AND owner_key = $2 AND status <> 'stopped')
                 ON CONFLICT (vm_id) DO UPDATE SET env_json = EXCLUDED.env_json,
                                                   updated_at = now()
                 WHERE $4 AND fleet_vm_env.owner_key = EXCLUDED.owner_key",
                &[&vm_id, &owner_key, &json, &replace],
            )
            .await?;
        let Some(row) = client
            .query_opt(
                "SELECT owner_key FROM fleet_vm_env WHERE vm_id = $1",
                &[&vm_id],
            )
            .await?
        else {
            return Err(FleetError::NotFound);
        };
        if row.get::<_, String>(0) != owner_key {
            return Err(FleetError::Conflict(
                "VM environment belongs to another tenant".into(),
            ));
        }
        Ok(())
    }

    /// A VM's environment variables as the fleet has them, or `None` when the
    /// fleet has no record of them.
    pub async fn get_vm_env(
        &self,
        owner_key: &str,
        vm_id: Uuid,
    ) -> Result<Option<std::collections::BTreeMap<String, String>>, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT env_json FROM fleet_vm_env WHERE vm_id = $1 AND owner_key = $2",
                &[&vm_id, &owner_key],
            )
            .await?;
        row.map(|row| {
            serde_json::from_str(&row.get::<_, String>(0))
                .map_err(|error| FleetError::Config(format!("decode VM env: {error}")))
        })
        .transpose()
    }

    /// Replace a VM's labels for the whole fleet, and return the ones it has
    /// now, as read back. An empty map is kept as a row, so it overrides an
    /// older copy on some node.
    pub async fn set_vm_labels(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        labels: &std::collections::BTreeMap<String, String>,
    ) -> Result<std::collections::BTreeMap<String, String>, FleetError> {
        let stored = self.write_vm_labels(owner_key, vm_id, labels, true).await?;
        serde_json::from_str(&stored)
            .map_err(|error| FleetError::Config(format!("decode VM labels: {error}")))
    }

    /// Publish a node's labels for a VM the fleet has none for. Used once at
    /// startup for VMs labelled before labels were kept in the fleet.
    pub async fn seed_vm_labels(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        labels: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), FleetError> {
        self.write_vm_labels(owner_key, vm_id, labels, false)
            .await?;
        Ok(())
    }

    /// Returns the row's labels as stored, not decoded.
    async fn write_vm_labels(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        labels: &std::collections::BTreeMap<String, String>,
        replace: bool,
    ) -> Result<String, FleetError> {
        let client = self.pool.get().await?;
        let json = serde_json::to_string(labels)
            .map_err(|error| FleetError::Config(format!("encode VM labels: {error}")))?;
        client
            .execute(
                "INSERT INTO fleet_vm_labels (vm_id, owner_key, labels_json, updated_at)
                 VALUES ($1, $2, $3, now())
                 ON CONFLICT (vm_id) DO UPDATE SET labels_json = EXCLUDED.labels_json,
                                                   updated_at = now()
                 WHERE $4 AND fleet_vm_labels.owner_key = EXCLUDED.owner_key",
                &[&vm_id, &owner_key, &json, &replace],
            )
            .await?;
        let row = client
            .query_one(
                "SELECT owner_key, labels_json FROM fleet_vm_labels WHERE vm_id = $1",
                &[&vm_id],
            )
            .await?;
        if row.get::<_, String>(0) != owner_key {
            return Err(FleetError::Conflict(
                "VM labels belong to another tenant".into(),
            ));
        }
        Ok(row.get(1))
    }

    /// A VM's labels as the fleet has them, or `None` when the fleet has no
    /// record of them.
    pub async fn get_vm_labels(
        &self,
        owner_key: &str,
        vm_id: Uuid,
    ) -> Result<Option<std::collections::BTreeMap<String, String>>, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT labels_json FROM fleet_vm_labels WHERE vm_id = $1 AND owner_key = $2",
                &[&vm_id, &owner_key],
            )
            .await?;
        row.map(|row| {
            serde_json::from_str(&row.get::<_, String>(0))
                .map_err(|error| FleetError::Config(format!("decode VM labels: {error}")))
        })
        .transpose()
    }

    /// Labels of every labelled VM of one tenant, or of all tenants.
    pub async fn list_vm_labels(
        &self,
        owner_key: Option<&str>,
    ) -> Result<
        std::collections::HashMap<Uuid, std::collections::BTreeMap<String, String>>,
        FleetError,
    > {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT vm_id, labels_json FROM fleet_vm_labels
                  WHERE ($1::TEXT IS NULL OR owner_key = $1)",
                &[&owner_key],
            )
            .await?;
        rows.iter()
            .map(|row| {
                let labels = serde_json::from_str(&row.get::<_, String>(1))
                    .map_err(|error| FleetError::Config(format!("decode VM labels: {error}")))?;
                Ok((row.get::<_, Uuid>(0), labels))
            })
            .collect()
    }

    pub async fn get_vm(&self, id: Uuid) -> Result<VmRecord, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, host_id, owner_key, api_key_id, status, revision, startup_path,
                        memory_mib, vcpus, kernel_path, rootfs_path, rootfs_read_only, cmdline,
                        created_at, updated_at
                   FROM fleet_vms WHERE id = $1",
                &[&id],
            )
            .await?
            .ok_or(FleetError::NotFound)?;
        row_to_vm(&row)
    }

    /// Move ownership of a hibernated VM only after its prior owner has become
    /// stale. The target's current boot session is checked in the same locked
    /// transaction, fencing both a recovered old process and a restarted
    /// claimant. Running, paused, and suspended VMs can never enter this path.
    pub async fn claim_hibernated_vm(
        &self,
        owner_key: &str,
        id: Uuid,
        target_host_id: &str,
        target_boot_session_id: Uuid,
    ) -> Result<VmRecord, FleetError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let row = tx
            .query_opt(
                "SELECT id, host_id, owner_key, api_key_id, status, revision, startup_path,
                        memory_mib, vcpus, kernel_path, rootfs_path, rootfs_read_only, cmdline,
                        created_at, updated_at
                   FROM fleet_vms WHERE id = $1 FOR UPDATE",
                &[&id],
            )
            .await?
            .ok_or(FleetError::NotFound)?;
        let mut vm = row_to_vm(&row)?;
        if vm.owner_key.as_deref() != Some(owner_key) {
            return Err(FleetError::NotFound);
        }
        if vm.status != VmStatus::Hibernated {
            return Err(FleetError::Conflict(format!("VM {id} is not hibernated")));
        }
        let target_is_current = tx
            .query_opt(
                "SELECT 1 FROM fleet_hosts
                  WHERE host_id = $1 AND boot_session_id = $2
                    AND healthy = TRUE
                    AND last_heartbeat > statement_timestamp() - INTERVAL '15 seconds'
                    AND last_heartbeat <= statement_timestamp() + INTERVAL '5 seconds'",
                &[&target_host_id, &target_boot_session_id],
            )
            .await?
            .is_some();
        if !target_is_current {
            return Err(FleetError::Conflict(
                "target host boot session is not healthy and current".into(),
            ));
        }
        if vm.host_id != target_host_id {
            let prior_still_live = tx
                .query_opt(
                    "SELECT 1 FROM fleet_hosts
                      WHERE host_id = $1 AND healthy = TRUE
                        AND last_heartbeat > statement_timestamp() - INTERVAL '15 seconds'
                        AND last_heartbeat <= statement_timestamp() + INTERVAL '5 seconds'",
                    &[&vm.host_id],
                )
                .await?
                .is_some();
            if prior_still_live {
                return Err(FleetError::Conflict(
                    "hibernated VM owner is still healthy".into(),
                ));
            }
            vm.host_id = target_host_id.to_string();
            vm.revision = vm
                .revision
                .checked_add(1)
                .ok_or_else(|| FleetError::Conflict("VM revision overflow".into()))?;
            vm.updated_at = Timestamp::now().to_microsecond_precision();
            let changed = tx
                .execute(
                    "UPDATE fleet_vms
                        SET host_id = $2, revision = $3, updated_at = $4,
                            generation = generation + 1
                      WHERE id = $1 AND status = 'hibernated'",
                    &[
                        &id,
                        &target_host_id,
                        &u64_to_sql_i64(vm.revision)?,
                        &vm.updated_at,
                    ],
                )
                .await?;
            if changed != 1 {
                return Err(FleetError::Conflict(
                    "hibernated VM ownership changed".into(),
                ));
            }
        }
        tx.commit().await?;
        Ok(vm)
    }

    /// Cordon (`schedulable = false`) or uncordon a registered node. A cordoned
    /// node keeps running and serving its VMs but receives no new placements.
    /// Cordoning without a reason keeps the reason already recorded, so a
    /// drain of a node cordoned for an upgrade still says why; uncordoning
    /// clears it.
    pub async fn set_host_schedulable(
        &self,
        host_id: &str,
        schedulable: bool,
        reason: Option<&str>,
    ) -> Result<(), FleetError> {
        let client = self.pool.get().await?;
        let changed = client
            .execute(
                "UPDATE fleet_hosts SET schedulable = $2, \
                 cordon_reason = CASE WHEN $2 THEN NULL ELSE COALESCE($3, cordon_reason) END \
                 WHERE host_id = $1",
                &[&host_id, &schedulable, &reason],
            )
            .await?;
        if changed == 0 {
            return Err(FleetError::NotFound);
        }
        Ok(())
    }

    /// Whether new VMs may be placed on `host_id`. A host without a row is
    /// schedulable: it registers before it serves.
    pub async fn host_is_schedulable(&self, host_id: &str) -> Result<bool, FleetError> {
        let client = self.pool.get().await?;
        Ok(client
            .query_opt(
                "SELECT schedulable FROM fleet_hosts WHERE host_id = $1",
                &[&host_id],
            )
            .await?
            .is_none_or(|row| row.get::<_, bool>(0)))
    }

    /// Hosts that must not receive new VMs.
    pub async fn unschedulable_hosts(&self) -> Result<HashSet<String>, FleetError> {
        let client = self.pool.get().await?;
        Ok(client
            .query("SELECT host_id FROM fleet_hosts WHERE NOT schedulable", &[])
            .await?
            .into_iter()
            .map(|row| row.get::<_, String>(0))
            .collect())
    }

    /// Every registered node with its scheduling state and VM counts, for
    /// operators draining or upgrading nodes.
    pub async fn list_node_states(&self) -> Result<Vec<NodeState>, FleetError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT h.host_id,
                        h.healthy
                          AND h.last_heartbeat > statement_timestamp() - INTERVAL '15 seconds'
                          AND h.last_heartbeat <= statement_timestamp() + INTERVAL '5 seconds',
                        EXTRACT(EPOCH FROM statement_timestamp() - h.last_heartbeat)::float8,
                        h.schedulable,
                        h.cordon_reason,
                        (SELECT COUNT(*) FROM fleet_vms v WHERE v.host_id = h.host_id
                           AND v.status IN ('creating', 'running', 'paused', 'suspended')),
                        (SELECT COUNT(*) FROM fleet_vms v WHERE v.host_id = h.host_id
                           AND v.status = 'hibernated')
                   FROM fleet_hosts h
                  ORDER BY h.host_id",
                &[],
            )
            .await?;
        Ok(rows
            .into_iter()
            .map(|row| NodeState {
                host_id: row.get(0),
                live: row.get(1),
                heartbeat_age_secs: row.get(2),
                schedulable: row.get(3),
                cordon_reason: row.get(4),
                active_vms: u64::try_from(row.get::<_, i64>(5)).unwrap_or(0),
                hibernated_vms: u64::try_from(row.get::<_, i64>(6)).unwrap_or(0),
            })
            .collect())
    }

    pub async fn count_active_vms_for_owner(&self, owner_key: &str) -> Result<usize, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT COUNT(*) FROM fleet_vms
                 WHERE owner_key = $1 AND status IN ('creating', 'running', 'paused', 'suspended')",
                &[&owner_key],
            )
            .await?;
        Ok(row.get::<_, i64>(0) as usize)
    }

    pub async fn get_vm_host(&self, id: Uuid) -> Result<Option<String>, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt("SELECT host_id FROM fleet_vms WHERE id = $1", &[&id])
            .await?;
        Ok(row.map(|r| r.get(0)))
    }

    /// Fetch a single host record (used to resolve an owner's peer RPC address).
    pub async fn get_host(&self, host_id: &str) -> Result<Option<HostRecord>, FleetError> {
        self.get_host_with_clock(host_id)
            .await
            .map(|row| row.map(|(_, host)| host))
    }

    pub async fn get_host_with_clock(
        &self,
        host_id: &str,
    ) -> Result<Option<(Timestamp, HostRecord)>, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT host_id, boot_session_id, peer_certificate_sha256, rpc_addr,
                    sandbox_count, free_vcpus, free_memory_mib, healthy, last_heartbeat,
                    statement_timestamp(), COALESCE(sandbox_routes_session = boot_session_id, FALSE)
               FROM fleet_hosts WHERE host_id = $1",
                &[&host_id],
            )
            .await?;
        Ok(row.map(|row| (row.get(9), row_to_host(&row))))
    }

    /// Publish the private locator for an opaque snapshot handle. This table is
    /// control-plane-only and must never be serialized through the public API.
    pub async fn upsert_snapshot(&self, snapshot: &SnapshotRecord) -> Result<(), FleetError> {
        let owner_key = snapshot
            .owner_key
            .as_deref()
            .ok_or_else(|| FleetError::Conflict("fleet snapshot requires a tenant owner".into()))?;
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        // A durable locator owns its artifact independently of running restores.
        // Serialize publication with automatic artifact GC when the artifact
        // already exists (initial publication creates the locator first).
        tx.query_opt(
            "SELECT artifact_id FROM fleet_artifacts
             WHERE artifact_id = $1 AND owner_key = $2 FOR UPDATE",
            &[&snapshot.snapshot_id, &owner_key],
        )
        .await?;
        let changed = tx
            .execute(
                "INSERT INTO fleet_snapshots (snapshot_id, host_id, owner_key, snapshot_path, created_at, retain_artifact)
                 VALUES ($1,$2,$3,$4,$5,$6)
                 ON CONFLICT (snapshot_id) DO UPDATE SET
                   host_id = EXCLUDED.host_id,
                   snapshot_path = EXCLUDED.snapshot_path,
                   created_at = EXCLUDED.created_at,
                   retain_artifact = EXCLUDED.retain_artifact
                 WHERE fleet_snapshots.owner_key = EXCLUDED.owner_key",
                &[
                    &snapshot.snapshot_id,
                    &snapshot.host_id,
                    &owner_key,
                    &snapshot.path,
                    &snapshot.created_at,
                    &snapshot.ephemeral_owner_vm_id.is_none(),
                ],
            )
            .await?;
        if changed != 1 {
            // Returning drops `tx`, which rolls the transaction back: another
            // tenant's locator (and its artifact lock) is left untouched.
            return Err(FleetError::Conflict(
                "snapshot identity belongs to another tenant".into(),
            ));
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn get_snapshot_location(
        &self,
        snapshot_id: Uuid,
    ) -> Result<Option<SnapshotLocation>, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT snapshot_id, host_id, owner_key, snapshot_path
                 FROM fleet_snapshots WHERE snapshot_id = $1",
                &[&snapshot_id],
            )
            .await?;
        Ok(row.map(|row| SnapshotLocation {
            snapshot_id: row.get(0),
            host_id: row.get(1),
            owner_key: row.get(2),
            snapshot_path: row.get(3),
        }))
    }

    /// Hosts with published snapshots of one tenant. There is deliberately no
    /// all-tenants form: snapshot listing is tenant-scoped for every caller.
    /// Local metadata on each host remains authoritative for shape and
    /// lifecycle-managed image filtering.
    pub async fn snapshot_hosts(&self, owner_key: &str) -> Result<Vec<String>, FleetError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT DISTINCT host_id FROM fleet_snapshots
             WHERE owner_key = $1 ORDER BY host_id",
                &[&owner_key],
            )
            .await?;
        Ok(rows.into_iter().map(|row| row.get(0)).collect())
    }

    pub async fn delete_snapshot(&self, snapshot: &SnapshotRecord) -> Result<(), FleetError> {
        let owner_key = snapshot
            .owner_key
            .as_deref()
            .ok_or_else(|| FleetError::Conflict("fleet snapshot requires a tenant owner".into()))?;
        let client = self.pool.get().await?;
        client
            .execute(
                "DELETE FROM fleet_snapshots
                 WHERE snapshot_id = $1 AND owner_key = $2 AND host_id = $3 AND snapshot_path = $4",
                &[
                    &snapshot.snapshot_id,
                    &owner_key,
                    &snapshot.host_id,
                    &snapshot.path,
                ],
            )
            .await?;
        Ok(())
    }

    pub async fn delete_snapshot_by_id(
        &self,
        owner_key: &str,
        snapshot_id: Uuid,
    ) -> Result<(), FleetError> {
        let client = self.pool.get().await?;
        client
            .execute(
                "DELETE FROM fleet_snapshots WHERE snapshot_id = $1 AND owner_key = $2",
                &[&snapshot_id, &owner_key],
            )
            .await?;
        Ok(())
    }

    /// Drop the snapshot locators of retired nodes. A node is retired when its
    /// `fleet_hosts` row has been removed; its node-local snapshot files left
    /// with it, so those locators can no longer be listed, restored or
    /// deleted, and would otherwise mark every listing of their tenants as
    /// partial forever. Only rows whose own `host_id` has no registration are
    /// removed. A registered node's locators stay untouched, whether it is
    /// healthy, unhealthy or stale, because a node that is merely down comes
    /// back with its snapshots. Returns the number of locators removed.
    pub async fn purge_retired_host_snapshots(&self) -> Result<u64, FleetError> {
        let client = self.pool.get().await?;
        Ok(client
            .execute(
                "DELETE FROM fleet_snapshots snapshot
                  WHERE NOT EXISTS (
                    SELECT 1 FROM fleet_hosts host WHERE host.host_id = snapshot.host_id
                  )",
                &[],
            )
            .await?)
    }

    /// Bind a hibernated logical VM to the immutable artifact that can recover
    /// it. The artifact reference and binding move in one transaction so GC
    /// can never remove the only recovery image between those writes.
    pub async fn upsert_hibernation(
        &self,
        record: &FleetHibernationRecord,
    ) -> Result<(), FleetError> {
        if record.egress_policy.vm_id != record.vm_id
            || record.egress_policy.owner_key != record.owner_key
            || record.egress_policy.revision == 0
        {
            return Err(FleetError::Conflict(
                "hibernation egress policy identity or revision is invalid".into(),
            ));
        }
        let allowlist_json = serde_json::to_string(&record.egress_policy.allowlist)
            .map_err(|error| FleetError::Config(format!("encode hibernation egress: {error}")))?;
        let idle_timeout_secs = record.idle_timeout_secs.map(u64_to_sql_i64).transpose()?;
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let existing = tx
            .query_opt(
                "SELECT artifact_id FROM fleet_hibernations
                 WHERE vm_id = $1 AND owner_key = $2 FOR UPDATE",
                &[&record.vm_id, &record.owner_key],
            )
            .await?;
        let previous_artifact = existing.as_ref().map(|row| row.get::<_, Uuid>(0));
        if previous_artifact != Some(record.artifact_id) {
            let acquired = tx
                .execute(
                    "UPDATE fleet_artifacts
                        SET reference_count = reference_count + 1, updated_at = $3
                      WHERE artifact_id = $1 AND owner_key = $2
                        AND source_vm_id = $4
                        AND status = 'available' AND replication_state = 'ready'",
                    &[
                        &record.artifact_id,
                        &record.owner_key,
                        &record.updated_at,
                        &record.vm_id,
                    ],
                )
                .await?;
            if acquired != 1 {
                return Err(FleetError::NotFound);
            }
        }
        let changed = tx
            .execute(
                "INSERT INTO fleet_hibernations (
                   vm_id, owner_key, artifact_id, policy_revision, allowlist_json,
                   allow_existing, policy_created_at, policy_updated_at, created_at, updated_at,
                   idle_timeout_secs
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
                 ON CONFLICT (vm_id) DO UPDATE SET
                   artifact_id = EXCLUDED.artifact_id,
                   idle_timeout_secs = EXCLUDED.idle_timeout_secs,
                   policy_revision = EXCLUDED.policy_revision,
                   allowlist_json = EXCLUDED.allowlist_json,
                   allow_existing = EXCLUDED.allow_existing,
                   policy_created_at = EXCLUDED.policy_created_at,
                   policy_updated_at = EXCLUDED.policy_updated_at,
                   updated_at = EXCLUDED.updated_at
                 WHERE fleet_hibernations.owner_key = EXCLUDED.owner_key",
                &[
                    &record.vm_id,
                    &record.owner_key,
                    &record.artifact_id,
                    &u64_to_sql_i64(record.egress_policy.revision)?,
                    &allowlist_json,
                    &record.egress_policy.allow_existing,
                    &record.egress_policy.created_at,
                    &record.egress_policy.updated_at,
                    &record.created_at,
                    &record.updated_at,
                    &idle_timeout_secs,
                ],
            )
            .await
            .map_err(fleet_error_from_postgres)?;
        if changed != 1 {
            return Err(FleetError::Conflict(
                "hibernation belongs to another tenant".into(),
            ));
        }
        if let Some(previous) = previous_artifact.filter(|id| *id != record.artifact_id) {
            let released = tx
                .execute(
                    "UPDATE fleet_artifacts
                        SET reference_count = reference_count - 1, updated_at = $3
                      WHERE artifact_id = $1 AND owner_key = $2 AND reference_count > 0",
                    &[&previous, &record.owner_key, &record.updated_at],
                )
                .await?;
            if released != 1 {
                return Err(FleetError::Conflict(
                    "prior hibernation artifact reference is missing".into(),
                ));
            }
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn get_hibernation(
        &self,
        owner_key: &str,
        vm_id: Uuid,
    ) -> Result<FleetHibernationRecord, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT vm_id, owner_key, artifact_id, policy_revision, allowlist_json,
                        allow_existing, policy_created_at, policy_updated_at, created_at, updated_at,
                        idle_timeout_secs
                   FROM fleet_hibernations WHERE vm_id = $1 AND owner_key = $2",
                &[&vm_id, &owner_key],
            )
            .await?
            .ok_or(FleetError::NotFound)?;
        row_to_hibernation(&row)
    }

    pub async fn update_hibernation_egress(
        &self,
        owner_key: &str,
        vm_id: Uuid,
        expected_revision: u64,
        policy: &EgressPolicyRecord,
    ) -> Result<(), FleetError> {
        if policy.vm_id != vm_id
            || policy.owner_key != owner_key
            || policy.revision
                != expected_revision
                    .checked_add(1)
                    .ok_or_else(|| FleetError::Conflict("egress policy revision overflow".into()))?
        {
            return Err(FleetError::Conflict(
                "replacement egress policy identity or revision is invalid".into(),
            ));
        }
        let allowlist_json = serde_json::to_string(&policy.allowlist)
            .map_err(|error| FleetError::Config(format!("encode hibernation egress: {error}")))?;
        let client = self.pool.get().await?;
        let changed = client
            .execute(
                "UPDATE fleet_hibernations
                    SET policy_revision = $4, allowlist_json = $5, allow_existing = $6,
                        policy_updated_at = $7, updated_at = $7
                  WHERE vm_id = $1 AND owner_key = $2 AND policy_revision = $3",
                &[
                    &vm_id,
                    &owner_key,
                    &u64_to_sql_i64(expected_revision)?,
                    &u64_to_sql_i64(policy.revision)?,
                    &allowlist_json,
                    &policy.allow_existing,
                    &policy.updated_at,
                ],
            )
            .await?;
        if changed != 1 {
            return Err(FleetError::Conflict(
                "hibernation egress revision changed".into(),
            ));
        }
        Ok(())
    }

    pub async fn delete_hibernation(&self, owner_key: &str, vm_id: Uuid) -> Result<(), FleetError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let row = tx
            .query_opt(
                "DELETE FROM fleet_hibernations
                  WHERE vm_id = $1 AND owner_key = $2
                  RETURNING artifact_id",
                &[&vm_id, &owner_key],
            )
            .await?
            .ok_or(FleetError::NotFound)?;
        let artifact_id: Uuid = row.get(0);
        let released = tx
            .execute(
                "UPDATE fleet_artifacts
                    SET reference_count = reference_count - 1, updated_at = NOW()
                  WHERE artifact_id = $1 AND owner_key = $2 AND reference_count > 0",
                &[&artifact_id, &owner_key],
            )
            .await?;
        if released != 1 {
            return Err(FleetError::Conflict(
                "hibernation artifact reference is missing".into(),
            ));
        }
        delete_unreferenced_artifact_chain_tx(&tx, owner_key, artifact_id).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Acquire the artifact backing a running lazy restore before the VMM can
    /// fault from it. The VM creation timestamp fences UUID reuse while still
    /// allowing the same logical VM to be re-placed on another host.
    pub async fn acquire_vm_artifact_ref(
        &self,
        vm: &VmRecord,
        artifact_id: Uuid,
    ) -> Result<(), FleetError> {
        let vm = normalize_vm_timestamps_for_postgres(vm);
        let owner_key = vm.owner_key.as_deref().ok_or_else(|| {
            FleetError::Conflict("artifact-backed VM requires a tenant owner".into())
        })?;
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        if let Some(row) = tx
            .query_opt(
                "SELECT owner_key, artifact_id, vm_created_at
                   FROM fleet_vm_artifact_refs WHERE vm_id = $1 FOR UPDATE",
                &[&vm.id],
            )
            .await?
        {
            if row.get::<_, String>(0) == owner_key
                && row.get::<_, Uuid>(1) == artifact_id
                && row.get::<_, Timestamp>(2) == vm.created_at
            {
                tx.commit().await?;
                return Ok(());
            }
            return Err(FleetError::Conflict(
                "VM artifact reference belongs to another incarnation".into(),
            ));
        }
        let acquired = tx
            .execute(
                "UPDATE fleet_artifacts
                    SET reference_count = reference_count + 1, updated_at = NOW()
                  WHERE artifact_id = $1 AND owner_key = $2 AND status = 'available'",
                &[&artifact_id, &owner_key],
            )
            .await?;
        if acquired != 1 {
            return Err(FleetError::NotFound);
        }
        tx.execute(
            "INSERT INTO fleet_vm_artifact_refs
               (vm_id, owner_key, artifact_id, vm_created_at, created_at, updated_at)
             VALUES ($1,$2,$3,$4,NOW(),NOW())",
            &[&vm.id, &owner_key, &artifact_id, &vm.created_at],
        )
        .await
        .map_err(fleet_error_from_postgres)?;
        tx.commit().await?;
        Ok(())
    }

    /// Release an artifact-backed VM reference. Missing bindings are
    /// idempotent; a binding for a reused UUID is never released.
    pub async fn release_vm_artifact_ref(&self, vm: &VmRecord) -> Result<(), FleetError> {
        let vm = normalize_vm_timestamps_for_postgres(vm);
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        release_vm_artifact_ref_tx(&tx, &vm).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Release `vm`'s artifact binding, reporting rather than refusing a
    /// binding that belongs to another incarnation of the id.
    pub async fn release_own_vm_artifact_ref(
        &self,
        vm: &VmRecord,
    ) -> Result<VmArtifactRefRelease, FleetError> {
        let vm = normalize_vm_timestamps_for_postgres(vm);
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let released = release_own_vm_artifact_ref_tx(&tx, &vm).await?;
        tx.commit().await?;
        Ok(if released {
            VmArtifactRefRelease::Released
        } else {
            VmArtifactRefRelease::OtherIncarnation
        })
    }

    pub async fn insert_artifact(&self, artifact: &ArtifactRecord) -> Result<(), FleetError> {
        if artifact.reference_count != 0 {
            return Err(FleetError::Conflict(
                "new artifact reference_count must be zero".into(),
            ));
        }
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        if let Some(existing) = tx
            .query_opt(
                "SELECT artifact_id, owner_key, host_id, storage_locator, kind, status,
                        content_digest, size_bytes, immutable_image_digest, agent_digest,
                        boot_manifest_digest, parent_artifact_id, source_vm_id, creation_revision,
                        integrity_manifest_digest, chunk_size_bytes, chunk_count,
                        replication_state, reference_count, created_at, updated_at
                 FROM fleet_artifacts WHERE artifact_id = $1 AND owner_key = $2",
                &[&artifact.artifact_id, &artifact.owner_key],
            )
            .await?
        {
            if same_immutable_artifact(&row_to_artifact(&existing)?, artifact) {
                return Ok(());
            }
            return Err(FleetError::Conflict(
                "artifact id already exists with different content".into(),
            ));
        }
        if let Some(parent) = artifact.parent_artifact_id {
            let changed = tx
                .execute(
                    "UPDATE fleet_artifacts SET reference_count = reference_count + 1, updated_at = $3
                     WHERE artifact_id = $1 AND owner_key = $2 AND status = 'available'
                       AND replication_state = 'ready'",
                    &[&parent, &artifact.owner_key, &artifact.updated_at],
                )
                .await?;
            if changed != 1 {
                return Err(FleetError::NotFound);
            }
        }
        tx.execute(
            "INSERT INTO fleet_artifacts (
               artifact_id, owner_key, host_id, storage_locator, kind, status, content_digest,
               size_bytes, immutable_image_digest, agent_digest, boot_manifest_digest,
               parent_artifact_id, source_vm_id, creation_revision, integrity_manifest_digest,
               chunk_size_bytes, chunk_count,
               replication_state, reference_count, created_at, updated_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,0,$19,$20)",
            &[
                &artifact.artifact_id,
                &artifact.owner_key,
                &artifact.host_id,
                &artifact.storage_locator,
                &artifact.kind.as_str(),
                &artifact.status.as_str(),
                &artifact.content_digest,
                &u64_to_sql_i64(artifact.size_bytes)?,
                &artifact.immutable_image_digest,
                &artifact.agent_digest,
                &artifact.boot_manifest_digest,
                &artifact.parent_artifact_id,
                &artifact.source_vm_id,
                &u64_to_sql_i64(artifact.creation_revision)?,
                &artifact.integrity_manifest_digest,
                &u64_to_sql_i64(artifact.chunk_size_bytes)?,
                &u64_to_sql_i64(artifact.chunk_count)?,
                &if artifact.status == ArtifactStatus::Available
                    && self.min_artifact_replicas == 1
                    && self.min_artifact_failure_domains == 1
                    && tx
                        .query_opt(
                            "SELECT 1 FROM fleet_hosts
                             WHERE host_id = $1 AND healthy = TRUE
                               AND last_heartbeat > statement_timestamp() - INTERVAL '15 seconds'
                    AND last_heartbeat <= statement_timestamp() + INTERVAL '5 seconds'",
                            &[&artifact.host_id],
                        )
                        .await?
                        .is_some()
                {
                    ArtifactReplicationState::Ready.as_str()
                } else if artifact.status == ArtifactStatus::Available {
                    ArtifactReplicationState::Degraded.as_str()
                } else {
                    ArtifactReplicationState::Pending.as_str()
                },
                &artifact.created_at,
                &artifact.updated_at,
            ],
        )
        .await
        .map_err(fleet_error_from_postgres)?;
        let replica_status = match artifact.status {
            ArtifactStatus::Available => ArtifactReplicaStatus::Available,
            ArtifactStatus::Corrupt => ArtifactReplicaStatus::Corrupt,
            ArtifactStatus::Deleting => ArtifactReplicaStatus::Deleting,
            ArtifactStatus::Staging => ArtifactReplicaStatus::Staging,
        };
        tx.execute(
            "INSERT INTO fleet_artifact_replicas (
               artifact_id, owner_key, host_id, failure_domain, storage_locator, status,
               content_digest, size_bytes, integrity_manifest_digest, verified_at,
               created_at, updated_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
            &[
                &artifact.artifact_id,
                &artifact.owner_key,
                &artifact.host_id,
                &artifact.host_id,
                &artifact.storage_locator,
                &replica_status.as_str(),
                &artifact.content_digest,
                &u64_to_sql_i64(artifact.size_bytes)?,
                &artifact.integrity_manifest_digest,
                &if replica_status == ArtifactReplicaStatus::Available {
                    Some(artifact.updated_at)
                } else {
                    None
                },
                &artifact.created_at,
                &artifact.updated_at,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn get_artifact(
        &self,
        owner_key: &str,
        artifact_id: Uuid,
    ) -> Result<ArtifactRecord, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT artifact_id, owner_key, host_id, storage_locator, kind, status,
                        content_digest, size_bytes, immutable_image_digest, agent_digest,
                        boot_manifest_digest, parent_artifact_id, source_vm_id, creation_revision,
                        integrity_manifest_digest, chunk_size_bytes, chunk_count,
                        replication_state, reference_count, created_at, updated_at
                 FROM fleet_artifacts WHERE artifact_id = $1 AND owner_key = $2",
                &[&artifact_id, &owner_key],
            )
            .await?
            .ok_or(FleetError::NotFound)?;
        row_to_artifact(&row)
    }

    /// Publish one physical replica after its bytes and manifest were verified.
    /// The logical state is derived transactionally from verified copies and
    /// distinct failure domains, never accepted from a peer as a claim.
    pub async fn upsert_artifact_replica(
        &self,
        replica: &ArtifactReplicaRecord,
    ) -> Result<ArtifactReplicationState, FleetError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let artifact = tx
            .query_opt(
                "SELECT artifact_id, owner_key, host_id, storage_locator, kind, status,
                        content_digest, size_bytes, immutable_image_digest, agent_digest,
                        boot_manifest_digest, parent_artifact_id, source_vm_id, creation_revision,
                        integrity_manifest_digest, chunk_size_bytes, chunk_count,
                        replication_state, reference_count, created_at, updated_at
                 FROM fleet_artifacts WHERE artifact_id = $1 AND owner_key = $2 FOR UPDATE",
                &[&replica.artifact_id, &replica.owner_key],
            )
            .await?
            .ok_or(FleetError::NotFound)
            .and_then(|row| row_to_artifact(&row))?;
        if replica.content_digest != artifact.content_digest
            || replica.size_bytes != artifact.size_bytes
            || replica.integrity_manifest_digest != artifact.integrity_manifest_digest
        {
            return Err(FleetError::Conflict(
                "replica metadata does not match immutable artifact".into(),
            ));
        }
        if replica.status == ArtifactReplicaStatus::Available && replica.verified_at.is_none() {
            return Err(FleetError::Conflict(
                "available replica requires verified_at".into(),
            ));
        }
        tx.execute(
            "INSERT INTO fleet_artifact_replicas (
               artifact_id, owner_key, host_id, failure_domain, storage_locator, status,
               content_digest, size_bytes, integrity_manifest_digest, verified_at,
               created_at, updated_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
             ON CONFLICT (artifact_id, host_id) DO UPDATE SET
               failure_domain=EXCLUDED.failure_domain,
               storage_locator=EXCLUDED.storage_locator,
               status=EXCLUDED.status,
               content_digest=EXCLUDED.content_digest,
               size_bytes=EXCLUDED.size_bytes,
               integrity_manifest_digest=EXCLUDED.integrity_manifest_digest,
               verified_at=EXCLUDED.verified_at,
               updated_at=EXCLUDED.updated_at
             WHERE fleet_artifact_replicas.owner_key=EXCLUDED.owner_key",
            &[
                &replica.artifact_id,
                &replica.owner_key,
                &replica.host_id,
                &replica.failure_domain,
                &replica.storage_locator,
                &replica.status.as_str(),
                &replica.content_digest,
                &u64_to_sql_i64(replica.size_bytes)?,
                &replica.integrity_manifest_digest,
                &replica.verified_at,
                &replica.created_at,
                &replica.updated_at,
            ],
        )
        .await
        .map_err(fleet_error_from_postgres)?;
        let row = tx
            .query_one(
                "SELECT COUNT(*), COUNT(DISTINCT replica.failure_domain)
                 FROM fleet_artifact_replicas replica
                 JOIN fleet_hosts host ON host.host_id = replica.host_id
                 WHERE replica.artifact_id = $1 AND replica.owner_key = $2
                   AND replica.status = 'available'
                   AND replica.verified_at IS NOT NULL
                   AND host.healthy = TRUE
                   AND host.last_heartbeat > statement_timestamp() - INTERVAL '15 seconds'
                          AND host.last_heartbeat <= statement_timestamp() + INTERVAL '5 seconds'",
                &[&replica.artifact_id, &replica.owner_key],
            )
            .await?;
        let available = u64::try_from(row.get::<_, i64>(0)).unwrap_or(0);
        let failure_domains = u64::try_from(row.get::<_, i64>(1)).unwrap_or(0);
        let state = if available == 0 {
            ArtifactReplicationState::Pending
        } else if available >= self.min_artifact_replicas
            && failure_domains >= self.min_artifact_failure_domains
        {
            ArtifactReplicationState::Ready
        } else {
            ArtifactReplicationState::Degraded
        };
        tx.execute(
            "UPDATE fleet_artifacts SET replication_state = $3, updated_at = $4
             WHERE artifact_id = $1 AND owner_key = $2",
            &[
                &replica.artifact_id,
                &replica.owner_key,
                &state.as_str(),
                &replica.updated_at,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(state)
    }

    pub async fn list_artifact_replicas(
        &self,
        owner_key: &str,
        artifact_id: Uuid,
    ) -> Result<Vec<ArtifactReplicaRecord>, FleetError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT artifact_id, owner_key, host_id, failure_domain, storage_locator, status,
                        content_digest, size_bytes, integrity_manifest_digest, verified_at,
                        created_at, updated_at
                 FROM fleet_artifact_replicas WHERE artifact_id = $1 AND owner_key = $2
                 ORDER BY host_id",
                &[&artifact_id, &owner_key],
            )
            .await?;
        rows.iter().map(row_to_artifact_replica).collect()
    }

    /// Recompute logical readiness from replicas whose host heartbeat is both
    /// healthy and fresh. Durable rows on a dead node remain useful for repair
    /// diagnostics but cannot satisfy the active failure-domain policy.
    pub async fn refresh_artifact_replication_health(&self) -> Result<u64, FleetError> {
        let client = self.pool.get().await?;
        let changed = client
            .execute(
                "WITH health AS (
                   SELECT artifact.artifact_id, artifact.owner_key, artifact.status,
                          COUNT(replica.artifact_id) FILTER (
                            WHERE replica.status = 'available'
                              AND replica.verified_at IS NOT NULL
                              AND host.healthy = TRUE
                              AND host.last_heartbeat > statement_timestamp() - INTERVAL '15 seconds'
                              AND host.last_heartbeat <= statement_timestamp() + INTERVAL '5 seconds'
                          ) AS available,
                          COUNT(DISTINCT replica.failure_domain) FILTER (
                            WHERE replica.status = 'available'
                              AND replica.verified_at IS NOT NULL
                              AND host.healthy = TRUE
                              AND host.last_heartbeat > statement_timestamp() - INTERVAL '15 seconds'
                              AND host.last_heartbeat <= statement_timestamp() + INTERVAL '5 seconds'
                          ) AS failure_domains
                     FROM fleet_artifacts artifact
                     LEFT JOIN fleet_artifact_replicas replica
                       ON replica.artifact_id = artifact.artifact_id
                      AND replica.owner_key = artifact.owner_key
                     LEFT JOIN fleet_hosts host ON host.host_id = replica.host_id
                    GROUP BY artifact.artifact_id, artifact.owner_key, artifact.status
                 ), desired AS (
                   SELECT artifact_id, owner_key,
                          CASE
                            WHEN status <> 'available' OR available = 0 THEN 'pending'
                            WHEN available >= $1 AND failure_domains >= $2 THEN 'ready'
                            ELSE 'degraded'
                          END AS replication_state
                     FROM health
                 )
                 UPDATE fleet_artifacts artifact
                    SET replication_state = desired.replication_state,
                        updated_at = NOW()
                   FROM desired
                  WHERE artifact.artifact_id = desired.artifact_id
                    AND artifact.owner_key = desired.owner_key
                    AND artifact.replication_state <> desired.replication_state",
                &[
                    &u64_to_sql_i64(self.min_artifact_replicas)?,
                    &u64_to_sql_i64(self.min_artifact_failure_domains)?,
                ],
            )
            .await?;
        Ok(changed)
    }

    pub async fn list_degraded_artifacts(
        &self,
        limit: usize,
    ) -> Result<Vec<ArtifactRecord>, FleetError> {
        let limit = i64::try_from(limit.clamp(1, 128))
            .map_err(|_| FleetError::Config("artifact repair limit overflow".into()))?;
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT artifact_id, owner_key, host_id, storage_locator, kind, status,
                        content_digest, size_bytes, immutable_image_digest, agent_digest,
                        boot_manifest_digest, parent_artifact_id, source_vm_id, creation_revision,
                        integrity_manifest_digest, chunk_size_bytes, chunk_count,
                        replication_state, reference_count, created_at, updated_at
                   FROM fleet_artifacts
                  WHERE status = 'available' AND replication_state = 'degraded'
                  ORDER BY updated_at, artifact_id
                  LIMIT $1",
                &[&limit],
            )
            .await?;
        rows.iter().map(row_to_artifact).collect()
    }

    /// Acquire one repair target lease. The current host boot session and zone
    /// are checked transactionally, and a same-zone copy cannot win while the
    /// policy still lacks distinct failure domains.
    pub async fn try_acquire_artifact_repair_lease(
        &self,
        artifact_id: Uuid,
        host_id: &str,
        boot_session_id: Uuid,
        failure_domain: &str,
        expires_at: Timestamp,
    ) -> Result<Option<Uuid>, FleetError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        if tx
            .query_opt(
                "SELECT 1 FROM fleet_hosts
                  WHERE host_id = $1 AND boot_session_id = $2 AND healthy = TRUE
                    AND last_heartbeat > statement_timestamp() - INTERVAL '15 seconds'
                    AND last_heartbeat <= statement_timestamp() + INTERVAL '5 seconds'",
                &[&host_id, &boot_session_id],
            )
            .await?
            .is_none()
        {
            return Ok(None);
        }
        if tx
            .query_opt(
                "SELECT 1 FROM fleet_artifacts
                  WHERE artifact_id = $1 AND status = 'available'
                    AND replication_state = 'degraded' FOR UPDATE",
                &[&artifact_id],
            )
            .await?
            .is_none()
        {
            return Ok(None);
        }
        if tx
            .query_opt(
                "SELECT 1 FROM fleet_artifact_replicas
                  WHERE artifact_id = $1 AND host_id = $2
                    AND status = 'available' AND verified_at IS NOT NULL",
                &[&artifact_id, &host_id],
            )
            .await?
            .is_some()
        {
            return Ok(None);
        }
        let health = tx
            .query_one(
                "SELECT COUNT(replica.artifact_id),
                        COUNT(DISTINCT replica.failure_domain),
                        COUNT(replica.artifact_id) FILTER (WHERE replica.failure_domain = $2)
                   FROM fleet_artifact_replicas replica
                   JOIN fleet_hosts host ON host.host_id = replica.host_id
                  WHERE replica.artifact_id = $1
                    AND replica.status = 'available' AND replica.verified_at IS NOT NULL
                    AND host.healthy = TRUE
                    AND host.last_heartbeat > statement_timestamp() - INTERVAL '15 seconds'
                          AND host.last_heartbeat <= statement_timestamp() + INTERVAL '5 seconds'",
                &[&artifact_id, &failure_domain],
            )
            .await?;
        let available = u64::try_from(health.get::<_, i64>(0)).unwrap_or(0);
        let domains = u64::try_from(health.get::<_, i64>(1)).unwrap_or(0);
        let same_domain = u64::try_from(health.get::<_, i64>(2)).unwrap_or(0);
        if same_domain > 0 && domains < self.min_artifact_failure_domains {
            return Ok(None);
        }
        if available >= self.min_artifact_replicas && domains >= self.min_artifact_failure_domains {
            return Ok(None);
        }
        let token = Uuid::new_v4();
        let acquired = tx
            .query_opt(
                "INSERT INTO fleet_artifact_repair_leases
                   (artifact_id, holder_host_id, holder_boot_session_id, lease_token, expires_at)
                 VALUES ($1,$2,$3,$4,$5)
                 ON CONFLICT (artifact_id) DO UPDATE SET
                   holder_host_id = EXCLUDED.holder_host_id,
                   holder_boot_session_id = EXCLUDED.holder_boot_session_id,
                   lease_token = EXCLUDED.lease_token,
                   expires_at = EXCLUDED.expires_at
                 WHERE fleet_artifact_repair_leases.expires_at < NOW()
                 RETURNING lease_token",
                &[
                    &artifact_id,
                    &host_id,
                    &boot_session_id,
                    &token,
                    &expires_at,
                ],
            )
            .await?
            .is_some();
        tx.commit().await?;
        Ok(acquired.then_some(token))
    }

    pub async fn renew_artifact_repair_lease(
        &self,
        artifact_id: Uuid,
        host_id: &str,
        boot_session_id: Uuid,
        lease_token: Uuid,
        expires_at: Timestamp,
    ) -> Result<bool, FleetError> {
        let client = self.pool.get().await?;
        Ok(client
            .execute(
                "UPDATE fleet_artifact_repair_leases SET expires_at = $5
                  WHERE artifact_id = $1 AND holder_host_id = $2
                    AND holder_boot_session_id = $3 AND lease_token = $4",
                &[
                    &artifact_id,
                    &host_id,
                    &boot_session_id,
                    &lease_token,
                    &expires_at,
                ],
            )
            .await?
            == 1)
    }

    pub async fn release_artifact_repair_lease(
        &self,
        artifact_id: Uuid,
        host_id: &str,
        boot_session_id: Uuid,
        lease_token: Uuid,
    ) -> Result<(), FleetError> {
        let client = self.pool.get().await?;
        client
            .execute(
                "DELETE FROM fleet_artifact_repair_leases
                  WHERE artifact_id = $1 AND holder_host_id = $2
                    AND holder_boot_session_id = $3 AND lease_token = $4",
                &[&artifact_id, &host_id, &boot_session_id, &lease_token],
            )
            .await?;
        Ok(())
    }

    pub async fn insert_branch(&self, branch: &BranchRecord) -> Result<BranchRecord, FleetError> {
        let branch = normalize_branch_timestamps_for_postgres(branch);
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        if let Some(row) = tx
            .query_opt(
                "SELECT branch_id, owner_key, name, head_artifact_id, source_vm_id,
                        source_branch_id, revision, created_at, updated_at
                 FROM fleet_branches WHERE branch_id = $1 AND owner_key = $2",
                &[&branch.branch_id, &branch.owner_key],
            )
            .await?
        {
            let existing = row_to_branch(&row)?;
            if existing.name == branch.name
                && existing.head_artifact_id == branch.head_artifact_id
                && existing.source_vm_id == branch.source_vm_id
                && existing.source_branch_id == branch.source_branch_id
            {
                return Ok(existing);
            }
            return Err(FleetError::Conflict(
                "branch id already exists with different content".into(),
            ));
        }
        if let Some(source_branch) = branch.source_branch_id {
            if tx
                .query_opt(
                    "SELECT 1 FROM fleet_branches WHERE branch_id = $1 AND owner_key = $2",
                    &[&source_branch, &branch.owner_key],
                )
                .await?
                .is_none()
            {
                return Err(FleetError::NotFound);
            }
        }
        if let Some(source_vm) = branch.source_vm_id {
            if tx
                .query_opt(
                    "SELECT 1 FROM fleet_vms WHERE id = $1 AND owner_key = $2",
                    &[&source_vm, &branch.owner_key],
                )
                .await?
                .is_none()
            {
                return Err(FleetError::NotFound);
            }
        }
        let acquired = tx
            .execute(
                "UPDATE fleet_artifacts SET reference_count = reference_count + 1, updated_at = $3
                 WHERE artifact_id = $1 AND owner_key = $2 AND status = 'available'
                   AND replication_state = 'ready'",
                &[
                    &branch.head_artifact_id,
                    &branch.owner_key,
                    &branch.updated_at,
                ],
            )
            .await?;
        if acquired != 1 {
            return Err(FleetError::NotFound);
        }
        tx.execute(
            "INSERT INTO fleet_branches (
               branch_id, owner_key, name, head_artifact_id, source_vm_id, source_branch_id,
               revision, created_at, updated_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
            &[
                &branch.branch_id,
                &branch.owner_key,
                &branch.name,
                &branch.head_artifact_id,
                &branch.source_vm_id,
                &branch.source_branch_id,
                &u64_to_sql_i64(branch.revision)?,
                &branch.created_at,
                &branch.updated_at,
            ],
        )
        .await
        .map_err(fleet_error_from_postgres)?;
        tx.commit().await?;
        Ok(branch)
    }

    pub async fn get_branch(
        &self,
        owner_key: &str,
        branch_id: Uuid,
    ) -> Result<BranchRecord, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT branch_id, owner_key, name, head_artifact_id, source_vm_id,
                        source_branch_id, revision, created_at, updated_at
                 FROM fleet_branches WHERE branch_id = $1 AND owner_key = $2",
                &[&branch_id, &owner_key],
            )
            .await?
            .ok_or(FleetError::NotFound)?;
        row_to_branch(&row)
    }

    pub async fn list_branches(&self, owner_key: &str) -> Result<Vec<BranchRecord>, FleetError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT branch_id, owner_key, name, head_artifact_id, source_vm_id,
                        source_branch_id, revision, created_at, updated_at
                 FROM fleet_branches WHERE owner_key = $1 ORDER BY created_at DESC",
                &[&owner_key],
            )
            .await?;
        rows.iter().map(row_to_branch).collect()
    }

    pub async fn update_branch_head(
        &self,
        owner_key: &str,
        branch_id: Uuid,
        expected_revision: u64,
        new_head: Uuid,
        updated_at: Timestamp,
    ) -> Result<BranchRecord, FleetError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let row = tx
            .query_opt(
                "SELECT branch_id, owner_key, name, head_artifact_id, source_vm_id,
                        source_branch_id, revision, created_at, updated_at
                 FROM fleet_branches WHERE branch_id = $1 AND owner_key = $2 FOR UPDATE",
                &[&branch_id, &owner_key],
            )
            .await?
            .ok_or(FleetError::NotFound)?;
        let current = row_to_branch(&row)?;
        if current.revision != expected_revision {
            return Err(FleetError::Conflict(format!(
                "branch revision is {}, expected {expected_revision}",
                current.revision
            )));
        }
        if current.head_artifact_id != new_head {
            let acquired = tx
                .execute(
                    "UPDATE fleet_artifacts SET reference_count = reference_count + 1, updated_at = $3
                     WHERE artifact_id = $1 AND owner_key = $2 AND status = 'available'
                       AND replication_state = 'ready'",
                    &[&new_head, &owner_key, &updated_at],
                )
                .await?;
            if acquired != 1 {
                return Err(FleetError::NotFound);
            }
        }
        let next_revision = expected_revision
            .checked_add(1)
            .ok_or_else(|| FleetError::Conflict("branch revision overflow".into()))?;
        tx.execute(
            "UPDATE fleet_branches SET head_artifact_id = $4, revision = $5, updated_at = $6
             WHERE branch_id = $1 AND owner_key = $2 AND revision = $3",
            &[
                &branch_id,
                &owner_key,
                &u64_to_sql_i64(expected_revision)?,
                &new_head,
                &u64_to_sql_i64(next_revision)?,
                &updated_at,
            ],
        )
        .await?;
        if current.head_artifact_id != new_head {
            let released = tx
                .execute(
                    "UPDATE fleet_artifacts SET reference_count = reference_count - 1, updated_at = $3
                     WHERE artifact_id = $1 AND owner_key = $2 AND reference_count > 0",
                    &[&current.head_artifact_id, &owner_key, &updated_at],
                )
                .await?;
            if released != 1 {
                return Err(FleetError::Conflict(
                    "old branch head has no reference to release".into(),
                ));
            }
        }
        let row = tx
            .query_one(
                "SELECT branch_id, owner_key, name, head_artifact_id, source_vm_id,
                        source_branch_id, revision, created_at, updated_at
                 FROM fleet_branches WHERE branch_id = $1",
                &[&branch_id],
            )
            .await?;
        let branch = row_to_branch(&row)?;
        tx.commit().await?;
        Ok(branch)
    }

    pub async fn delete_branch(
        &self,
        owner_key: &str,
        branch_id: Uuid,
    ) -> Result<BranchRecord, FleetError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let row = tx
            .query_opt(
                "SELECT branch_id, owner_key, name, head_artifact_id, source_vm_id,
                        source_branch_id, revision, created_at, updated_at
                 FROM fleet_branches WHERE branch_id = $1 AND owner_key = $2 FOR UPDATE",
                &[&branch_id, &owner_key],
            )
            .await?
            .ok_or(FleetError::NotFound)?;
        let branch = row_to_branch(&row)?;
        tx.execute(
            "DELETE FROM fleet_branches WHERE branch_id = $1 AND owner_key = $2",
            &[&branch_id, &owner_key],
        )
        .await?;
        let released = tx
            .execute(
                "UPDATE fleet_artifacts SET reference_count = reference_count - 1, updated_at = $3
                 WHERE artifact_id = $1 AND owner_key = $2 AND reference_count > 0",
                &[&branch.head_artifact_id, &owner_key, &Timestamp::now()],
            )
            .await?;
        if released != 1 {
            return Err(FleetError::Conflict(
                "branch head has no reference to release".into(),
            ));
        }
        delete_unreferenced_artifact_chain_tx(&tx, owner_key, branch.head_artifact_id).await?;
        tx.commit().await?;
        Ok(branch)
    }

    pub async fn delete_artifact_if_unreferenced(
        &self,
        owner_key: &str,
        artifact_id: Uuid,
    ) -> Result<ArtifactRecord, FleetError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let row = tx
            .query_opt(
                "SELECT artifact_id, owner_key, host_id, storage_locator, kind, status,
                        content_digest, size_bytes, immutable_image_digest, agent_digest,
                        boot_manifest_digest, parent_artifact_id, source_vm_id, creation_revision,
                        integrity_manifest_digest, chunk_size_bytes, chunk_count,
                        replication_state, reference_count, created_at, updated_at
                 FROM fleet_artifacts WHERE artifact_id = $1 AND owner_key = $2 FOR UPDATE",
                &[&artifact_id, &owner_key],
            )
            .await?
            .ok_or(FleetError::NotFound)?;
        let artifact = row_to_artifact(&row)?;
        if artifact.reference_count != 0 {
            return Err(FleetError::ArtifactReferenced(artifact.reference_count));
        }
        tx.execute(
            "DELETE FROM fleet_artifacts
             WHERE artifact_id = $1 AND owner_key = $2 AND reference_count = 0",
            &[&artifact_id, &owner_key],
        )
        .await
        .map_err(fleet_error_from_postgres)?;
        if let Some(parent_id) = artifact.parent_artifact_id {
            let released = tx
                .execute(
                    "UPDATE fleet_artifacts SET reference_count = reference_count - 1, updated_at = $3
                     WHERE artifact_id = $1 AND owner_key = $2 AND reference_count > 0",
                    &[&parent_id, &owner_key, &Timestamp::now()],
                )
                .await?;
            if released != 1 {
                return Err(FleetError::Conflict(
                    "parent artifact has no reference to release".into(),
                ));
            }
        }
        tx.commit().await?;
        Ok(artifact)
    }

    /// Remove a VM's ownership row (called when a VM is stopped/deleted) so the
    /// cluster no longer routes to a dead sandbox.
    pub async fn delete_vm(&self, vm: &VmRecord) -> Result<(), FleetError> {
        // `upsert_vm` persists PostgreSQL's microsecond representation. Apply
        // the same normalization to the incarnation fence here; otherwise a
        // valid cleanup carrying nanoseconds is rejected as stale even
        // though it owns the row that PostgreSQL rounded on insertion.
        let vm = normalize_vm_timestamps_for_postgres(vm);
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let current = tx
            .query_opt(
                "SELECT host_id, created_at FROM fleet_vms WHERE id = $1 FOR UPDATE",
                &[&vm.id],
            )
            .await?;
        let owns_current = current.is_some();
        if let Some(current) = current {
            if current.get::<_, String>(0) != vm.host_id
                || current.get::<_, Timestamp>(1) != vm.created_at
            {
                return Err(FleetError::Conflict(format!(
                    "refusing stale ownership delete for VM {}",
                    vm.id
                )));
            }
        }
        // The lazy-restore binding is acquired before fleet VM publication, so
        // failed boots must release it even when no fleet_vms row was reached.
        // A binding an earlier VM with this id left (its worker died before
        // publication) is not this VM's: it stays, and the delete goes on.
        if !release_own_vm_artifact_ref_tx(&tx, &vm).await? {
            tracing::warn!(vm = %vm.id, "left an artifact reference an earlier VM with this id holds");
        }
        if let Some(row) = tx
            .query_opt(
                "DELETE FROM fleet_hibernations WHERE vm_id = $1 RETURNING artifact_id, owner_key",
                &[&vm.id],
            )
            .await?
        {
            let artifact_id: Uuid = row.get(0);
            let owner_key: String = row.get(1);
            let released = tx
                .execute(
                    "UPDATE fleet_artifacts
                        SET reference_count = reference_count - 1, updated_at = NOW()
                      WHERE artifact_id = $1 AND owner_key = $2 AND reference_count > 0",
                    &[&artifact_id, &owner_key],
                )
                .await?;
            if released != 1 {
                return Err(FleetError::Conflict(
                    "hibernation artifact reference is missing".into(),
                ));
            }
            delete_unreferenced_artifact_chain_tx(&tx, &owner_key, artifact_id).await?;
        }
        // Shares must not survive the ownership row that reserves this UUID.
        // Locking that row also fences concurrent checked share publication.
        if owns_current {
            tx.execute(
                "UPDATE fleet_shares SET revoked_at = $2, updated_at = $2
                 WHERE vm_id = $1 AND revoked_at IS NULL",
                &[&vm.id, &Timestamp::now().to_rfc3339()],
            )
            .await?;
            tx.execute("DELETE FROM fleet_vm_env WHERE vm_id = $1", &[&vm.id])
                .await?;
            tx.execute("DELETE FROM fleet_vm_labels WHERE vm_id = $1", &[&vm.id])
                .await?;
        }
        tx.execute(
            "DELETE FROM fleet_vms WHERE id = $1 AND created_at = $2",
            &[&vm.id, &vm.created_at],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Publish the provider-neutral desired volume record. Exact replay is
    /// idempotent; neither a UUID nor a tenant-local name can be rebound to a
    /// different provider resource.
    pub async fn insert_volume(&self, volume: &VolumeRecord) -> Result<VolumeRecord, FleetError> {
        if volume.owner_key.is_empty()
            || volume.name.is_empty()
            || volume.provider.is_empty()
            || volume.generation == 0
            || volume.revision == 0
        {
            return Err(FleetError::Conflict(
                "volume identity, provider, generation, and revision are required".into(),
            ));
        }
        let client = self.pool.get().await?;
        let inserted = client
            .execute(
                "INSERT INTO fleet_volumes (
                   id, owner_key, name, provider, storage_class, size_bytes, status,
                   read_only_many, read_write_once, read_write_many, snapshots, clones,
                   host_id, region, zone, generation, revision, last_error, created_at, updated_at,
                   init_fingerprint, backing_key
                 ) VALUES (
                   $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22
                 ) ON CONFLICT DO NOTHING",
                &[
                    &volume.id,
                    &volume.owner_key,
                    &volume.name,
                    &volume.provider,
                    &volume.storage_class.as_str(),
                    &u64_to_sql_i64(volume.size_bytes)?,
                    &volume.status.as_str(),
                    &volume.capabilities.read_only_many,
                    &volume.capabilities.read_write_once,
                    &volume.capabilities.read_write_many,
                    &volume.capabilities.snapshots,
                    &volume.capabilities.clones,
                    &volume.host_id,
                    &volume.region,
                    &volume.zone,
                    &u64_to_sql_i64(volume.generation)?,
                    &u64_to_sql_i64(volume.revision)?,
                    &volume.last_error,
                    &volume.created_at,
                    &volume.updated_at,
                    &volume.init_fingerprint,
                    &volume.backing_key,
                ],
            )
            .await?;
        if inserted == 1 {
            return Ok(volume.clone());
        }
        // Only the caller's own rows are read, the one with this id first.
        // An id held by another tenant answers as a conflict, without
        // reading that row.
        let row = client
            .query_opt(
                &format!(
                    "SELECT {VOLUME_COLUMNS} FROM fleet_volumes
                     WHERE owner_key = $2 AND (id = $1 OR name = $3)
                     ORDER BY id = $1 DESC LIMIT 1"
                ),
                &[&volume.id, &volume.owner_key, &volume.name],
            )
            .await?;
        let existing = match row {
            Some(row) => Some(row_to_volume(&row)?),
            None if client
                .query_opt("SELECT 1 FROM fleet_volumes WHERE id = $1", &[&volume.id])
                .await?
                .is_none() =>
            {
                return Err(FleetError::NotFound)
            }
            None => None,
        };
        match existing {
            Some(existing) if same_immutable_volume(&existing, volume) => Ok(existing),
            _ => Err(FleetError::Conflict(
                "volume id or name already exists with different immutable properties".into(),
            )),
        }
    }

    pub async fn get_volume(&self, owner_key: &str, id: Uuid) -> Result<VolumeRecord, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                &format!(
                    "SELECT {VOLUME_COLUMNS} FROM fleet_volumes WHERE id = $1 AND owner_key = $2"
                ),
                &[&id, &owner_key],
            )
            .await?
            .ok_or(FleetError::NotFound)?;
        row_to_volume(&row)
    }

    pub async fn list_volumes(&self, owner_key: &str) -> Result<Vec<VolumeRecord>, FleetError> {
        let client = self.pool.get().await?;
        client
            .query(
                &format!(
                    "SELECT {VOLUME_COLUMNS} FROM fleet_volumes
                     WHERE owner_key = $1 ORDER BY created_at, id"
                ),
                &[&owner_key],
            )
            .await?
            .iter()
            .map(row_to_volume)
            .collect()
    }

    /// See `Store::release_copying_volumes`: copies left unfinished by a
    /// stopped taritd on `host_id`.
    pub async fn release_copying_volumes(&self, host_id: &str) -> Result<u64, FleetError> {
        let client = self.pool.get().await?;
        Ok(client
            .execute(
                "UPDATE fleet_volumes SET status = 'available', copy_host_id = NULL, revision = revision + 1, updated_at = now()
                  WHERE status = 'copying' AND COALESCE(copy_host_id, host_id) = $1",
                &[&host_id],
            )
            .await?)
    }

    pub async fn transition_volume(
        &self,
        owner_key: &str,
        id: Uuid,
        transition: VolumeTransition<'_>,
    ) -> Result<VolumeRecord, FleetError> {
        self.transition_volume_on_host(owner_key, id, transition, None)
            .await
    }

    /// Shared volumes have no placement host. Track the worker holding a copy
    /// reservation so another worker restarting cannot release it.
    pub async fn transition_volume_on_host(
        &self,
        owner_key: &str,
        id: Uuid,
        transition: VolumeTransition<'_>,
        copy_host: Option<&str>,
    ) -> Result<VolumeRecord, FleetError> {
        let client = self.pool.get().await?;
        let next_revision = transition
            .expected_revision
            .checked_add(1)
            .ok_or_else(|| FleetError::Conflict("volume revision exhausted".into()))?;
        let row = client
            .query_opt(
                &format!(
                    "UPDATE fleet_volumes
                     SET status = $5, revision = $6, last_error = $7, updated_at = $8,
                         copy_host_id = CASE WHEN $5 = 'copying' THEN $9::text ELSE NULL END
                     WHERE id = $1 AND owner_key = $2 AND status = $3 AND revision = $4
                       AND backing_key IS NOT DISTINCT FROM $10
                     RETURNING {VOLUME_COLUMNS}"
                ),
                &[
                    &id,
                    &owner_key,
                    &transition.expected_status.as_str(),
                    &u64_to_sql_i64(transition.expected_revision)?,
                    &transition.status.as_str(),
                    &u64_to_sql_i64(next_revision)?,
                    &transition.last_error,
                    &transition.updated_at,
                    &copy_host,
                    &transition.expected_backing_key,
                ],
            )
            .await?;
        match row {
            Some(row) => row_to_volume(&row),
            None if self.get_volume(owner_key, id).await.is_ok() => {
                Err(FleetError::Conflict("stale volume transition".into()))
            }
            None => Err(FleetError::NotFound),
        }
    }

    /// Atomically claim deletion only when no VM anywhere in the fleet holds
    /// an attachment. The status/revision CAS makes provider retries safe.
    pub async fn begin_volume_delete(
        &self,
        owner_key: &str,
        id: Uuid,
        expected_status: VolumeStatus,
        expected_revision: u64,
        expected_backing_key: Option<Uuid>,
        updated_at: Timestamp,
    ) -> Result<VolumeRecord, FleetError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let row = tx
            .query_opt(
                "SELECT status, revision, backing_key FROM fleet_volumes
                 WHERE id = $1 AND owner_key = $2 FOR UPDATE",
                &[&id, &owner_key],
            )
            .await?
            .ok_or(FleetError::NotFound)?;
        if row.get::<_, String>(0) != expected_status.as_str()
            || row.get::<_, i64>(1) != u64_to_sql_i64(expected_revision)?
            || row.try_get::<_, Option<Uuid>>(2)? != expected_backing_key
        {
            return Err(FleetError::Conflict("stale volume deletion claim".into()));
        }
        if tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM fleet_vm_volume_attachments WHERE volume_id = $1)",
                &[&id],
            )
            .await?
            .get::<_, bool>(0)
        {
            return Err(FleetError::Conflict("volume is attached to a VM".into()));
        }
        let next_revision = expected_revision
            .checked_add(1)
            .ok_or_else(|| FleetError::Conflict("volume revision exhausted".into()))?;
        let row = tx
            .query_one(
                &format!(
                    "UPDATE fleet_volumes
                     SET status = 'deleting', revision = $3, last_error = NULL, updated_at = $4
                     WHERE id = $1 AND owner_key = $2 RETURNING {VOLUME_COLUMNS}"
                ),
                &[
                    &id,
                    &owner_key,
                    &u64_to_sql_i64(next_revision)?,
                    &updated_at,
                ],
            )
            .await?;
        let volume = row_to_volume(&row)?;
        tx.commit().await?;
        Ok(volume)
    }

    pub async fn delete_volume_metadata(
        &self,
        owner_key: &str,
        id: Uuid,
        expected_revision: u64,
        expected_backing_key: Option<Uuid>,
    ) -> Result<(), FleetError> {
        let client = self.pool.get().await?;
        let deleted = client
            .execute(
                "DELETE FROM fleet_volumes v
                 WHERE v.id = $1 AND v.owner_key = $2 AND v.status = 'deleting'
                   AND v.revision = $3 AND v.backing_key IS NOT DISTINCT FROM $4
                   AND NOT EXISTS (
                     SELECT 1 FROM fleet_vm_volume_attachments a WHERE a.volume_id = v.id
                   )",
                &[
                    &id,
                    &owner_key,
                    &u64_to_sql_i64(expected_revision)?,
                    &expected_backing_key,
                ],
            )
            .await?;
        if deleted == 1 {
            Ok(())
        } else if self.get_volume(owner_key, id).await.is_ok() {
            Err(FleetError::Conflict(
                "stale or attached volume deletion".into(),
            ))
        } else {
            Err(FleetError::NotFound)
        }
    }

    /// Acquire all requested bindings under one PostgreSQL transaction. Row
    /// locks and the partial unique index provide a fleet-wide RWO fence.
    pub async fn bind_vm_volumes(
        &self,
        attachments: &[VmVolumeAttachmentRecord],
    ) -> Result<(), FleetError> {
        if attachments.len() > 15 {
            return Err(FleetError::Conflict(
                "a VM supports at most 15 persistent data volumes".into(),
            ));
        }
        let Some(first) = attachments.first() else {
            return Ok(());
        };
        if attachments.iter().any(|attachment| {
            attachment.vm_id != first.vm_id || attachment.owner_key != first.owner_key
        }) {
            return Err(FleetError::Conflict(
                "one bind transaction must target one VM and tenant".into(),
            ));
        }
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let vm_owner = tx
            .query_opt(
                "SELECT owner_key FROM fleet_vms WHERE id = $1 FOR UPDATE",
                &[&first.vm_id],
            )
            .await?
            .ok_or(FleetError::NotFound)?
            .get::<_, Option<String>>(0);
        if vm_owner.as_deref() != Some(first.owner_key.as_str()) {
            return Err(FleetError::Conflict("VM belongs to another tenant".into()));
        }
        let mut ordered_attachments = attachments.iter().collect::<Vec<_>>();
        ordered_attachments.sort_unstable_by_key(|attachment| attachment.volume_id);
        for attachment in ordered_attachments {
            if attachment.owner_key.is_empty()
                || attachment.volume_generation == 0
                || usize::from(attachment.device_index) >= attachments.len()
            {
                return Err(FleetError::Conflict(
                    "invalid VM volume attachment identity".into(),
                ));
            }
            let volume = tx
                .query_opt(
                    "SELECT owner_key, status, generation, read_only_many, read_write_once,
                            read_write_many, backing_key
                     FROM fleet_volumes WHERE id = $1 FOR UPDATE",
                    &[&attachment.volume_id],
                )
                .await?
                .ok_or(FleetError::NotFound)?;
            if volume.get::<_, String>(0) != attachment.owner_key
                || volume.try_get::<_, Option<Uuid>>(6)? != attachment.backing_key
                || volume.get::<_, String>(1) != VolumeStatus::Available.as_str()
                || volume.get::<_, i64>(2) != u64_to_sql_i64(attachment.volume_generation)?
                || (attachment.mode == VolumeAttachmentMode::ReadOnly && !volume.get::<_, bool>(3))
                || (attachment.mode == VolumeAttachmentMode::ReadWrite
                    && !volume.get::<_, bool>(4)
                    && !volume.get::<_, bool>(5))
            {
                return Err(FleetError::Conflict(
                    "volume is unavailable, belongs to another tenant, or lacks the requested access mode"
                        .into(),
                ));
            }
            if let Some(existing) = tx
                .query_opt(
                    "SELECT device_index, owner_key, mode, volume_generation, backing_key
                     FROM fleet_vm_volume_attachments WHERE vm_id = $1 AND volume_id = $2",
                    &[&attachment.vm_id, &attachment.volume_id],
                )
                .await?
            {
                if existing.get::<_, i16>(0) != i16::from(attachment.device_index)
                    || existing.get::<_, String>(1) != attachment.owner_key
                    || existing.get::<_, String>(2) != attachment.mode.as_str()
                    || existing.get::<_, i64>(3) != u64_to_sql_i64(attachment.volume_generation)?
                    || existing.try_get::<_, Option<Uuid>>(4)? != attachment.backing_key
                {
                    return Err(FleetError::Conflict(
                        "VM volume attachment replay changed immutable properties".into(),
                    ));
                }
                continue;
            }
            let read_write_many = volume.get::<_, bool>(5);
            let conflicting: bool = !read_write_many
                && tx
                    .query_one(
                        "SELECT EXISTS(
                           SELECT 1 FROM fleet_vm_volume_attachments
                           WHERE volume_id = $1 AND ($2 = 'read_write' OR mode = 'read_write')
                         )",
                        &[&attachment.volume_id, &attachment.mode.as_str()],
                    )
                    .await?
                    .get::<_, bool>(0);
            if conflicting {
                return Err(FleetError::Conflict(
                    "read-write volume attachment is exclusive".into(),
                ));
            }
            tx.execute(
                "INSERT INTO fleet_vm_volume_attachments
                 (vm_id, volume_id, device_index, owner_key, mode, volume_generation, created_at,
                  backing_key)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
                &[
                    &attachment.vm_id,
                    &attachment.volume_id,
                    &i16::from(attachment.device_index),
                    &attachment.owner_key,
                    &attachment.mode.as_str(),
                    &u64_to_sql_i64(attachment.volume_generation)?,
                    &attachment.created_at,
                    &attachment.backing_key,
                ],
            )
            .await?;
            // A writer can change the contents, so a revision read before
            // this grant must no longer authorize a rollback over them.
            if attachment.mode == VolumeAttachmentMode::ReadWrite {
                tx.execute(
                    "UPDATE fleet_volumes SET revision = revision + 1, updated_at = $2 WHERE id = $1",
                    &[&attachment.volume_id, &attachment.created_at],
                )
                .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn volume_attachment_count(
        &self,
        owner_key: &str,
        volume_id: Uuid,
    ) -> Result<u64, FleetError> {
        let client = self.pool.get().await?;
        let count = client
            .query_one(
                "SELECT COUNT(*) FROM fleet_vm_volume_attachments
                 WHERE owner_key = $1 AND volume_id = $2",
                &[&owner_key, &volume_id],
            )
            .await?
            .get::<_, i64>(0);
        u64::try_from(count)
            .map_err(|_| FleetError::Config("negative volume attachment count".into()))
    }

    pub async fn list_vm_volume_attachments(
        &self,
        owner_key: &str,
        vm_id: Uuid,
    ) -> Result<Vec<VmVolumeAttachmentRecord>, FleetError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT vm_id, volume_id, device_index, owner_key, mode,
                        volume_generation, created_at, backing_key
                 FROM fleet_vm_volume_attachments
                 WHERE vm_id = $1 AND owner_key = $2
                 ORDER BY device_index",
                &[&vm_id, &owner_key],
            )
            .await?;
        rows.into_iter()
            .map(|row| {
                let device_index = u8::try_from(row.get::<_, i16>(2))
                    .map_err(|_| FleetError::Config("invalid fleet volume device index".into()))?;
                let mode = row.get::<_, String>(4);
                let mode = VolumeAttachmentMode::parse(&mode).ok_or_else(|| {
                    FleetError::Config(format!("invalid fleet volume attachment mode: {mode}"))
                })?;
                let generation = u64::try_from(row.get::<_, i64>(5)).map_err(|_| {
                    FleetError::Config("invalid fleet volume attachment generation".into())
                })?;
                Ok(VmVolumeAttachmentRecord {
                    vm_id: row.get(0),
                    volume_id: row.get(1),
                    device_index,
                    owner_key: row.get(3),
                    mode,
                    volume_generation: generation,
                    created_at: row.get(6),
                    backing_key: row.try_get(7)?,
                })
            })
            .collect()
    }

    /// Release only one tenant's VM bindings. VM terminal deletion also
    /// cascades these rows, but this explicit path lets a node roll back a
    /// failed local-cache bind without weakening the global fence.
    pub async fn unbind_vm_volumes(&self, owner_key: &str, vm_id: Uuid) -> Result<(), FleetError> {
        let client = self.pool.get().await?;
        client
            .execute(
                "DELETE FROM fleet_vm_volume_attachments
                 WHERE vm_id = $1 AND owner_key = $2",
                &[&vm_id, &owner_key],
            )
            .await?;
        Ok(())
    }

    /// Release a failed VM's bindings only while its row is that exact
    /// failed record (incarnation, host and revision), in one statement.
    pub async fn unbind_failed_vm_volumes(&self, vm: &VmRecord) -> Result<u64, FleetError> {
        let vm = normalize_vm_timestamps_for_postgres(vm);
        let revision = i64::try_from(vm.revision)
            .map_err(|_| FleetError::Config("VM revision exceeds PostgreSQL BIGINT".into()))?;
        let client = self.pool.get().await?;
        Ok(client
            .execute(
                "DELETE FROM fleet_vm_volume_attachments a USING fleet_vms v
                 WHERE a.vm_id = $1 AND a.owner_key = $2 AND v.id = a.vm_id
                   AND v.owner_key = $2 AND v.host_id = $3 AND v.created_at = $4
                   AND v.revision = $5 AND v.status = $6",
                &[
                    &vm.id,
                    &vm.owner_key,
                    &vm.host_id,
                    &vm.created_at,
                    &revision,
                    &VmStatus::Error.as_str(),
                ],
            )
            .await?)
    }

    /// Reserve a tenant quota slot before placement. The tenant-scoped advisory
    /// lock makes count+reserve atomic across all API nodes. Reservations expire
    /// automatically if a request is cancelled before it can release the slot.
    pub async fn reserve_vm_quota(
        &self,
        owner_key: &str,
        id: Uuid,
        max_vms: usize,
        expires_at: Timestamp,
    ) -> Result<(), FleetError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            &[&owner_key],
        )
        .await?;
        tx.execute(
            "DELETE FROM tenant_vm_reservations WHERE expires_at <= NOW()",
            &[],
        )
        .await?;
        if tx
            .query_opt(
                "SELECT 1 FROM fleet_vms WHERE id = $1
                 UNION ALL
                 SELECT 1 FROM fleet_vm_fork_operations WHERE child_vm_id = $1
                 LIMIT 1",
                &[&id],
            )
            .await?
            .is_some()
        {
            return Err(FleetError::Conflict(format!("VM {id} already exists")));
        }
        if let Some(row) = tx
            .query_opt(
                "SELECT owner_key FROM tenant_vm_reservations WHERE id = $1",
                &[&id],
            )
            .await?
        {
            let existing_owner: String = row.get(0);
            if existing_owner != owner_key {
                return Err(FleetError::Conflict(format!(
                    "VM {id} quota reservation belongs to another tenant"
                )));
            }
            // Match the single-host store: an existing reservation is a
            // conflict even for the same tenant. Treating a duplicate request
            // as success would let two admission paths share one reservation
            // and release the survivor's quota protection early.
            return Err(FleetError::Conflict(format!(
                "VM {id} already exists or is being created"
            )));
        }
        let active = tx
            .query_one(
                "SELECT
                   (SELECT COUNT(*) FROM fleet_vms
                     WHERE owner_key = $1 AND status IN ('creating','running','paused','suspended'))
                   +
                   (SELECT COUNT(*) FROM tenant_vm_reservations
                     WHERE owner_key = $1 AND expires_at > NOW())",
                &[&owner_key],
            )
            .await?
            .get::<_, i64>(0);
        if active >= i64::try_from(max_vms).unwrap_or(i64::MAX) {
            return Err(FleetError::QuotaExceeded {
                owner_key: owner_key.to_string(),
                max_vms,
            });
        }
        tx.execute(
            "INSERT INTO tenant_vm_reservations (id, owner_key, expires_at)
             VALUES ($1,$2,$3)",
            &[&id, &owner_key, &expires_at],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Atomically create or resume a source-bound fork operation and hold its
    /// tenant admission slot. The child id cannot be claimed by an unrelated
    /// create while the operation is preparing.
    pub async fn claim_fork_operation(
        &self,
        operation: &ForkOperationRecord,
        max_vms: usize,
        expires_at: Timestamp,
    ) -> Result<ForkOperationClaimOutcome, FleetError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            &[&operation.owner_key],
        )
        .await?;
        tx.execute(
            "DELETE FROM tenant_vm_reservations WHERE expires_at <= NOW()",
            &[],
        )
        .await?;

        let existing = tx
            .query_opt(
                "SELECT source_vm_id, owner_key, source_host_id, target_host_id,
                        target_boot_session_id, status, child_created_at, created_at, updated_at
                 FROM fleet_vm_fork_operations WHERE child_vm_id = $1",
                &[&operation.child_vm_id],
            )
            .await?;
        let outcome = if let Some(row) = existing.as_ref() {
            let source_vm_id: Uuid = row.get(0);
            let owner_key: String = row.get(1);
            let source_host_id: String = row.get(2);
            let target_host_id: String = row.get(3);
            let target_boot_session_id: Option<Uuid> = row.get(4);
            let status: String = row.get(5);
            if source_vm_id != operation.source_vm_id
                || owner_key != operation.owner_key
                || source_host_id != operation.source_host_id
                || target_host_id != operation.target_host_id
            {
                return Err(FleetError::Conflict(format!(
                    "fork child {} is already bound to another operation",
                    operation.child_vm_id
                )));
            }
            match ForkOperationStatus::parse(&status) {
                Some(ForkOperationStatus::Committed) => {
                    tx.commit().await?;
                    return Ok(ForkOperationClaimOutcome::Committed);
                }
                Some(ForkOperationStatus::Preparing) => {
                    if target_boot_session_id != operation.target_boot_session_id {
                        tx.execute(
                            "UPDATE fleet_vm_fork_operations
                             SET target_boot_session_id = $2, updated_at = $3
                             WHERE child_vm_id = $1 AND status = 'preparing'",
                            &[
                                &operation.child_vm_id,
                                &operation.target_boot_session_id,
                                &operation.updated_at,
                            ],
                        )
                        .await?;
                    }
                    ForkOperationClaimOutcome::Resumed
                }
                Some(ForkOperationStatus::Failed) | None => {
                    return Err(FleetError::Conflict(format!(
                        "fork child {} has invalid durable status {status}",
                        operation.child_vm_id
                    )));
                }
            }
        } else {
            if tx
                .query_opt(
                    "SELECT 1 FROM fleet_vms WHERE id = $1",
                    &[&operation.child_vm_id],
                )
                .await?
                .is_some()
            {
                return Err(FleetError::Conflict(format!(
                    "VM {} already exists",
                    operation.child_vm_id
                )));
            }
            tx.execute(
                "INSERT INTO fleet_vm_fork_operations (
                   child_vm_id, source_vm_id, owner_key, source_host_id, target_host_id,
                   target_boot_session_id, status, child_created_at, created_at, updated_at
                 ) VALUES ($1,$2,$3,$4,$5,$6,'preparing',NULL,$7,$8)",
                &[
                    &operation.child_vm_id,
                    &operation.source_vm_id,
                    &operation.owner_key,
                    &operation.source_host_id,
                    &operation.target_host_id,
                    &operation.target_boot_session_id,
                    &operation.created_at,
                    &operation.updated_at,
                ],
            )
            .await?;
            ForkOperationClaimOutcome::New
        };

        let resumed_after_restart = existing
            .as_ref()
            .map(|row| row.get::<_, Option<Uuid>>(4) != operation.target_boot_session_id)
            .unwrap_or(false);
        if let Some(row) = tx
            .query_opt(
                "SELECT owner_key FROM tenant_vm_reservations WHERE id = $1",
                &[&operation.child_vm_id],
            )
            .await?
        {
            let existing_owner: String = row.get(0);
            if existing_owner != operation.owner_key {
                return Err(FleetError::Conflict(format!(
                    "VM {} reservation belongs to another tenant",
                    operation.child_vm_id
                )));
            }
            if outcome == ForkOperationClaimOutcome::Resumed && !resumed_after_restart {
                tx.commit().await?;
                return Ok(ForkOperationClaimOutcome::InProgress);
            }
            tx.execute(
                "UPDATE tenant_vm_reservations SET expires_at = $2 WHERE id = $1",
                &[&operation.child_vm_id, &expires_at],
            )
            .await?;
        } else if tx
            .query_opt(
                "SELECT 1 FROM fleet_vms WHERE id = $1",
                &[&operation.child_vm_id],
            )
            .await?
            .is_none()
        {
            let active = tx
                .query_one(
                    "SELECT
                       (SELECT COUNT(*) FROM fleet_vms
                         WHERE owner_key = $1 AND status IN ('creating','running','paused','suspended'))
                       +
                       (SELECT COUNT(*) FROM tenant_vm_reservations
                         WHERE owner_key = $1 AND expires_at > NOW())",
                    &[&operation.owner_key],
                )
                .await?
                .get::<_, i64>(0);
            if active >= i64::try_from(max_vms).unwrap_or(i64::MAX) {
                return Err(FleetError::QuotaExceeded {
                    owner_key: operation.owner_key.clone(),
                    max_vms,
                });
            }
            tx.execute(
                "INSERT INTO tenant_vm_reservations (id, owner_key, expires_at)
                 VALUES ($1,$2,$3)",
                &[&operation.child_vm_id, &operation.owner_key, &expires_at],
            )
            .await?;
        }
        tx.commit().await?;
        Ok(outcome)
    }

    pub async fn get_fork_operation(
        &self,
        child_vm_id: Uuid,
    ) -> Result<Option<ForkOperationRecord>, FleetError> {
        let client = self.pool.get().await?;
        let Some(row) = client
            .query_opt(
                "SELECT source_vm_id, owner_key, source_host_id, target_host_id,
                        target_boot_session_id, status, child_created_at, created_at, updated_at
                 FROM fleet_vm_fork_operations WHERE child_vm_id = $1",
                &[&child_vm_id],
            )
            .await?
        else {
            return Ok(None);
        };
        let status: String = row.get(5);
        let status = ForkOperationStatus::parse(&status).ok_or_else(|| {
            FleetError::Conflict(format!(
                "fork child {child_vm_id} has invalid durable status {status}"
            ))
        })?;
        Ok(Some(ForkOperationRecord {
            child_vm_id,
            source_vm_id: row.get(0),
            owner_key: row.get(1),
            source_host_id: row.get(2),
            target_host_id: row.get(3),
            target_boot_session_id: row.get(4),
            status,
            child_created_at: row.get(6),
            created_at: row.get(7),
            updated_at: row.get(8),
        }))
    }

    pub async fn commit_fork_operation(
        &self,
        child_vm_id: Uuid,
        source_vm_id: Uuid,
        owner_key: &str,
        child_created_at: Timestamp,
        updated_at: Timestamp,
    ) -> Result<(), FleetError> {
        let child_created_at = normalize_timestamp_for_postgres(child_created_at);
        let updated_at = normalize_timestamp_for_postgres(updated_at);
        let client = self.pool.get().await?;
        let changed = client
            .execute(
                "UPDATE fleet_vm_fork_operations
                 SET status = 'committed', child_created_at = $4, updated_at = $5
                 WHERE child_vm_id = $1 AND source_vm_id = $2 AND owner_key = $3
                   AND (status = 'preparing'
                        OR (status = 'committed' AND child_created_at = $4))",
                &[
                    &child_vm_id,
                    &source_vm_id,
                    &owner_key,
                    &child_created_at,
                    &updated_at,
                ],
            )
            .await?;
        if changed != 1 {
            return Err(FleetError::Conflict(format!(
                "fork child {child_vm_id} operation changed concurrently"
            )));
        }
        Ok(())
    }

    pub async fn release_vm_quota(&self, owner_key: &str, id: Uuid) -> Result<(), FleetError> {
        let client = self.pool.get().await?;
        client
            .execute(
                "DELETE FROM tenant_vm_reservations WHERE id = $1 AND owner_key = $2",
                &[&id, &owner_key],
            )
            .await?;
        Ok(())
    }

    pub async fn upsert_execution(
        &self,
        exec: &ExecutionRecord,
        owner_key: &str,
        api_key_id: &str,
        host_id: &str,
    ) -> Result<(), FleetError> {
        let client = self.pool.get().await?;
        let updated = client
            .execute(
                "INSERT INTO fleet_executions (
                   id, vm_id, owner_key, api_key_id, host_id, command, timeout_ms, status,
                   exit_code, stdout, stderr, duration_ms, error, created_at, updated_at, vm_created_at
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
                 ON CONFLICT (id) DO UPDATE SET
                   status = EXCLUDED.status,
                   exit_code = EXCLUDED.exit_code,
                   stdout = EXCLUDED.stdout,
                   stderr = EXCLUDED.stderr,
                   duration_ms = EXCLUDED.duration_ms,
                   error = EXCLUDED.error,
                   updated_at = EXCLUDED.updated_at
                 WHERE fleet_executions.owner_key = EXCLUDED.owner_key
                   AND fleet_executions.vm_id = EXCLUDED.vm_id
                   AND fleet_executions.vm_created_at IS NOT DISTINCT FROM EXCLUDED.vm_created_at
                   AND fleet_executions.updated_at <= EXCLUDED.updated_at",
                &[
                    &exec.id,
                    &exec.vm_id,
                    &owner_key,
                    &api_key_id,
                    &host_id,
                    &exec.command,
                    &u64_to_sql_i64(exec.timeout_ms)?,
                    &exec.status.as_str(),
                    &exec.exit_code,
                    &exec.stdout,
                    &exec.stderr,
                    &exec
                        .duration_ms
                        .map(i64::try_from)
                        .transpose()
                        .map_err(|e| {
                            FleetError::Config(format!(
                                "execution duration exceeds PostgreSQL BIGINT: {e}"
                            ))
                        })?,
                    &exec.error,
                    &exec.created_at,
                    &exec.updated_at,
                    &exec.vm_created_at,
                ],
            )
            .await?;
        if updated == 0 {
            return Err(FleetError::Conflict(format!(
                "execution {} was modified by another owner or a newer transition",
                exec.id
            )));
        }
        Ok(())
    }

    pub async fn get_execution(
        &self,
        id: Uuid,
    ) -> Result<Option<FleetExecutionRecord>, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, vm_id, owner_key, api_key_id, host_id, command, timeout_ms,
                        status, exit_code, stdout, stderr, duration_ms, error, created_at, updated_at, vm_created_at
                   FROM fleet_executions WHERE id = $1",
                &[&id],
            )
            .await?;
        row.as_ref().map(row_to_execution).transpose()
    }

    /// Prune bounded batches from the authoritative output store. Row locks
    /// serialize with terminal updates; SKIP LOCKED allows concurrent node GC.
    pub async fn prune_finished_executions(
        &self,
        cutoff: Timestamp,
        limit: usize,
    ) -> Result<usize, FleetError> {
        let client = self.pool.get().await?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let deleted = client
            .execute(
                "WITH expired AS (
               SELECT id FROM fleet_executions
                WHERE updated_at < $1 AND status IN ('completed','failed')
                ORDER BY updated_at LIMIT $2 FOR UPDATE SKIP LOCKED
             ) DELETE FROM fleet_executions WHERE id IN (SELECT id FROM expired)",
                &[&cutoff, &limit],
            )
            .await?;
        Ok(deleted as usize)
    }

    pub async fn fail_incomplete_executions_for_host(
        &self,
        host_id: &str,
        reason: &str,
    ) -> Result<u64, FleetError> {
        let client = self.pool.get().await?;
        Ok(client
            .execute(
                "UPDATE fleet_executions
                    SET status = 'failed', error = $2, updated_at = NOW()
                  WHERE host_id = $1 AND status IN ('pending','running')",
                &[&host_id, &reason],
            )
            .await?)
    }

    pub async fn healthcheck(&self) -> Result<(), FleetError> {
        let client = self.pool.get().await?;
        client.query_one("SELECT 1", &[]).await?;
        Ok(())
    }

    pub async fn insert_share_for_vm(
        &self,
        share: &ShareRecord,
        vm: &VmRecord,
    ) -> Result<(), FleetError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let vm = normalize_vm_timestamps_for_postgres(vm);
        let current = tx
            .query_opt(
                "SELECT id FROM fleet_vms
             WHERE id = $1 AND created_at = $2 AND owner_key = $3 AND status = 'running'
             FOR UPDATE",
                &[&share.vm_id, &vm.created_at, &share.owner_key],
            )
            .await?;
        if vm.id != share.vm_id || current.is_none() {
            return Err(FleetError::ShareTargetChanged);
        }
        let revoked_at = share.revoked_at.as_ref().map(Timestamp::to_rfc3339);
        let created_at = share.created_at.to_rfc3339();
        let updated_at = share.updated_at.to_rfc3339();
        tx.execute(
            "INSERT INTO fleet_shares (
                   id, slug, owner_key, vm_id, guest_port, visibility, token_version, revoked_at,
                   created_at, updated_at
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            &[
                &share.id,
                &share.slug,
                &share.owner_key,
                &share.vm_id,
                &(i32::from(share.guest_port)),
                &share_visibility_as_str(share.visibility),
                &u64_to_sql_i64(share.token_version)?,
                &revoked_at,
                &created_at,
                &updated_at,
            ],
        )
        .await
        .map_err(share_insert_error_from_postgres)?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn insert_share(&self, share: &ShareRecord) -> Result<(), FleetError> {
        let client = self.pool.get().await?;
        let revoked_at = share.revoked_at.as_ref().map(Timestamp::to_rfc3339);
        let created_at = share.created_at.to_rfc3339();
        let updated_at = share.updated_at.to_rfc3339();
        client
            .execute(
                "INSERT INTO fleet_shares (
                   id, slug, owner_key, vm_id, guest_port, visibility, token_version, revoked_at,
                   created_at, updated_at
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                &[
                    &share.id,
                    &share.slug,
                    &share.owner_key,
                    &share.vm_id,
                    &(i32::from(share.guest_port)),
                    &share_visibility_as_str(share.visibility),
                    &u64_to_sql_i64(share.token_version)?,
                    &revoked_at,
                    &created_at,
                    &updated_at,
                ],
            )
            .await
            .map_err(share_insert_error_from_postgres)?;
        Ok(())
    }

    pub async fn get_share(&self, id: Uuid) -> Result<Option<ShareRecord>, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, slug, owner_key, vm_id, guest_port, visibility, token_version,
                        revoked_at, created_at, updated_at
                 FROM fleet_shares WHERE id = $1",
                &[&id],
            )
            .await?;
        row.map(|row| row_to_share(&row)).transpose()
    }

    pub async fn get_share_by_slug(&self, slug: &str) -> Result<Option<ShareRecord>, FleetError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, slug, owner_key, vm_id, guest_port, visibility, token_version,
                        revoked_at, created_at, updated_at
                 FROM fleet_shares WHERE slug = $1",
                &[&slug],
            )
            .await?;
        row.map(|row| row_to_share(&row)).transpose()
    }

    pub async fn list_shares(&self, owner_key: &str) -> Result<Vec<ShareRecord>, FleetError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, slug, owner_key, vm_id, guest_port, visibility, token_version,
                        revoked_at, created_at, updated_at
                 FROM fleet_shares WHERE owner_key = $1 ORDER BY created_at DESC",
                &[&owner_key],
            )
            .await?;
        rows.iter().map(row_to_share).collect()
    }

    pub async fn update_share(&self, share: &ShareRecord) -> Result<(), FleetError> {
        let client = self.pool.get().await?;
        let revoked_at = share.revoked_at.as_ref().map(Timestamp::to_rfc3339);
        let updated_at = share.updated_at.to_rfc3339();
        let updated = client
            .execute(
                "UPDATE fleet_shares SET
                   slug = $2, vm_id = $3, guest_port = $4, visibility = $5, token_version = $6,
                   revoked_at = $7, updated_at = $8
                 WHERE id = $1",
                &[
                    &share.id,
                    &share.slug,
                    &share.vm_id,
                    &(i32::from(share.guest_port)),
                    &share_visibility_as_str(share.visibility),
                    &u64_to_sql_i64(share.token_version)?,
                    &revoked_at,
                    &updated_at,
                ],
            )
            .await
            .map_err(fleet_error_from_postgres)?;
        if updated == 0 {
            return Err(FleetError::NotFound);
        }
        Ok(())
    }

    /// Update an active share only when it still has the version read by the
    /// caller. This protects token rotation and terminal revocation from
    /// concurrent writers across taritd nodes.
    pub async fn update_share_for_vm_if_current(
        &self,
        share: &ShareRecord,
        expected_token_version: u64,
        vm: &VmRecord,
    ) -> Result<(), FleetError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let vm = normalize_vm_timestamps_for_postgres(vm);
        let current = tx
            .query_opt(
                "SELECT id FROM fleet_vms
             WHERE id = $1 AND created_at = $2 AND owner_key = $3 AND status = 'running'
             FOR UPDATE",
                &[&share.vm_id, &vm.created_at, &share.owner_key],
            )
            .await?;
        if vm.id != share.vm_id || current.is_none() {
            return Err(FleetError::ShareTargetChanged);
        }
        let revoked_at = share.revoked_at.as_ref().map(Timestamp::to_rfc3339);
        let updated_at = share.updated_at.to_rfc3339();
        let updated = tx
            .execute(
                "UPDATE fleet_shares SET
                   slug = $2, vm_id = $3, guest_port = $4, visibility = $5, token_version = $6,
                   revoked_at = $7, updated_at = $8
                  WHERE id = $1 AND token_version = $9 AND revoked_at IS NULL",
                &[
                    &share.id,
                    &share.slug,
                    &share.vm_id,
                    &(i32::from(share.guest_port)),
                    &share_visibility_as_str(share.visibility),
                    &u64_to_sql_i64(share.token_version)?,
                    &revoked_at,
                    &updated_at,
                    &u64_to_sql_i64(expected_token_version)?,
                ],
            )
            .await
            .map_err(fleet_error_from_postgres)?;
        if updated == 0 {
            return Err(FleetError::Conflict(
                "share was modified or revoked concurrently".into(),
            ));
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn update_share_if_current(
        &self,
        share: &ShareRecord,
        expected_token_version: u64,
    ) -> Result<(), FleetError> {
        let client = self.pool.get().await?;
        let revoked_at = share.revoked_at.as_ref().map(Timestamp::to_rfc3339);
        let updated_at = share.updated_at.to_rfc3339();
        let updated = client
            .execute(
                "UPDATE fleet_shares SET
                   slug = $2, vm_id = $3, guest_port = $4, visibility = $5, token_version = $6,
                   revoked_at = $7, updated_at = $8
                  WHERE id = $1 AND token_version = $9 AND revoked_at IS NULL",
                &[
                    &share.id,
                    &share.slug,
                    &share.vm_id,
                    &(i32::from(share.guest_port)),
                    &share_visibility_as_str(share.visibility),
                    &u64_to_sql_i64(share.token_version)?,
                    &revoked_at,
                    &updated_at,
                    &u64_to_sql_i64(expected_token_version)?,
                ],
            )
            .await
            .map_err(fleet_error_from_postgres)?;
        if updated == 0 {
            return Err(FleetError::Conflict(
                "share was modified or revoked concurrently".into(),
            ));
        }
        Ok(())
    }

    /// Try to become (or renew being) the single autoscaler leader via a lease
    /// row. Succeeds if we already hold the lease or the current lease expired.
    /// Lease-based election tolerates a connection pool (unlike session advisory
    /// locks) and self-heals on leader death after `ttl_secs`.
    pub async fn try_acquire_leader(
        &self,
        node_id: &str,
        ttl_secs: i64,
    ) -> Result<bool, FleetError> {
        let client = self.pool.get().await?;
        let rows = client
            .execute(
                "INSERT INTO fleet_leader (id, leader_id, expires_at)
                 VALUES (1, $1, now() + ($2 || ' seconds')::interval)
                 ON CONFLICT (id) DO UPDATE
                   SET leader_id = EXCLUDED.leader_id, expires_at = EXCLUDED.expires_at
                   WHERE fleet_leader.leader_id = $1 OR fleet_leader.expires_at < now()",
                &[&node_id, &ttl_secs.to_string()],
            )
            .await?;
        Ok(rows > 0)
    }

    /// Append usage stats to the primary store. Idempotent: a re-sent batch is
    /// ignored via the `(vm_id, kind, window_end)` unique constraint, so the
    /// write-behind flusher can retry safely.
    pub async fn insert_usage_events(&self, events: &[UsageEvent]) -> Result<(), FleetError> {
        if events.is_empty() {
            return Ok(());
        }
        let client = self.pool.get().await?;
        for e in events {
            let kind = e.kind.as_str();
            client
                .execute(
                    "INSERT INTO usage_events
                       (id, api_key_id, owner_key, host_id, vm_id, kind, seconds, duration_ms, window_start, window_end, created_at, memory_mib, vcpus)
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
                     ON CONFLICT (vm_id, kind, window_end) DO NOTHING",
                    &[
                        &e.id,
                        &e.api_key_id,
                        &e.owner_key,
                        &e.host_id,
                        &e.vm_id,
                        &kind,
                        &e.seconds,
                        &e.duration_ms,
                        &e.window_start,
                        &e.window_end,
                        &e.created_at,
                        &e.memory_mib.map(u64_to_sql_i64).transpose()?,
                        &e.vcpus.map(i32::from),
                    ],
                )
                .await?;
        }
        Ok(())
    }

    /// Append audit events to the primary store. Idempotent on the event id.
    pub async fn insert_audit_events(&self, events: &[AuditEvent]) -> Result<(), FleetError> {
        if events.is_empty() {
            return Ok(());
        }
        let client = self.pool.get().await?;
        for e in events {
            client
                .execute(
                    "INSERT INTO audit_events
                       (id, api_key_id, owner_key, host_id, vm_id, action, outcome, detail, created_at)
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
                     ON CONFLICT (id) DO NOTHING",
                    &[
                        &e.id,
                        &e.api_key_id,
                        &e.owner_key,
                        &e.host_id,
                        &e.vm_id,
                        &e.action,
                        &e.outcome,
                        &e.detail,
                        &e.created_at,
                    ],
                )
                .await?;
        }
        Ok(())
    }

    /// Aggregate usage stats per API key over `[from, to)`. Pass `api_key_id` to
    /// scope to one key, or `None` for every key.
    pub async fn usage_summary(
        &self,
        filter: UsageFilter<'_>,
        from: Timestamp,
        to: Timestamp,
    ) -> Result<Vec<UsageSummary>, FleetError> {
        let client = self.pool.get().await?;
        // Without per_vm every VM shares the NULL group.
        let rows = client
            .query(
                "SELECT api_key_id, owner_key, CASE WHEN $5 THEN vm_id END AS vm,
                   COALESCE(SUM(seconds) FILTER (WHERE kind='vm_runtime'), 0)::double precision AS vm_runtime_seconds,
                   COUNT(*) FILTER (WHERE kind='exec') AS exec_count,
                   COALESCE(SUM(duration_ms) FILTER (WHERE kind='exec'), 0)::bigint AS exec_duration_ms,
                   COALESCE(SUM(seconds * vcpus) FILTER (WHERE kind='vm_runtime'), 0)::double precision,
                   COALESCE(SUM(seconds * memory_mib) FILTER (WHERE kind='vm_runtime'), 0)::double precision,
                   COALESCE(SUM(seconds) FILTER (WHERE kind='vm_runtime' AND (vcpus IS NULL OR memory_mib IS NULL)), 0)::double precision
                 FROM usage_events
                 WHERE window_end >= $2 AND window_end < $3
                   AND ($1::text IS NULL OR api_key_id = $1)
                   AND ($4::uuid IS NULL OR vm_id = $4)
                 GROUP BY api_key_id, owner_key, vm
                 ORDER BY api_key_id, vm",
                &[&filter.api_key_id, &from, &to, &filter.vm_id, &filter.per_vm],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| UsageSummary {
                api_key_id: r.get(0),
                owner_key: r.get(1),
                vm_id: r.get(2),
                vm_runtime_seconds: r.get(3),
                exec_count: r.get(4),
                exec_duration_ms: r.get(5),
                vcpu_seconds: r.get(6),
                memory_mib_seconds: r.get(7),
                unshaped_runtime_seconds: r.get(8),
            })
            .collect())
    }

    /// List recent audit events, newest first. Optionally scope to one API key
    /// and/or one VM.
    pub async fn list_audit(
        &self,
        api_key_id: Option<&str>,
        vm_id: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<AuditEvent>, FleetError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, api_key_id, owner_key, host_id, vm_id, action, outcome, detail, created_at
                 FROM audit_events
                 WHERE ($1::text IS NULL OR api_key_id = $1)
                   AND ($2::uuid IS NULL OR vm_id = $2)
                 ORDER BY created_at DESC
                 LIMIT $3",
                &[&api_key_id, &vm_id, &limit],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| AuditEvent {
                id: r.get(0),
                api_key_id: r.get(1),
                owner_key: r.get(2),
                host_id: r.get(3),
                vm_id: r.get(4),
                action: r.get(5),
                outcome: r.get(6),
                detail: r.get(7),
                created_at: r.get(8),
            })
            .collect())
    }
}

const FLEET_SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS fleet_vm_env (
  vm_id UUID PRIMARY KEY,
  owner_key TEXT NOT NULL,
  env_json TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS fleet_vm_labels (
  vm_id UUID PRIMARY KEY,
  owner_key TEXT NOT NULL,
  labels_json TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS fleet_vm_labels_owner ON fleet_vm_labels (owner_key);
CREATE TABLE IF NOT EXISTS fleet_hosts (
  host_id TEXT PRIMARY KEY,
  boot_session_id UUID,
  peer_certificate_sha256 TEXT,
  rpc_addr TEXT,
  sandbox_count BIGINT NOT NULL DEFAULT 0,
  free_vcpus BIGINT NOT NULL DEFAULT 0,
  free_memory_mib BIGINT NOT NULL DEFAULT 0,
  healthy BOOLEAN NOT NULL DEFAULT TRUE,
  last_heartbeat TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE fleet_hosts ADD COLUMN IF NOT EXISTS boot_session_id UUID;
ALTER TABLE fleet_hosts ADD COLUMN IF NOT EXISTS required_hook_session UUID;
-- The boot session that serves the owner routes v0.2.0 lacks; NULL for a
-- v0.2.0 writer, and stale once another process heartbeats for the host.
ALTER TABLE fleet_hosts ADD COLUMN IF NOT EXISTS sandbox_routes_session UUID;
ALTER TABLE fleet_hosts ADD COLUMN IF NOT EXISTS peer_certificate_sha256 TEXT;
-- Operator-owned: set by 'taritd node cordon', never by heartbeats, so a
-- cordon survives restarts of the node it applies to.
ALTER TABLE fleet_hosts ADD COLUMN IF NOT EXISTS schedulable BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE fleet_hosts ADD COLUMN IF NOT EXISTS cordon_reason TEXT;
CREATE TABLE IF NOT EXISTS fleet_snapshots (
  snapshot_id UUID PRIMARY KEY,
  host_id TEXT NOT NULL,
  owner_key TEXT NOT NULL,
  snapshot_path TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);
-- Existing locators lack an ephemeral/durable discriminator. Preserve them
-- conservatively; explicit snapshot deletion still retires their artifacts.
ALTER TABLE fleet_snapshots ADD COLUMN IF NOT EXISTS retain_artifact BOOLEAN NOT NULL DEFAULT TRUE;
CREATE INDEX IF NOT EXISTS fleet_snapshots_owner ON fleet_snapshots(owner_key, created_at DESC);
CREATE TABLE IF NOT EXISTS fleet_artifacts (
  artifact_id UUID PRIMARY KEY,
  owner_key TEXT NOT NULL,
  host_id TEXT NOT NULL,
  storage_locator TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL CHECK (kind IN ('vm_snapshot','memory','disk','kernel','rootfs','agent')),
  status TEXT NOT NULL CHECK (status IN ('staging','available','deleting','corrupt')),
  content_digest TEXT NOT NULL,
  size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
  immutable_image_digest TEXT NOT NULL,
  agent_digest TEXT NOT NULL,
  boot_manifest_digest TEXT NOT NULL,
  parent_artifact_id UUID REFERENCES fleet_artifacts(artifact_id) ON DELETE RESTRICT,
  source_vm_id UUID,
  creation_revision BIGINT NOT NULL CHECK (creation_revision > 0),
  integrity_manifest_digest TEXT NOT NULL,
  chunk_size_bytes BIGINT NOT NULL CHECK (chunk_size_bytes > 0),
  chunk_count BIGINT NOT NULL CHECK (chunk_count > 0),
  replication_state TEXT NOT NULL CHECK (replication_state IN ('pending','ready','degraded')),
  reference_count BIGINT NOT NULL DEFAULT 0 CHECK (reference_count >= 0),
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);
ALTER TABLE fleet_artifacts ADD COLUMN IF NOT EXISTS boot_manifest_digest TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS fleet_artifacts_owner_created
  ON fleet_artifacts(owner_key, created_at DESC);
CREATE INDEX IF NOT EXISTS fleet_artifacts_parent
  ON fleet_artifacts(parent_artifact_id);
CREATE TABLE IF NOT EXISTS fleet_artifact_replicas (
  artifact_id UUID NOT NULL REFERENCES fleet_artifacts(artifact_id) ON DELETE CASCADE,
  owner_key TEXT NOT NULL,
  host_id TEXT NOT NULL,
  failure_domain TEXT NOT NULL,
  storage_locator TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK (status IN ('staging','available','corrupt','deleting')),
  content_digest TEXT NOT NULL,
  size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
  integrity_manifest_digest TEXT NOT NULL,
  verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (artifact_id, host_id)
);
CREATE INDEX IF NOT EXISTS fleet_artifact_replicas_artifact_status
  ON fleet_artifact_replicas(artifact_id, status);
CREATE INDEX IF NOT EXISTS fleet_artifact_replicas_failure_domain
  ON fleet_artifact_replicas(failure_domain, status);
CREATE TABLE IF NOT EXISTS fleet_artifact_repair_leases (
  artifact_id UUID PRIMARY KEY REFERENCES fleet_artifacts(artifact_id) ON DELETE CASCADE,
  holder_host_id TEXT NOT NULL,
  holder_boot_session_id UUID NOT NULL,
  lease_token UUID NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS fleet_artifact_repair_leases_expiry
  ON fleet_artifact_repair_leases(expires_at);
INSERT INTO fleet_artifact_replicas (
  artifact_id, owner_key, host_id, failure_domain, storage_locator, status,
  content_digest, size_bytes, integrity_manifest_digest, verified_at, created_at, updated_at
)
SELECT artifact_id, owner_key, host_id, host_id, storage_locator,
       CASE status WHEN 'available' THEN 'available' WHEN 'corrupt' THEN 'corrupt'
                   WHEN 'deleting' THEN 'deleting' ELSE 'staging' END,
       content_digest, size_bytes, integrity_manifest_digest,
       CASE WHEN status = 'available' THEN updated_at ELSE NULL END, created_at, updated_at
FROM fleet_artifacts
ON CONFLICT (artifact_id, host_id) DO NOTHING;
CREATE TABLE IF NOT EXISTS fleet_branches (
  branch_id UUID PRIMARY KEY,
  owner_key TEXT NOT NULL,
  name TEXT NOT NULL,
  head_artifact_id UUID NOT NULL REFERENCES fleet_artifacts(artifact_id) ON DELETE RESTRICT,
  source_vm_id UUID,
  source_branch_id UUID REFERENCES fleet_branches(branch_id) ON DELETE SET NULL,
  revision BIGINT NOT NULL CHECK (revision > 0),
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  UNIQUE(owner_key, name)
);
CREATE INDEX IF NOT EXISTS fleet_branches_owner_created
  ON fleet_branches(owner_key, created_at DESC);
CREATE INDEX IF NOT EXISTS fleet_branches_head
  ON fleet_branches(head_artifact_id);
CREATE TABLE IF NOT EXISTS fleet_vms (
  id UUID PRIMARY KEY,
  host_id TEXT NOT NULL,
  owner_key TEXT,
  api_key_id TEXT,
  status TEXT NOT NULL,
  revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
  startup_path TEXT,
  memory_mib BIGINT NOT NULL,
  vcpus SMALLINT NOT NULL,
  kernel_path TEXT NOT NULL,
  rootfs_path TEXT,
  rootfs_read_only BOOLEAN NOT NULL DEFAULT FALSE,
  cmdline TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  generation BIGINT NOT NULL DEFAULT 1 CHECK (generation > 0)
);
CREATE TABLE IF NOT EXISTS fleet_vm_fork_operations (
  child_vm_id UUID PRIMARY KEY,
  source_vm_id UUID NOT NULL,
  owner_key TEXT NOT NULL,
  source_host_id TEXT NOT NULL,
  target_host_id TEXT NOT NULL,
  target_boot_session_id UUID,
  status TEXT NOT NULL CHECK (status IN ('preparing','committed')),
  child_created_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS fleet_vm_fork_operations_source
  ON fleet_vm_fork_operations(owner_key, source_vm_id);
CREATE TABLE IF NOT EXISTS fleet_hibernations (
  vm_id UUID PRIMARY KEY REFERENCES fleet_vms(id) ON DELETE CASCADE,
  owner_key TEXT NOT NULL,
  artifact_id UUID NOT NULL REFERENCES fleet_artifacts(artifact_id) ON DELETE RESTRICT,
  policy_revision BIGINT NOT NULL CHECK (policy_revision > 0),
  allowlist_json TEXT NOT NULL,
  allow_existing BOOLEAN NOT NULL,
  policy_created_at TIMESTAMPTZ NOT NULL,
  policy_updated_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);
ALTER TABLE fleet_hibernations ADD COLUMN IF NOT EXISTS idle_timeout_secs BIGINT;
CREATE INDEX IF NOT EXISTS fleet_hibernations_owner
  ON fleet_hibernations(owner_key, updated_at DESC);
CREATE INDEX IF NOT EXISTS fleet_hibernations_artifact
  ON fleet_hibernations(artifact_id);
CREATE TABLE IF NOT EXISTS fleet_volumes (
  id UUID PRIMARY KEY,
  owner_key TEXT NOT NULL,
  name TEXT NOT NULL,
  provider TEXT NOT NULL,
  storage_class TEXT NOT NULL CHECK (storage_class IN ('block','filesystem','object')),
  size_bytes BIGINT NOT NULL CHECK (size_bytes > 0),
  status TEXT NOT NULL CHECK (status IN ('creating','available','copying','deleting','error')),
  read_only_many BOOLEAN NOT NULL,
  read_write_once BOOLEAN NOT NULL,
  read_write_many BOOLEAN NOT NULL,
  snapshots BOOLEAN NOT NULL,
  clones BOOLEAN NOT NULL,
  host_id TEXT,
  region TEXT,
  zone TEXT,
  generation BIGINT NOT NULL CHECK (generation > 0),
  revision BIGINT NOT NULL CHECK (revision > 0),
  last_error TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  UNIQUE(owner_key, name)
);
CREATE INDEX IF NOT EXISTS fleet_volumes_owner_created
  ON fleet_volumes(owner_key, created_at, id);
CREATE TABLE IF NOT EXISTS fleet_vm_volume_attachments (
  vm_id UUID NOT NULL REFERENCES fleet_vms(id) ON DELETE CASCADE,
  volume_id UUID NOT NULL REFERENCES fleet_volumes(id) ON DELETE RESTRICT,
  device_index SMALLINT NOT NULL CHECK (device_index BETWEEN 0 AND 14),
  owner_key TEXT NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('read_only','read_write')),
  volume_generation BIGINT NOT NULL CHECK (volume_generation > 0),
  created_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (vm_id, volume_id),
  UNIQUE (vm_id, device_index)
);
DROP INDEX IF EXISTS fleet_volume_single_writer;
CREATE INDEX IF NOT EXISTS fleet_volume_writer_lookup
  ON fleet_vm_volume_attachments(volume_id) WHERE mode = 'read_write';
CREATE INDEX IF NOT EXISTS fleet_volume_attachments_owner_volume
  ON fleet_vm_volume_attachments(owner_key, volume_id);
CREATE TABLE IF NOT EXISTS fleet_vm_artifact_refs (
  vm_id UUID PRIMARY KEY,
  owner_key TEXT NOT NULL,
  artifact_id UUID NOT NULL REFERENCES fleet_artifacts(artifact_id) ON DELETE RESTRICT,
  vm_created_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS fleet_vm_artifact_refs_artifact
  ON fleet_vm_artifact_refs(artifact_id);
CREATE TABLE IF NOT EXISTS fleet_leader (
  id INT PRIMARY KEY,
  leader_id TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS fleet_shares (
  id UUID PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  owner_key TEXT NOT NULL,
  vm_id UUID NOT NULL,
  guest_port INTEGER NOT NULL CHECK (guest_port BETWEEN 1 AND 65535),
  visibility TEXT NOT NULL CHECK (visibility IN ('public', 'private')),
  token_version BIGINT NOT NULL DEFAULT 0,
  revoked_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS fleet_shares_owner ON fleet_shares (owner_key, created_at DESC);
CREATE INDEX IF NOT EXISTS fleet_shares_vm ON fleet_shares (vm_id);
CREATE TABLE IF NOT EXISTS usage_events (
  id UUID PRIMARY KEY,
  api_key_id TEXT NOT NULL,
  owner_key TEXT NOT NULL,
  host_id TEXT NOT NULL,
  vm_id UUID NOT NULL,
  kind TEXT NOT NULL,
  seconds DOUBLE PRECISION,
  duration_ms BIGINT,
  window_start TIMESTAMPTZ NOT NULL,
  window_end TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT usage_events_dedupe UNIQUE (vm_id, kind, window_end)
);
CREATE INDEX IF NOT EXISTS usage_events_key_time ON usage_events (api_key_id, window_end);
CREATE TABLE IF NOT EXISTS audit_events (
  id UUID PRIMARY KEY,
  api_key_id TEXT NOT NULL,
  owner_key TEXT NOT NULL,
  host_id TEXT NOT NULL,
  vm_id UUID,
  action TEXT NOT NULL,
  outcome TEXT NOT NULL,
  detail TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS audit_events_key_time ON audit_events (api_key_id, created_at DESC);
CREATE INDEX IF NOT EXISTS audit_events_vm ON audit_events (vm_id);
CREATE TABLE IF NOT EXISTS tenant_vm_reservations (
  id UUID PRIMARY KEY,
  owner_key TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS tenant_vm_reservations_owner_expiry
  ON tenant_vm_reservations (owner_key, expires_at);
CREATE TABLE IF NOT EXISTS fleet_executions (
  id UUID PRIMARY KEY,
  vm_id UUID NOT NULL,
  owner_key TEXT NOT NULL,
  api_key_id TEXT NOT NULL,
  host_id TEXT NOT NULL,
  command TEXT NOT NULL,
  timeout_ms BIGINT NOT NULL CHECK (timeout_ms >= 0),
  status TEXT NOT NULL CHECK (status IN ('pending','running','completed','failed')),
  exit_code INTEGER,
  stdout TEXT,
  stderr TEXT,
  duration_ms BIGINT,
  error TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS fleet_executions_owner_time
  ON fleet_executions (owner_key, created_at DESC);
CREATE INDEX IF NOT EXISTS fleet_executions_host_status
  ON fleet_executions (host_id, status);
CREATE INDEX IF NOT EXISTS fleet_executions_finished_updated
  ON fleet_executions (updated_at) WHERE status IN ('completed','failed');
";

const VOLUME_COLUMNS: &str = "id, owner_key, name, provider, storage_class, size_bytes, status,
  read_only_many, read_write_once, read_write_many, snapshots, clones,
  host_id, region, zone, generation, revision, last_error, created_at, updated_at,
  init_fingerprint, backing_key";

fn row_to_volume(row: &tokio_postgres::Row) -> Result<VolumeRecord, FleetError> {
    let storage_class: String = row.get(4);
    let status: String = row.get(6);
    Ok(VolumeRecord {
        id: row.get(0),
        owner_key: row.get(1),
        name: row.get(2),
        provider: row.get(3),
        storage_class: VolumeStorageClass::parse(&storage_class).ok_or_else(|| {
            FleetError::Config(format!("invalid volume storage class: {storage_class}"))
        })?,
        size_bytes: u64::try_from(row.get::<_, i64>(5))
            .map_err(|_| FleetError::Config("negative volume size".into()))?,
        status: VolumeStatus::parse(&status)
            .ok_or_else(|| FleetError::Config(format!("invalid volume status: {status}")))?,
        capabilities: VolumeCapabilities {
            read_only_many: row.get(7),
            read_write_once: row.get(8),
            read_write_many: row.get(9),
            snapshots: row.get(10),
            clones: row.get(11),
        },
        host_id: row.get(12),
        region: row.get(13),
        zone: row.get(14),
        generation: u64::try_from(row.get::<_, i64>(15))
            .map_err(|_| FleetError::Config("invalid volume generation".into()))?,
        revision: u64::try_from(row.get::<_, i64>(16))
            .map_err(|_| FleetError::Config("invalid volume revision".into()))?,
        last_error: row.get(17),
        created_at: row.get(18),
        updated_at: row.get(19),
        init_fingerprint: row.get(20),
        backing_key: row.try_get(21)?,
    })
}

fn same_immutable_volume(left: &VolumeRecord, right: &VolumeRecord) -> bool {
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

fn row_to_artifact(row: &tokio_postgres::Row) -> Result<ArtifactRecord, FleetError> {
    let kind: String = row.get(4);
    let status: String = row.get(5);
    let replication: String = row.get(17);
    Ok(ArtifactRecord {
        artifact_id: row.get(0),
        owner_key: row.get(1),
        host_id: row.get(2),
        storage_locator: row.get(3),
        kind: ArtifactKind::parse(&kind)
            .ok_or_else(|| FleetError::Config(format!("invalid artifact kind: {kind}")))?,
        status: ArtifactStatus::parse(&status)
            .ok_or_else(|| FleetError::Config(format!("invalid artifact status: {status}")))?,
        content_digest: row.get(6),
        size_bytes: u64::try_from(row.get::<_, i64>(7))
            .map_err(|_| FleetError::Config("negative artifact size".into()))?,
        immutable_image_digest: row.get(8),
        agent_digest: row.get(9),
        boot_manifest_digest: row.get(10),
        parent_artifact_id: row.get(11),
        source_vm_id: row.get(12),
        creation_revision: u64::try_from(row.get::<_, i64>(13))
            .map_err(|_| FleetError::Config("invalid artifact revision".into()))?,
        integrity_manifest_digest: row.get(14),
        chunk_size_bytes: u64::try_from(row.get::<_, i64>(15))
            .map_err(|_| FleetError::Config("invalid artifact chunk size".into()))?,
        chunk_count: u64::try_from(row.get::<_, i64>(16))
            .map_err(|_| FleetError::Config("invalid artifact chunk count".into()))?,
        replication_state: ArtifactReplicationState::parse(&replication).ok_or_else(|| {
            FleetError::Config(format!("invalid artifact replication state: {replication}"))
        })?,
        reference_count: u64::try_from(row.get::<_, i64>(18))
            .map_err(|_| FleetError::Config("negative artifact reference count".into()))?,
        created_at: row.get(19),
        updated_at: row.get(20),
    })
}

fn row_to_artifact_replica(row: &tokio_postgres::Row) -> Result<ArtifactReplicaRecord, FleetError> {
    let status: String = row.get(5);
    Ok(ArtifactReplicaRecord {
        artifact_id: row.get(0),
        owner_key: row.get(1),
        host_id: row.get(2),
        failure_domain: row.get(3),
        storage_locator: row.get(4),
        status: ArtifactReplicaStatus::parse(&status)
            .ok_or_else(|| FleetError::Config(format!("invalid replica status: {status}")))?,
        content_digest: row.get(6),
        size_bytes: u64::try_from(row.get::<_, i64>(7))
            .map_err(|_| FleetError::Config("negative replica size".into()))?,
        integrity_manifest_digest: row.get(8),
        verified_at: row.get(9),
        created_at: row.get(10),
        updated_at: row.get(11),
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

fn row_to_branch(row: &tokio_postgres::Row) -> Result<BranchRecord, FleetError> {
    Ok(BranchRecord {
        branch_id: row.get(0),
        owner_key: row.get(1),
        name: row.get(2),
        head_artifact_id: row.get(3),
        source_vm_id: row.get(4),
        source_branch_id: row.get(5),
        revision: u64::try_from(row.get::<_, i64>(6))
            .map_err(|_| FleetError::Config("invalid branch revision".into()))?,
        created_at: row.get(7),
        updated_at: row.get(8),
    })
}

fn row_to_hibernation(row: &tokio_postgres::Row) -> Result<FleetHibernationRecord, FleetError> {
    let vm_id: Uuid = row.get(0);
    let owner_key: String = row.get(1);
    let revision = u64::try_from(row.get::<_, i64>(3))
        .map_err(|_| FleetError::Config("negative hibernation policy revision".into()))?;
    let allowlist = serde_json::from_str::<Vec<String>>(row.get::<_, &str>(4))
        .map_err(|error| FleetError::Config(format!("decode hibernation egress: {error}")))?;
    Ok(FleetHibernationRecord {
        vm_id,
        owner_key: owner_key.clone(),
        artifact_id: row.get(2),
        egress_policy: EgressPolicyRecord {
            vm_id,
            owner_key,
            revision,
            allowlist,
            allow_existing: row.get(5),
            created_at: row.get(6),
            updated_at: row.get(7),
        },
        idle_timeout_secs: row
            .get::<_, Option<i64>>(10)
            .map(u64::try_from)
            .transpose()
            .map_err(|_| FleetError::Config("negative hibernation idle timeout".into()))?,
        created_at: row.get(8),
        updated_at: row.get(9),
    })
}

fn row_to_vm(row: &tokio_postgres::Row) -> Result<VmRecord, FleetError> {
    let status: String = row.get(4);
    let revision = u64::try_from(row.get::<_, i64>(5))
        .map_err(|_| FleetError::Config("negative VM revision in fleet row".into()))?;
    let startup_path: Option<String> = row.get(6);
    let memory_mib = u64::try_from(row.get::<_, i64>(7))
        .map_err(|_| FleetError::Config("negative VM memory in fleet row".into()))?;
    let vcpus = u8::try_from(row.get::<_, i16>(8))
        .map_err(|_| FleetError::Config("invalid VM vCPU count in fleet row".into()))?;
    Ok(VmRecord {
        id: row.get(0),
        host_id: row.get(1),
        owner_key: row.get(2),
        api_key_id: row.get(3),
        status: VmStatus::parse(&status).ok_or_else(|| {
            FleetError::Config(format!("invalid VM status in fleet row: {status}"))
        })?,
        revision,
        startup_path: startup_path.as_deref().and_then(VmStartupPath::parse),
        memory_mib,
        vcpus,
        kernel_path: row.get(9),
        rootfs_path: row.get(10),
        rootfs_read_only: row.get(11),
        cmdline: row.get(12),
        runtime_layout: None,
        // Process handles are node-local and must never be reconstructed from
        // the global ownership index.
        socket_path: None,
        pid: None,
        created_at: row.get(13),
        updated_at: row.get(14),
    })
}

fn normalize_vm_timestamps_for_postgres(vm: &VmRecord) -> VmRecord {
    let mut normalized = vm.clone();
    normalized.created_at = normalize_timestamp_for_postgres(normalized.created_at);
    normalized.updated_at = normalize_timestamp_for_postgres(normalized.updated_at);
    normalized
}

fn normalize_branch_timestamps_for_postgres(branch: &BranchRecord) -> BranchRecord {
    let mut normalized = branch.clone();
    normalized.created_at = normalize_timestamp_for_postgres(normalized.created_at);
    normalized.updated_at = normalize_timestamp_for_postgres(normalized.updated_at);
    normalized
}

fn normalize_timestamp_for_postgres(timestamp: Timestamp) -> Timestamp {
    timestamp.to_microsecond_precision()
}

async fn release_vm_artifact_ref_tx(
    tx: &tokio_postgres::Transaction<'_>,
    vm: &VmRecord,
) -> Result<(), FleetError> {
    if release_own_vm_artifact_ref_tx(tx, vm).await? {
        return Ok(());
    }
    Err(FleetError::Conflict(
        "refusing stale VM artifact reference release".into(),
    ))
}

/// Release `vm`'s artifact binding, if any. Answers `false`, changing
/// nothing, when the binding belongs to another incarnation of the id.
async fn release_own_vm_artifact_ref_tx(
    tx: &tokio_postgres::Transaction<'_>,
    vm: &VmRecord,
) -> Result<bool, FleetError> {
    let Some(row) = tx
        .query_opt(
            "SELECT owner_key, artifact_id, vm_created_at
               FROM fleet_vm_artifact_refs WHERE vm_id = $1 FOR UPDATE",
            &[&vm.id],
        )
        .await?
    else {
        return Ok(true);
    };
    let owner_key: String = row.get(0);
    let artifact_id: Uuid = row.get(1);
    let created_at: Timestamp = row.get(2);
    if vm.owner_key.as_deref() != Some(owner_key.as_str()) || vm.created_at != created_at {
        return Ok(false);
    }
    tx.execute(
        "DELETE FROM fleet_vm_artifact_refs
          WHERE vm_id = $1 AND owner_key = $2 AND vm_created_at = $3",
        &[&vm.id, &owner_key, &created_at],
    )
    .await?;
    let released = tx
        .execute(
            "UPDATE fleet_artifacts
                SET reference_count = reference_count - 1, updated_at = NOW()
              WHERE artifact_id = $1 AND owner_key = $2 AND reference_count > 0",
            &[&artifact_id, &owner_key],
        )
        .await?;
    if released != 1 {
        return Err(FleetError::Conflict(
            "VM artifact reference count is missing".into(),
        ));
    }
    delete_unreferenced_artifact_chain_tx(tx, &owner_key, artifact_id).await?;
    Ok(true)
}

async fn delete_unreferenced_artifact_chain_tx(
    tx: &tokio_postgres::Transaction<'_>,
    owner_key: &str,
    artifact_id: Uuid,
) -> Result<(), FleetError> {
    let mut candidate = Some(artifact_id);
    while let Some(current_id) = candidate.take() {
        let Some(row) = tx
            .query_opt(
                "SELECT parent_artifact_id, reference_count
                   FROM fleet_artifacts
                  WHERE artifact_id = $1 AND owner_key = $2 FOR UPDATE",
                &[&current_id, &owner_key],
            )
            .await?
        else {
            break;
        };
        if row.get::<_, i64>(1) != 0 {
            break;
        }
        // Runtime references reaching zero do not retire a user-owned snapshot.
        // This separate retention hold leaves explicit snapshot deletion free to
        // enforce its existing zero-runtime/branch-reference requirement.
        if tx
            .query_opt(
                "SELECT 1 FROM fleet_snapshots
                 WHERE snapshot_id = $1 AND owner_key = $2 AND retain_artifact",
                &[&current_id, &owner_key],
            )
            .await?
            .is_some()
        {
            break;
        }
        let parent_id: Option<Uuid> = row.get(0);
        tx.execute(
            "DELETE FROM fleet_artifacts
              WHERE artifact_id = $1 AND owner_key = $2 AND reference_count = 0",
            &[&current_id, &owner_key],
        )
        .await
        .map_err(fleet_error_from_postgres)?;
        if let Some(parent_id) = parent_id {
            let released = tx
                .execute(
                    "UPDATE fleet_artifacts
                        SET reference_count = reference_count - 1, updated_at = NOW()
                      WHERE artifact_id = $1 AND owner_key = $2 AND reference_count > 0",
                    &[&parent_id, &owner_key],
                )
                .await?;
            if released != 1 {
                return Err(FleetError::Conflict(
                    "parent artifact has no reference to release".into(),
                ));
            }
            candidate = Some(parent_id);
        }
    }
    Ok(())
}

fn row_to_execution(row: &tokio_postgres::Row) -> Result<FleetExecutionRecord, FleetError> {
    let timeout_ms = u64::try_from(row.get::<_, i64>(6))
        .map_err(|_| FleetError::Config("negative execution timeout in fleet row".into()))?;
    let status: String = row.get(7);
    let duration_ms = row
        .get::<_, Option<i64>>(11)
        .map(u64::try_from)
        .transpose()
        .map_err(|_| FleetError::Config("negative execution duration in fleet row".into()))?;
    Ok(FleetExecutionRecord {
        record: ExecutionRecord {
            id: row.get(0),
            vm_id: row.get(1),
            owner_key: Some(row.get(2)),
            vm_created_at: row.get(15),
            command: row.get(5),
            timeout_ms,
            status: ExecutionStatus::parse(&status).ok_or_else(|| {
                FleetError::Config(format!("invalid execution status in fleet row: {status}"))
            })?,
            exit_code: row.get(8),
            stdout: row.get(9),
            stderr: row.get(10),
            duration_ms,
            error: row.get(12),
            created_at: row.get(13),
            updated_at: row.get(14),
        },
        owner_key: row.get(2),
        api_key_id: row.get(3),
        host_id: row.get(4),
    })
}

fn share_visibility_as_str(visibility: ShareVisibility) -> &'static str {
    match visibility {
        ShareVisibility::Public => "public",
        ShareVisibility::Private => "private",
    }
}

fn row_to_share(row: &tokio_postgres::Row) -> Result<ShareRecord, FleetError> {
    let id: Uuid = share_column(row, 0, "id")?;
    let slug: String = share_column(row, 1, "slug")?;
    let owner_key: String = share_column(row, 2, "owner_key")?;
    let vm_id: Uuid = share_column(row, 3, "vm_id")?;
    let guest_port: i32 = share_column(row, 4, "guest_port")?;
    let visibility: String = share_column(row, 5, "visibility")?;
    let token_version: i64 = share_column(row, 6, "token_version")?;
    let revoked_at: Option<String> = share_column(row, 7, "revoked_at")?;
    let created_at: String = share_column(row, 8, "created_at")?;
    let updated_at: String = share_column(row, 9, "updated_at")?;
    Ok(ShareRecord {
        id,
        slug,
        owner_key,
        vm_id,
        guest_port: u16::try_from(guest_port)
            .map_err(|_| FleetError::InvalidShareRow("invalid guest_port".into()))?,
        visibility: match visibility.as_str() {
            "public" => ShareVisibility::Public,
            "private" => ShareVisibility::Private,
            _ => return Err(FleetError::InvalidShareRow("invalid visibility".into())),
        },
        token_version: u64::try_from(token_version)
            .map_err(|_| FleetError::InvalidShareRow("invalid token_version".into()))?,
        revoked_at: revoked_at
            .as_deref()
            .map(|value| parse_share_timestamp("revoked_at", value))
            .transpose()?,
        created_at: parse_share_timestamp("created_at", &created_at)?,
        updated_at: parse_share_timestamp("updated_at", &updated_at)?,
    })
}

fn share_column<T>(row: &tokio_postgres::Row, index: usize, name: &str) -> Result<T, FleetError>
where
    for<'a> T: tokio_postgres::types::FromSql<'a>,
{
    row.try_get(index)
        .map_err(|error| FleetError::InvalidShareRow(format!("{name}: {error}")))
}

fn parse_share_timestamp(column: &str, value: &str) -> Result<Timestamp, FleetError> {
    value.parse::<Timestamp>().map_err(|error| {
        FleetError::InvalidShareRow(format!("invalid {column} timestamp: {error}"))
    })
}

fn u64_to_sql_i64(value: u64) -> Result<i64, FleetError> {
    i64::try_from(value).map_err(|_| FleetError::Config("share token version is too large".into()))
}

fn env_positive_u64(name: &str, default: u64) -> Result<u64, FleetError> {
    match std::env::var(name) {
        Ok(value) => value
            .parse::<u64>()
            .ok()
            .filter(|value| *value > 0)
            .ok_or_else(|| FleetError::Config(format!("{name} must be a positive integer"))),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(error) => Err(FleetError::Config(format!("read {name}: {error}"))),
    }
}

fn share_insert_error_from_postgres(error: tokio_postgres::Error) -> FleetError {
    if error.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
        FleetError::ShareCollision(error.to_string())
    } else {
        fleet_error_from_postgres(error)
    }
}

fn fleet_error_from_postgres(error: tokio_postgres::Error) -> FleetError {
    if error.code().is_some_and(|code| {
        code == &tokio_postgres::error::SqlState::UNIQUE_VIOLATION
            || code == &tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION
            || code == &tokio_postgres::error::SqlState::CHECK_VIOLATION
    }) {
        FleetError::Conflict(error.to_string())
    } else {
        FleetError::Postgres(error)
    }
}

/// Whether every connection the fleet pool opens for `database_url` uses TLS
/// or stays on a local Unix socket. tokio-postgres defaults to
/// `sslmode=prefer`, which silently falls back to plaintext TCP.
pub fn database_url_requires_tls(database_url: &str) -> Result<bool, FleetError> {
    let mut cfg = PoolConfig::new();
    cfg.url = Some(database_url.to_string());
    let pg = cfg
        .get_pg_config()
        .map_err(|e| FleetError::Config(e.to_string()))?;
    let unix_sockets_only = pg.get_hostaddrs().is_empty()
        && pg
            .get_hosts()
            .iter()
            .all(|host| matches!(host, tokio_postgres::config::Host::Unix(_)));
    Ok(pg.get_ssl_mode() == tokio_postgres::config::SslMode::Require || unix_sockets_only)
}

fn make_rustls_connector() -> Result<MakeRustlsConnect, FleetError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if let Ok(path) = std::env::var("TARIT_RDS_CA_FILE") {
        if !path.is_empty() {
            let extra =
                rustls_native_certs::load_certs_from_paths(Some(std::path::Path::new(&path)), None);
            for cert in extra.certs {
                let _ = roots.add(cert);
            }
        }
    }
    // Workspace feature unification may also enable aws-lc through another
    // client. Choose our configured ring provider without process-global state.
    let config =
        ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
            .with_safe_default_protocol_versions()
            .map_err(|error| FleetError::Config(format!("fleet TLS protocols: {error}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
    Ok(MakeRustlsConnect::new(config))
}

/// Pull peer roster from Postgres into local SQLite cache.
pub async fn sync_peers_from_postgres(
    fleet: &PostgresFleet,
    local_store: &tarit_store::Store,
) -> Result<(), FleetError> {
    for host in fleet.list_hosts().await? {
        local_store
            .upsert_host(&host)
            .map_err(|e| FleetError::Config(format!("local store: {e}")))?;
    }
    Ok(())
}

/// Push local host heartbeat to Postgres.
pub async fn heartbeat_local_host(
    fleet: &PostgresFleet,
    host: HostRecord,
) -> Result<(), FleetError> {
    fleet.upsert_host(&host).await
}

/// Mark stale peers unhealthy (optional housekeeping).
pub async fn touch_vm_in_fleet(fleet: &PostgresFleet, vm: &VmRecord) -> Result<(), FleetError> {
    fleet.upsert_vm(vm).await.map(|_| ())
}

/// Build a host record for heartbeat from scheduler state.
pub fn host_record_from_capacity(
    host_id: &str,
    boot_session_id: Uuid,
    peer_certificate_sha256: Option<String>,
    rpc_addr: Option<String>,
    sandbox_count: usize,
    free_vcpus: u64,
    free_memory_mib: u64,
) -> HostRecord {
    HostRecord {
        host_id: host_id.to_string(),
        boot_session_id: Some(boot_session_id),
        peer_certificate_sha256,
        rpc_addr,
        sandbox_count,
        free_vcpus,
        free_memory_mib,
        healthy: true,
        last_heartbeat: Timestamp::now(),
        serves_sandbox_routes: true,
    }
}

#[cfg(test)]
mod tests {
    mod hibernation_handoff;

    use super::*;
    use std::time::Duration;
    use tarit_types::ShareRecord;

    // Each configured integration test initializes the same schema. Concurrent
    // PostgreSQL DDL can deadlock even though test rows use unique UUIDs, so
    // serialize only these external-DB cases.
    static POSTGRES_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn connection_timeouts_default_but_the_url_wins() {
        let pg = fleet_pg_config("postgres://u:p@db.example/tarit").unwrap();
        assert_eq!(pg.get_connect_timeout(), Some(&CONNECT_TIMEOUT));
        assert_eq!(pg.get_tcp_user_timeout(), Some(&TCP_USER_TIMEOUT));
        assert_eq!(pg.get_keepalives_idle(), KEEPALIVES_IDLE);
        assert_eq!(pg.get_keepalives_interval(), Some(KEEPALIVES_INTERVAL));
        assert_eq!(pg.get_keepalives_retries(), Some(KEEPALIVES_RETRIES));
        assert_eq!(pg.get_options(), Some(SESSION_OPTIONS));

        let pg = fleet_pg_config(
            "postgres://u:p@db.example/tarit?connect_timeout=30&tcp_user_timeout=60&keepalives_idle=120&keepalives_interval=9&keepalives_retries=7&options=-c%20statement_timeout%3D60000",
        )
        .unwrap();
        assert_eq!(pg.get_options(), Some("-c statement_timeout=60000"));
        assert_eq!(pg.get_connect_timeout(), Some(&Duration::from_secs(30)));
        assert_eq!(pg.get_tcp_user_timeout(), Some(&Duration::from_secs(60)));
        assert_eq!(pg.get_keepalives_idle(), Duration::from_secs(120));
        for dsn in [
            "postgresql://db.example/tarit?keepalives_idle=7200",
            "host=db.example dbname=tarit keepalives_idle=7200",
        ] {
            assert_eq!(
                fleet_pg_config(dsn).unwrap().get_keepalives_idle(),
                Duration::from_secs(7200)
            );
        }
        assert_eq!(pg.get_keepalives_interval(), Some(Duration::from_secs(9)));
        assert_eq!(pg.get_keepalives_retries(), Some(7));
    }

    #[test]
    fn only_outages_read_as_unavailable() {
        assert!(FleetError::Pool(deadpool_postgres::PoolError::Timeout(
            deadpool_postgres::TimeoutType::Wait
        ))
        .is_unavailable());
        assert!(FleetError::Pool(deadpool_postgres::PoolError::Closed).is_unavailable());
        assert!(!FleetError::NotFound.is_unavailable());
        assert!(!FleetError::Conflict("taken".into()).is_unavailable());
        assert!(!FleetError::Config("bad".into()).is_unavailable());
    }

    #[test]
    fn server_side_timeouts_read_as_unavailable() {
        use tokio_postgres::error::SqlState;
        // What `statement_timeout` and `lock_timeout` raise.
        assert!(postgres_error_is_unavailable_code(
            &SqlState::QUERY_CANCELED
        ));
        assert!(postgres_error_is_unavailable_code(
            &SqlState::LOCK_NOT_AVAILABLE
        ));
        assert!(postgres_error_is_unavailable_code(
            &SqlState::CONNECTION_FAILURE
        ));
        assert!(!postgres_error_is_unavailable_code(
            &SqlState::UNIQUE_VIOLATION
        ));
        assert!(!postgres_error_is_unavailable_code(
            &SqlState::T_R_DEADLOCK_DETECTED
        ));
    }

    #[test]
    fn the_pool_checks_a_connection_before_reuse() {
        let pool = fleet_pool("postgres://u:p@db.example/tarit").unwrap();
        assert_eq!(
            fleet_manager_config().recycling_method,
            RecyclingMethod::Verified
        );
        let timeouts = pool.timeouts();
        assert_eq!(timeouts.wait, Some(POOL_TIMEOUT));
        assert_eq!(timeouts.create, Some(POOL_TIMEOUT));
        assert_eq!(timeouts.recycle, Some(POOL_TIMEOUT));
    }

    #[tokio::test]
    async fn pooled_connections_carry_statement_limits_when_database_is_configured(
    ) -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            return Ok(());
        };
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        // Connecting runs the schema migration, which lifts the limits for its
        // own transaction only.
        let fleet = PostgresFleet::connect(&database_url).await?;
        let client = fleet.pool.get().await?;
        for (setting, expected) in [("statement_timeout", "5s"), ("lock_timeout", "5s")] {
            let row = client.query_one(&format!("SHOW {setting}"), &[]).await?;
            assert_eq!(row.get::<_, String>(0), expected, "{setting}");
        }
        let error = client
            .batch_execute("SELECT pg_sleep(6)")
            .await
            .expect_err("statement_timeout cancels a statement that runs too long");
        assert!(FleetError::Postgres(error).is_unavailable());
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_database_is_unavailable() {
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let url = format!("postgres://u:p@127.0.0.1:{port}/tarit?sslmode=disable");
        let error = PostgresFleet::connect_with_replication_policy(&url, 1, 1)
            .await
            .err()
            .expect("nothing listens on the port");
        assert!(error.is_unavailable(), "{error:?}");
    }

    #[tokio::test]
    async fn a_database_that_never_answers_fails_within_the_pool_timeout() {
        // Accepts connections and reads nothing: a paused or wedged server.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let held = tokio::spawn(async move {
            let mut sockets = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                sockets.push(socket);
            }
        });
        let url = format!("postgres://u:p@127.0.0.1:{port}/tarit?sslmode=disable");
        let started = std::time::Instant::now();
        let error = PostgresFleet::connect_with_replication_policy(&url, 1, 1)
            .await
            .err()
            .expect("a silent server cannot complete startup");
        assert!(error.is_unavailable(), "{error:?}");
        assert!(
            started.elapsed() < POOL_TIMEOUT + Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
        held.abort();
    }

    fn postgres_test_database_url() -> Option<String> {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.trim().is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        url
    }

    #[test]
    fn signed_heartbeat_window_accepts_small_future_skew_and_rejects_stale_rows() {
        let now = Timestamp::from_timestamp(1_800_000_000, 0).unwrap();
        for offset_ms in [-14_999, 0, 500, 5_000] {
            assert!(host_heartbeat_is_fresh(
                now + time::SignedDuration::milliseconds(offset_ms),
                now
            ));
        }
        for offset_ms in [-15_000, -60_000, 5_001, 60_000] {
            assert!(!host_heartbeat_is_fresh(
                now + time::SignedDuration::milliseconds(offset_ms),
                now
            ));
        }
    }

    #[tokio::test]
    async fn postgres_existing_timestamptz_and_new_parameters_round_trip() -> Result<(), FleetError>
    {
        let Some(url) = postgres_test_database_url() else {
            return Ok(());
        };
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect_with_replication_policy(&url, 1, 1).await?;
        let client = fleet.pool.get().await?;
        let input: Timestamp = "2026-01-01T01:00:00.123456789+05:30".parse().unwrap();
        let row = client
            .query_one(
                "SELECT TIMESTAMPTZ '1969-12-31 23:00:00.123400-01:00', $1::TIMESTAMPTZ",
                &[&input],
            )
            .await?;
        let older: Timestamp = row.get(0);
        let bound: Timestamp = row.get(1);
        assert_eq!(older.to_rfc3339(), "1970-01-01T00:00:00.123400+00:00");
        assert_eq!(bound.to_rfc3339(), "2025-12-31T19:30:00.123456+00:00");
        Ok(())
    }

    /// The host SELECTs of v0.2.0, verbatim, which a worker still on that
    /// release runs against the migrated table during a rolling upgrade.
    const V0_2_0_LIST_HOSTS: &str =
        "SELECT host_id, boot_session_id, peer_certificate_sha256, rpc_addr,
                    sandbox_count, free_vcpus, free_memory_mib, healthy, last_heartbeat,
                    statement_timestamp()
               FROM (SELECT 1) clock LEFT JOIN fleet_hosts ON TRUE ORDER BY host_id";
    const V0_2_0_GET_HOST: &str =
        "SELECT host_id, boot_session_id, peer_certificate_sha256, rpc_addr,
                    sandbox_count, free_vcpus, free_memory_mib, healthy, last_heartbeat,
                    statement_timestamp()
               FROM fleet_hosts WHERE host_id = $1";

    #[tokio::test]
    async fn sandbox_routes_are_advertised_only_by_the_current_new_process(
    ) -> Result<(), FleetError> {
        let Some(url) = postgres_test_database_url() else {
            return Ok(());
        };
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect_with_replication_policy(&url, 1, 1).await?;
        let suffix = Uuid::new_v4();
        let new_id = format!("routes-new-{suffix}");
        let old_id = format!("routes-old-{suffix}");
        async fn advertised(fleet: &PostgresFleet, id: String) -> Result<bool, FleetError> {
            let (_, one) = fleet.get_host_with_clock(&id).await?.unwrap();
            let (_, all) = fleet.list_hosts_with_clock().await?;
            let listed = all.into_iter().find(|h| h.host_id == id).unwrap();
            assert_eq!(one.serves_sandbox_routes, listed.serves_sandbox_routes);
            Ok(one.serves_sandbox_routes)
        }
        let result = async {
            // A new worker advertises the routes for its own session.
            let session = Uuid::new_v4();
            let mut host = host_record_from_capacity(
                &new_id,
                session,
                None,
                Some("https://new".into()),
                0,
                1,
                256,
            );
            fleet.upsert_host(&host).await?;
            assert!(advertised(&fleet, new_id.clone()).await?);
            host.serves_sandbox_routes = false;
            fleet.upsert_host(&host).await?;
            assert!(!advertised(&fleet, new_id.clone()).await?);
            host.serves_sandbox_routes = true;
            fleet.upsert_host(&host).await?;

            // The same host restarted on v0.2.0: its heartbeat replaces the
            // session and leaves the column, which then names a dead process.
            let mut downgraded = host.clone();
            downgraded.boot_session_id = Some(Uuid::new_v4());
            fleet.upsert_host_as_v0_2_0(&downgraded).await?;
            assert!(!advertised(&fleet, new_id.clone()).await?);
            // Upgraded again, it advertises for its new session.
            downgraded.boot_session_id = Some(Uuid::new_v4());
            fleet.upsert_host(&downgraded).await?;
            assert!(advertised(&fleet, new_id.clone()).await?);

            // A host only ever written by v0.2.0 has NULL in the column.
            let old = host_record_from_capacity(
                &old_id,
                Uuid::new_v4(),
                None,
                Some("https://old".into()),
                0,
                1,
                256,
            );
            fleet.upsert_host_as_v0_2_0(&old).await?;
            fleet.upsert_host_as_v0_2_0(&old).await?;
            assert!(!advertised(&fleet, old_id.clone()).await?);

            // v0.2.0's own SELECTs still decode both rows.
            let client = fleet.pool.get().await?;
            let rows = client.query(V0_2_0_LIST_HOSTS, &[]).await?;
            for id in [&new_id, &old_id] {
                let row = rows
                    .iter()
                    .find(|row| row.get::<_, Option<String>>(0).as_deref() == Some(id.as_str()))
                    .unwrap();
                assert_eq!(row.len(), 10);
                let _: Timestamp = row.get(9);
                let one = client.query_one(V0_2_0_GET_HOST, &[id]).await?;
                assert_eq!(one.len(), 10);
                assert_eq!(one.get::<_, Option<Uuid>>(1), row.get::<_, Option<Uuid>>(1));
                assert!(one.get::<_, bool>(7));
            }
            Ok::<(), FleetError>(())
        }
        .await;
        let client = fleet.pool.get().await?;
        client
            .execute(
                "DELETE FROM fleet_hosts WHERE host_id = $1 OR host_id = $2",
                &[&new_id, &old_id],
            )
            .await?;
        result
    }

    #[tokio::test]
    async fn old_heartbeat_cannot_inherit_a_previous_sessions_required_hook(
    ) -> Result<(), FleetError> {
        let Some(url) = postgres_test_database_url() else {
            return Ok(());
        };
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect_with_replication_policy(&url, 1, 1).await?;
        let session = Uuid::new_v4();
        let id = format!("hook-test-{session}");
        let host = host_record_from_capacity(&id, session, None, None, 0, 0, 0);
        fleet.upsert_host_with_repair_policy(&host, true).await?;
        assert!(fleet.peer_requires_post_fork_hook(&id, session).await?);

        // A downgraded writer only updates the columns it knows about.
        let old_session = Uuid::new_v4();
        let client = fleet.pool.get().await?;
        client
            .execute(
                "UPDATE fleet_hosts SET boot_session_id = $2 WHERE host_id = $1",
                &[&id, &old_session],
            )
            .await?;
        assert!(!fleet.peer_requires_post_fork_hook(&id, old_session).await?);
        assert!(!fleet.peer_requires_post_fork_hook(&id, session).await?);
        client
            .execute("DELETE FROM fleet_hosts WHERE host_id = $1", &[&id])
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn postgres_heartbeat_uses_registry_clock_for_writes_reads_and_replica_health(
    ) -> Result<(), FleetError> {
        let Some(url) = postgres_test_database_url() else {
            return Ok(());
        };
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect_with_replication_policy(&url, 1, 1).await?;
        let suffix = Uuid::new_v4();
        let host_id = format!("clock-host-{suffix}");
        let owner = format!("clock-owner-{suffix}");
        let mut host = host_record_from_capacity(
            &host_id,
            Uuid::new_v4(),
            None,
            Some("https://clock.invalid".into()),
            0,
            8,
            8192,
        );
        let artifact = test_artifact(&owner, &host_id, suffix);
        let result = async {
            for skew in [-24, 24] {
                host.last_heartbeat = Timestamp::now() + time::SignedDuration::hours(skew);
                fleet.upsert_host(&host).await?;
                let (now, stored) = fleet.get_host_with_clock(&host_id).await?.unwrap();
                assert!(host_heartbeat_is_fresh(stored.last_heartbeat, now));
                assert!((now - stored.last_heartbeat).whole_milliseconds().abs() < 5_000);
                let (list_now, hosts) = fleet.list_hosts_with_clock().await?;
                let listed = hosts.iter().find(|h| h.host_id == host_id).unwrap();
                assert!(host_heartbeat_is_fresh(listed.last_heartbeat, list_now));
            }
            fleet.insert_artifact(&artifact).await?;
            assert_eq!(fleet.get_artifact(&owner, artifact.artifact_id).await?.replication_state, ArtifactReplicationState::Ready);
            let client = fleet.pool.get().await?;
            for offset in [-60_i64, 60] {
                client.execute("UPDATE fleet_hosts SET last_heartbeat = statement_timestamp() + $2::BIGINT * INTERVAL '1 second' WHERE host_id = $1", &[&host_id, &offset]).await?;
                let (now, stored) = fleet.get_host_with_clock(&host_id).await?.unwrap();
                assert!(!host_heartbeat_is_fresh(stored.last_heartbeat, now));
                fleet.refresh_artifact_replication_health().await?;
                assert_eq!(fleet.get_artifact(&owner, artifact.artifact_id).await?.replication_state, ArtifactReplicationState::Pending);
                fleet.upsert_host(&host).await?;
                fleet.refresh_artifact_replication_health().await?;
                assert_eq!(fleet.get_artifact(&owner, artifact.artifact_id).await?.replication_state, ArtifactReplicationState::Ready);
            }
            Ok::<(), FleetError>(())
        }.await;
        let client = fleet.pool.get().await?;
        client
            .execute(
                "DELETE FROM fleet_artifacts WHERE artifact_id = $1",
                &[&artifact.artifact_id],
            )
            .await?;
        client
            .execute("DELETE FROM fleet_hosts WHERE host_id = $1", &[&host_id])
            .await?;
        result
    }

    #[tokio::test]
    async fn postgres_execution_retention_is_batched_terminal_only_and_ownership_is_immutable(
    ) -> Result<(), FleetError> {
        let Some(url) = postgres_test_database_url() else {
            return Ok(());
        };
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&url).await?;
        let now = Timestamp::from_timestamp(Timestamp::now().unix_timestamp(), 0).unwrap();
        let cutoff = now - time::SignedDuration::hours(24);
        let mut records = Vec::new();
        for (status, updated_at) in [
            (
                ExecutionStatus::Completed,
                cutoff - time::SignedDuration::seconds(1),
            ),
            (
                ExecutionStatus::Failed,
                cutoff - time::SignedDuration::seconds(1),
            ),
            (
                ExecutionStatus::Completed,
                cutoff - time::SignedDuration::seconds(1),
            ),
            (ExecutionStatus::Completed, cutoff),
            (ExecutionStatus::Completed, now),
            (
                ExecutionStatus::Running,
                cutoff - time::SignedDuration::hours(24),
            ),
            (
                ExecutionStatus::Pending,
                cutoff - time::SignedDuration::hours(24),
            ),
        ] {
            let record = ExecutionRecord {
                id: Uuid::new_v4(),
                vm_id: Uuid::new_v4(),
                owner_key: Some("retention-owner".into()),
                vm_created_at: Some(now),
                command: "echo private".into(),
                timeout_ms: 1000,
                status,
                exit_code: None,
                stdout: Some("private output".into()),
                stderr: None,
                duration_ms: None,
                error: None,
                created_at: updated_at,
                updated_at,
            };
            fleet
                .upsert_execution(&record, "retention-owner", "key", "retention-test")
                .await?;
            records.push(record);
        }
        let result = async {
            let mut changed = records[4].clone();
            changed.vm_created_at = Some(now + time::SignedDuration::seconds(1));
            assert!(matches!(
                fleet
                    .upsert_execution(&changed, "retention-owner", "key", "retention-test")
                    .await,
                Err(FleetError::Conflict(_))
            ));
            assert!(matches!(
                fleet
                    .upsert_execution(&records[4], "foreign-owner", "key", "retention-test")
                    .await,
                Err(FleetError::Conflict(_))
            ));
            let read = fleet.get_execution(records[4].id).await?.unwrap();
            assert_eq!(read.record.owner_key.as_deref(), Some("retention-owner"));
            assert_eq!(read.record.vm_created_at, Some(now));
            let first = fleet.prune_finished_executions(cutoff, 2).await?;
            assert_eq!(first, 2);
            while fleet.prune_finished_executions(cutoff, 2).await? == 2 {}
            for (index, record) in records.iter().enumerate() {
                assert_eq!(fleet.get_execution(record.id).await?.is_some(), index >= 3);
            }
            Ok::<_, FleetError>(())
        }
        .await;
        let ids = records.iter().map(|record| record.id).collect::<Vec<_>>();
        fleet
            .pool
            .get()
            .await?
            .execute("DELETE FROM fleet_executions WHERE id = ANY($1)", &[&ids])
            .await?;
        result
    }

    fn test_vm(id: Uuid, host_id: &str, owner_key: &str) -> VmRecord {
        let now = Timestamp::now();
        VmRecord {
            id,
            host_id: host_id.into(),
            owner_key: Some(owner_key.into()),
            api_key_id: Some("key-id".into()),
            status: VmStatus::Creating,
            revision: 1,
            startup_path: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "/opt/tarit/vmlinux".into(),
            rootfs_path: Some("/opt/tarit/rootfs.ext4".into()),
            rootfs_read_only: true,
            cmdline: "console=ttyS0".into(),
            runtime_layout: None,
            socket_path: None,
            pid: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn test_artifact(owner_key: &str, host_id: &str, suffix: Uuid) -> ArtifactRecord {
        let now = Timestamp::now();
        ArtifactRecord {
            artifact_id: Uuid::new_v4(),
            owner_key: owner_key.into(),
            host_id: host_id.into(),
            storage_locator: format!("/private/{suffix}/{}", Uuid::new_v4()),
            kind: ArtifactKind::VmSnapshot,
            status: ArtifactStatus::Available,
            content_digest: format!("sha256:{}", Uuid::new_v4()),
            size_bytes: 8192,
            immutable_image_digest: "sha256:image".into(),
            agent_digest: "sha256:agent".into(),
            boot_manifest_digest: "sha256:boot".into(),
            parent_artifact_id: None,
            source_vm_id: None,
            creation_revision: 1,
            integrity_manifest_digest: format!("sha256:{}", Uuid::new_v4()),
            chunk_size_bytes: 4096,
            chunk_count: 2,
            replication_state: ArtifactReplicationState::Ready,
            reference_count: 0,
            created_at: now,
            updated_at: now,
        }
    }

    fn test_volume(owner_key: &str, host_id: &str, suffix: Uuid) -> VolumeRecord {
        let now = Timestamp::now();
        VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: owner_key.into(),
            name: format!("volume-{suffix}"),
            provider: "local_block".into(),
            storage_class: VolumeStorageClass::Block,
            size_bytes: 64 * 1024 * 1024,
            status: VolumeStatus::Creating,
            capabilities: VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: false,
                clones: false,
            },
            host_id: Some(host_id.into()),
            region: Some("test-region".into()),
            zone: Some("test-zone-a".into()),
            generation: 1,
            revision: 1,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint: None,
            backing_key: None,
        }
    }

    fn test_share(slug: String, owner_key: &str) -> ShareRecord {
        let now = Timestamp::from_timestamp(1_700_000_000, 123_456_789).unwrap();
        ShareRecord {
            id: Uuid::new_v4(),
            slug,
            owner_key: owner_key.into(),
            vm_id: Uuid::new_v4(),
            guest_port: 8080,
            visibility: ShareVisibility::Private,
            token_version: 2,
            revoked_at: Some(Timestamp::from_timestamp(1_700_000_001, 987_654_321).unwrap()),
            created_at: now,
            updated_at: now,
        }
    }

    fn assert_share_eq(actual: &ShareRecord, expected: &ShareRecord) -> Result<(), FleetError> {
        if actual.id == expected.id
            && actual.slug == expected.slug
            && actual.owner_key == expected.owner_key
            && actual.vm_id == expected.vm_id
            && actual.guest_port == expected.guest_port
            && actual.visibility == expected.visibility
            && actual.token_version == expected.token_version
            && actual.revoked_at == expected.revoked_at
            && actual.created_at == expected.created_at
            && actual.updated_at == expected.updated_at
        {
            Ok(())
        } else {
            Err(FleetError::Config("share round-trip mismatch".into()))
        }
    }

    async fn cleanup_test_shares(fleet: &PostgresFleet, ids: &[Uuid]) -> Result<(), FleetError> {
        let client = fleet.pool.get().await?;
        for id in ids {
            client
                .execute("DELETE FROM fleet_shares WHERE id = $1", &[id])
                .await?;
        }
        Ok(())
    }

    #[test]
    fn database_url_tls_requirement_rejects_plaintext_fallback() {
        for url in [
            "postgres://u:p@db.example:5432/tarit?sslmode=require",
            "host=db.example dbname=tarit sslmode=require",
            "postgres://u@%2Frun%2Fpostgresql/tarit",
            "host=/run/postgresql dbname=tarit sslmode=disable",
            "dbname=tarit",
        ] {
            assert!(database_url_requires_tls(url).unwrap(), "{url}");
        }
        for url in [
            "postgres://u:p@db.example:5432/tarit",
            "postgres://u:p@db.example:5432/tarit?sslmode=prefer",
            "postgres://u:p@db.example:5432/tarit?sslmode=disable",
            "host=/run/postgresql,db.example dbname=tarit",
            "host=/run/postgresql hostaddr=10.0.0.5 dbname=tarit",
        ] {
            assert!(!database_url_requires_tls(url).unwrap(), "{url}");
        }
        assert!(
            database_url_requires_tls("postgres://db.example/tarit?sslmode=verify-full").is_err()
        );
    }

    #[test]
    fn fleet_schema_defines_share_constraints() {
        assert!(FLEET_SCHEMA.contains("CREATE TABLE IF NOT EXISTS fleet_shares"));
        assert!(FLEET_SCHEMA.contains("slug TEXT NOT NULL UNIQUE"));
        assert!(FLEET_SCHEMA.contains("guest_port BETWEEN 1 AND 65535"));
        assert!(FLEET_SCHEMA.contains("visibility IN ('public', 'private')"));
        assert!(FLEET_SCHEMA
            .contains("revoked_at TEXT,\n  created_at TEXT NOT NULL,\n  updated_at TEXT NOT NULL"));
    }

    #[test]
    fn fleet_schema_defines_fencing_quota_and_global_operations() {
        assert!(FLEET_SCHEMA.contains("boot_session_id UUID"));
        assert!(FLEET_SCHEMA.contains("peer_certificate_sha256 TEXT"));
        assert!(FLEET_SCHEMA.contains("CREATE TABLE IF NOT EXISTS fleet_snapshots"));
        assert!(FLEET_SCHEMA.contains("snapshot_id UUID PRIMARY KEY"));
        assert!(FLEET_SCHEMA.contains("generation BIGINT NOT NULL DEFAULT 1"));
        assert!(FLEET_SCHEMA.contains("CREATE TABLE IF NOT EXISTS tenant_vm_reservations"));
        assert!(FLEET_SCHEMA.contains("CREATE TABLE IF NOT EXISTS fleet_vm_fork_operations"));
        assert!(FLEET_SCHEMA.contains("CREATE TABLE IF NOT EXISTS fleet_executions"));
        assert!(FLEET_SCHEMA.contains("fleet_executions_host_status"));
        assert!(FLEET_SCHEMA.contains("CREATE TABLE IF NOT EXISTS fleet_artifacts"));
        assert!(FLEET_SCHEMA.contains("CREATE TABLE IF NOT EXISTS fleet_artifact_replicas"));
        assert!(FLEET_SCHEMA.contains("CREATE TABLE IF NOT EXISTS fleet_artifact_repair_leases"));
        assert!(FLEET_SCHEMA.contains("CREATE TABLE IF NOT EXISTS fleet_vm_artifact_refs"));
        assert!(FLEET_SCHEMA.contains("vm_created_at TIMESTAMPTZ NOT NULL"));
        assert!(FLEET_SCHEMA.contains("holder_boot_session_id UUID NOT NULL"));
        assert!(FLEET_SCHEMA.contains("lease_token UUID NOT NULL"));
        assert!(FLEET_SCHEMA.contains("PRIMARY KEY (artifact_id, host_id)"));
        assert!(FLEET_SCHEMA.contains("failure_domain TEXT NOT NULL"));
        assert!(FLEET_SCHEMA.contains("CREATE TABLE IF NOT EXISTS fleet_branches"));
        assert!(FLEET_SCHEMA.contains("CREATE TABLE IF NOT EXISTS fleet_volumes"));
        assert!(FLEET_SCHEMA.contains("CREATE TABLE IF NOT EXISTS fleet_vm_volume_attachments"));
        assert!(FLEET_SCHEMA.contains("fleet_volume_writer_lookup"));
    }

    #[tokio::test]
    async fn fork_operation_is_source_bound_and_recoverable_in_postgres() -> Result<(), FleetError>
    {
        let Some(database_url) = postgres_test_database_url() else {
            eprintln!("skipping PostgreSQL fork operation test: TARIT_TEST_DATABASE_URL is absent");
            return Ok(());
        };
        if database_url.is_empty() {
            return Ok(());
        }
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let now = Timestamp::now();
        let operation = ForkOperationRecord {
            child_vm_id: Uuid::new_v4(),
            source_vm_id: Uuid::new_v4(),
            owner_key: format!("fork-owner-{}", Uuid::new_v4()),
            source_host_id: "source-host".into(),
            target_host_id: "target-host".into(),
            target_boot_session_id: Some(Uuid::new_v4()),
            status: ForkOperationStatus::Preparing,
            child_created_at: None,
            created_at: now,
            updated_at: now,
        };
        let expiry = now + time::SignedDuration::minutes(1);
        let result = async {
            assert_eq!(
                fleet.claim_fork_operation(&operation, 2, expiry).await?,
                ForkOperationClaimOutcome::New
            );
            assert_eq!(
                fleet.claim_fork_operation(&operation, 2, expiry).await?,
                ForkOperationClaimOutcome::InProgress
            );
            let restarted_operation = ForkOperationRecord {
                target_boot_session_id: Some(Uuid::new_v4()),
                updated_at: now + time::SignedDuration::seconds(1),
                ..operation.clone()
            };
            assert_eq!(
                fleet
                    .claim_fork_operation(&restarted_operation, 2, expiry)
                    .await?,
                ForkOperationClaimOutcome::Resumed
            );
            assert_eq!(
                fleet
                    .claim_fork_operation(&restarted_operation, 2, expiry)
                    .await?,
                ForkOperationClaimOutcome::InProgress
            );
            assert_eq!(
                fleet
                    .get_fork_operation(operation.child_vm_id)
                    .await?
                    .expect("fork operation")
                    .target_boot_session_id,
                restarted_operation.target_boot_session_id
            );
            let wrong_source = ForkOperationRecord {
                source_vm_id: Uuid::new_v4(),
                ..operation.clone()
            };
            assert!(matches!(
                fleet.claim_fork_operation(&wrong_source, 2, expiry).await,
                Err(FleetError::Conflict(_))
            ));

            fleet
                .release_vm_quota(&operation.owner_key, operation.child_vm_id)
                .await?;
            assert_eq!(
                fleet.claim_fork_operation(&operation, 2, expiry).await?,
                ForkOperationClaimOutcome::Resumed
            );
            let child_created_at = Timestamp::now();
            fleet
                .commit_fork_operation(
                    operation.child_vm_id,
                    operation.source_vm_id,
                    &operation.owner_key,
                    child_created_at,
                    Timestamp::now(),
                )
                .await?;
            let committed = fleet
                .get_fork_operation(operation.child_vm_id)
                .await?
                .ok_or_else(|| FleetError::Config("committed fork operation is missing".into()))?;
            assert_eq!(committed.status, ForkOperationStatus::Committed);
            assert_eq!(committed.source_vm_id, operation.source_vm_id);
            assert_eq!(
                committed.child_created_at,
                Some(normalize_timestamp_for_postgres(child_created_at))
            );

            fleet
                .release_vm_quota(&operation.owner_key, operation.child_vm_id)
                .await?;
            assert!(matches!(
                fleet
                    .reserve_vm_quota(
                        &operation.owner_key,
                        operation.child_vm_id,
                        usize::MAX,
                        expiry,
                    )
                    .await,
                Err(FleetError::Conflict(_))
            ));
            Ok::<(), FleetError>(())
        }
        .await;

        let client = fleet.pool.get().await?;
        client
            .execute(
                "DELETE FROM tenant_vm_reservations WHERE id = $1",
                &[&operation.child_vm_id],
            )
            .await?;
        client
            .execute(
                "DELETE FROM fleet_vm_fork_operations WHERE child_vm_id = $1",
                &[&operation.child_vm_id],
            )
            .await?;
        result
    }

    #[tokio::test]
    async fn vm_env_is_shared_by_the_fleet_and_owned_by_one_tenant() -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            eprintln!("skipping PostgreSQL env test: TARIT_TEST_DATABASE_URL is absent");
            return Ok(());
        };
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let owner = format!("env-{}", Uuid::new_v4());
        let host = format!("env-host-{}", Uuid::new_v4());
        let vm = Uuid::new_v4();
        let env = std::collections::BTreeMap::from([("MODE".to_owned(), "test".to_owned())]);
        // No fleet VM, no row.
        assert!(matches!(
            fleet.set_vm_env(&owner, vm, &env).await,
            Err(FleetError::NotFound)
        ));
        fleet.upsert_vm(&test_vm(vm, &host, &owner)).await?;
        assert_eq!(fleet.get_vm_env(&owner, vm).await?, None);
        fleet.set_vm_env(&owner, vm, &env).await?;
        assert_eq!(fleet.get_vm_env(&owner, vm).await?, Some(env.clone()));
        assert_eq!(fleet.get_vm_env("someone-else", vm).await?, None);
        assert!(fleet.set_vm_env("someone-else", vm, &env).await.is_err());
        // Clearing keeps a row, and a startup seed does not bring old values back.
        fleet.set_vm_env(&owner, vm, &Default::default()).await?;
        fleet.seed_vm_env(&owner, vm, &env).await?;
        assert_eq!(
            fleet.get_vm_env(&owner, vm).await?,
            Some(Default::default())
        );
        let fresh = Uuid::new_v4();
        fleet.upsert_vm(&test_vm(fresh, &host, &owner)).await?;
        fleet.seed_vm_env(&owner, fresh, &env).await?;
        assert_eq!(fleet.get_vm_env(&owner, fresh).await?, Some(env));
        Ok(())
    }

    #[tokio::test]
    async fn vm_labels_are_shared_by_the_fleet_and_owned_by_one_tenant() -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            eprintln!("skipping PostgreSQL labels test: TARIT_TEST_DATABASE_URL is absent");
            return Ok(());
        };
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let owner = format!("labels-{}", Uuid::new_v4());
        let vm = Uuid::new_v4();
        let labels = std::collections::BTreeMap::from([("user".to_owned(), "u-1".to_owned())]);
        assert_eq!(fleet.get_vm_labels(&owner, vm).await?, None);
        let stored = fleet.set_vm_labels(&owner, vm, &labels).await?;
        assert_eq!(stored, labels);
        assert_eq!(fleet.get_vm_labels(&owner, vm).await?, Some(labels.clone()));
        assert_eq!(fleet.get_vm_labels("someone-else", vm).await?, None);
        let theirs = std::collections::BTreeMap::from([("user".to_owned(), "u-2".to_owned())]);
        for write in [theirs, Default::default()] {
            let refused = fleet.set_vm_labels("someone-else", vm, &write).await;
            assert!(
                matches!(refused, Err(FleetError::Conflict(_))),
                "{refused:?}"
            );
        }
        let listed = fleet.list_vm_labels(Some(&owner)).await?;
        assert_eq!(listed.get(&vm), Some(&labels));
        // Clearing keeps a row, and a startup seed does not bring old labels back.
        fleet.set_vm_labels(&owner, vm, &Default::default()).await?;
        fleet.seed_vm_labels(&owner, vm, &labels).await?;
        assert_eq!(
            fleet.get_vm_labels(&owner, vm).await?,
            Some(Default::default())
        );
        let fresh = Uuid::new_v4();
        fleet.seed_vm_labels(&owner, fresh, &labels).await?;
        assert_eq!(fleet.get_vm_labels(&owner, fresh).await?, Some(labels));
        Ok(())
    }

    #[tokio::test]
    async fn usage_sums_per_key_or_per_vm() -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            eprintln!("skipping PostgreSQL usage test: TARIT_TEST_DATABASE_URL is absent");
            return Ok(());
        };
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let key = format!("usage-key-{}", Uuid::new_v4());
        let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
        let now = Timestamp::now();
        let event = |vm_id, kind, seconds, duration_ms, offset_ms| UsageEvent {
            id: Uuid::new_v4(),
            api_key_id: key.clone(),
            owner_key: "usage-owner".into(),
            host_id: "usage-host".into(),
            vm_id,
            kind,
            seconds,
            duration_ms,
            window_start: now,
            window_end: now + time::SignedDuration::milliseconds(offset_ms),
            created_at: now,
            memory_mib: None,
            vcpus: None,
        };
        fleet
            .insert_usage_events(&[
                UsageEvent {
                    memory_mib: Some(1024),
                    vcpus: Some(2),
                    ..event(
                        first,
                        tarit_types::UsageKind::VmRuntime,
                        Some(10.0),
                        None,
                        1,
                    )
                },
                event(first, tarit_types::UsageKind::Exec, None, Some(7), 2),
                event(
                    second,
                    tarit_types::UsageKind::VmRuntime,
                    Some(4.0),
                    None,
                    3,
                ),
            ])
            .await?;
        let from = now - time::SignedDuration::seconds(1);
        let to = now + time::SignedDuration::seconds(1);
        let by_key = fleet
            .usage_summary(
                UsageFilter {
                    api_key_id: Some(&key),
                    ..UsageFilter::default()
                },
                from,
                to,
            )
            .await?;
        assert_eq!(by_key.len(), 1);
        assert_eq!(
            (
                by_key[0].vm_id,
                by_key[0].vm_runtime_seconds,
                by_key[0].exec_count
            ),
            (None, 14.0, 1)
        );
        assert_eq!(
            (
                by_key[0].vcpu_seconds,
                by_key[0].memory_mib_seconds,
                by_key[0].unshaped_runtime_seconds
            ),
            (20.0, 10240.0, 4.0)
        );
        let mut per_vm = fleet
            .usage_summary(
                UsageFilter {
                    api_key_id: Some(&key),
                    per_vm: true,
                    ..UsageFilter::default()
                },
                from,
                to,
            )
            .await?
            .into_iter()
            .map(|row| {
                (
                    row.vm_id.unwrap(),
                    row.vm_runtime_seconds,
                    row.exec_duration_ms,
                )
            })
            .collect::<Vec<_>>();
        per_vm.sort_by_key(|(vm, _, _)| *vm);
        let mut wanted = vec![(first, 10.0, 7), (second, 4.0, 0)];
        wanted.sort_by_key(|(vm, _, _)| *vm);
        assert_eq!(per_vm, wanted);
        let one = fleet
            .usage_summary(
                UsageFilter {
                    vm_id: Some(second),
                    per_vm: true,
                    ..UsageFilter::default()
                },
                from,
                to,
            )
            .await?;
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].vm_id, Some(second));
        // Usage belongs to the key that caused it: a VM that another key ran
        // a command in has a row for each key, and together they are the VM's.
        let other_key = format!("usage-other-{}", Uuid::new_v4());
        fleet
            .insert_usage_events(&[UsageEvent {
                api_key_id: other_key.clone(),
                ..event(second, tarit_types::UsageKind::Exec, None, Some(5), 4)
            }])
            .await?;
        let mut split = fleet
            .usage_summary(
                UsageFilter {
                    vm_id: Some(second),
                    per_vm: true,
                    ..UsageFilter::default()
                },
                from,
                to,
            )
            .await?
            .into_iter()
            .map(|row| (row.api_key_id, row.vm_runtime_seconds, row.exec_count))
            .collect::<Vec<_>>();
        split.sort_by(|a, b| a.0.cmp(&b.0));
        let mut wanted = vec![(key.clone(), 4.0, 0), (other_key, 0.0, 1)];
        wanted.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(split, wanted);
        Ok(())
    }

    #[tokio::test]
    async fn cordon_survives_heartbeats_and_counts_only_live_vms() -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            eprintln!("skipping PostgreSQL cordon test: TARIT_TEST_DATABASE_URL is absent");
            return Ok(());
        };
        if database_url.is_empty() {
            return Ok(());
        }
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let suffix = Uuid::new_v4();
        let host = format!("cordon-host-{suffix}");
        let owner = format!("cordon-owner-{suffix}");
        let heartbeat = host_record_from_capacity(
            &host,
            Uuid::new_v4(),
            None,
            Some("https://cordon.invalid:8443".into()),
            1,
            4,
            4096,
        );
        let running = test_vm(Uuid::new_v4(), &host, &owner);
        let mut hibernated = test_vm(Uuid::new_v4(), &host, &owner);
        hibernated.status = VmStatus::Hibernated;

        let result = async {
            assert!(matches!(
                fleet.set_host_schedulable(&host, false, None).await,
                Err(FleetError::NotFound)
            ));
            fleet.upsert_host(&heartbeat).await?;
            assert!(fleet.host_is_schedulable(&host).await?);
            fleet.upsert_vm(&running).await?;
            fleet.upsert_vm(&hibernated).await?;

            fleet
                .set_host_schedulable(&host, false, Some("upgrade"))
                .await?;
            fleet.upsert_host(&heartbeat).await?;
            assert!(!fleet.host_is_schedulable(&host).await?);
            assert!(fleet.unschedulable_hosts().await?.contains(&host));
            let node = fleet
                .list_node_states()
                .await?
                .into_iter()
                .find(|node| node.host_id == host)
                .expect("registered node is listed");
            assert!(!node.schedulable);
            assert_eq!(node.cordon_reason.as_deref(), Some("upgrade"));
            assert_eq!((node.active_vms, node.hibernated_vms), (1, 1));

            // A drain cordons again without a reason; the recorded one stays.
            fleet.set_host_schedulable(&host, false, None).await?;
            let reason = |nodes: Vec<NodeState>| {
                nodes
                    .into_iter()
                    .find(|node| node.host_id == host)
                    .and_then(|node| node.cordon_reason)
            };
            assert_eq!(
                reason(fleet.list_node_states().await?).as_deref(),
                Some("upgrade")
            );

            fleet
                .set_host_schedulable(&host, true, Some("ignored"))
                .await?;
            assert!(fleet.host_is_schedulable(&host).await?);
            assert_eq!(reason(fleet.list_node_states().await?), None);
            assert!(!fleet.unschedulable_hosts().await?.contains(&host));
            Ok::<_, FleetError>(())
        }
        .await;
        let client = fleet.pool.get().await?;
        client
            .execute("DELETE FROM fleet_vms WHERE host_id = $1", &[&host])
            .await?;
        client
            .execute("DELETE FROM fleet_hosts WHERE host_id = $1", &[&host])
            .await?;
        result
    }

    #[tokio::test]
    async fn a_volume_copy_source_is_copying_until_released() -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            eprintln!("skipping PostgreSQL volume copy test: TARIT_TEST_DATABASE_URL is absent");
            return Ok(());
        };
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let suffix = Uuid::new_v4();
        let owner = format!("copy-owner-{suffix}");
        let host = format!("copy-host-{suffix}");
        let mut volume = test_volume(&owner, &host, suffix);
        volume.host_id = None;
        volume.provider = "nfs_v4_1_block".into();
        volume.status = VolumeStatus::Available;
        fleet.insert_volume(&volume).await?;
        let copying = fleet
            .transition_volume_on_host(
                &owner,
                volume.id,
                VolumeTransition {
                    expected_status: VolumeStatus::Available,
                    expected_revision: volume.revision,
                    status: VolumeStatus::Copying,
                    last_error: None,
                    updated_at: Timestamp::now(),
                    expected_backing_key: None,
                },
                Some(&host),
            )
            .await?;
        assert_eq!(copying.status, VolumeStatus::Copying);
        assert_eq!(
            fleet.get_volume(&owner, volume.id).await?.status,
            VolumeStatus::Copying
        );
        // A second reservation of the same revision loses.
        assert!(fleet
            .transition_volume(
                &owner,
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
            .await
            .is_err());
        // A taritd that stopped mid-copy releases it at startup.
        assert_eq!(fleet.release_copying_volumes("other-host").await?, 0);
        assert_eq!(fleet.release_copying_volumes(&host).await?, 1);
        let released = fleet.get_volume(&owner, volume.id).await?;
        assert_eq!(released.status, VolumeStatus::Available);
        assert!(released.revision > copying.revision);
        Ok(())
    }

    /// `backing_key` is an added nullable column on volumes and attachments:
    /// a key round-trips through both, a row written without one reads as
    /// legacy, and connecting again migrates nothing twice. The column is a
    /// UUID, so PostgreSQL itself refuses anything else.
    #[tokio::test]
    async fn fleet_volume_backing_keys_round_trip() -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            eprintln!("skipping PostgreSQL backing key test: TARIT_TEST_DATABASE_URL is absent");
            return Ok(());
        };
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let suffix = Uuid::new_v4();
        let (owner, host) = (format!("key-owner-{suffix}"), format!("key-host-{suffix}"));
        let microseconds = |mut volume: VolumeRecord| {
            volume.created_at = volume.created_at.to_microsecond_precision();
            volume.updated_at = volume.updated_at.to_microsecond_precision();
            volume.status = VolumeStatus::Available;
            volume
        };
        let keyed = microseconds(VolumeRecord {
            backing_key: Some(Uuid::new_v4()),
            ..test_volume(&owner, &host, Uuid::new_v4())
        });
        let legacy = microseconds(test_volume(&owner, &host, Uuid::new_v4()));
        let vm = test_vm(Uuid::new_v4(), &host, &owner);
        let now = Timestamp::now().to_microsecond_precision();
        let attachment = |volume: &VolumeRecord, device_index| VmVolumeAttachmentRecord {
            vm_id: vm.id,
            volume_id: volume.id,
            device_index,
            owner_key: owner.clone(),
            mode: VolumeAttachmentMode::ReadOnly,
            volume_generation: 1,
            created_at: now,
            backing_key: volume.backing_key,
        };
        let attachments = vec![attachment(&keyed, 0), attachment(&legacy, 1)];
        let result = async {
            assert_eq!(fleet.insert_volume(&keyed).await?, keyed);
            assert_eq!(fleet.insert_volume(&legacy).await?, legacy);
            fleet.upsert_vm(&vm).await?;
            // An attachment naming another incarnation is refused.
            let wrong = [
                VmVolumeAttachmentRecord {
                    backing_key: None,
                    ..attachment(&keyed, 0)
                },
                VmVolumeAttachmentRecord {
                    backing_key: Some(Uuid::new_v4()),
                    ..attachment(&legacy, 1)
                },
            ];
            for attachment in wrong {
                assert!(fleet.bind_vm_volumes(&[attachment]).await.is_err());
            }
            fleet.bind_vm_volumes(&attachments).await?;
            let again = PostgresFleet::connect(&database_url).await?;
            assert_eq!(again.get_volume(&owner, keyed.id).await?, keyed);
            assert_eq!(again.get_volume(&owner, legacy.id).await?, legacy);
            assert_eq!(
                again.list_vm_volume_attachments(&owner, vm.id).await?,
                attachments
            );
            // A replay matches the attachment only if it names the same
            // incarnation the attachment recorded.
            let replaced = Some(Uuid::new_v4());
            fleet
                .pool
                .get()
                .await?
                .execute(
                    "UPDATE fleet_volumes SET backing_key = $1 WHERE id = $2",
                    &[&replaced, &keyed.id],
                )
                .await?;
            let replay = VmVolumeAttachmentRecord {
                backing_key: replaced,
                ..attachment(&keyed, 0)
            };
            assert!(matches!(
                fleet.bind_vm_volumes(&[replay]).await,
                Err(FleetError::Conflict(_))
            ));
            Ok::<_, FleetError>(())
        }
        .await;
        let _ = fleet.unbind_vm_volumes(&owner, vm.id).await;
        let _ = fleet.delete_vm(&vm).await;
        let client = fleet.pool.get().await?;
        client
            .execute("DELETE FROM fleet_volumes WHERE owner_key = $1", &[&owner])
            .await?;
        result
    }

    /// Every change to a fleet volume row names the incarnation it expects:
    /// a row with another key, or with none, is not changed.
    #[tokio::test]
    async fn fleet_volume_changes_require_the_expected_incarnation() -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            eprintln!("skipping PostgreSQL incarnation test: TARIT_TEST_DATABASE_URL is absent");
            return Ok(());
        };
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let suffix = Uuid::new_v4();
        let owner = format!("incarnation-owner-{suffix}");
        let key = Some(Uuid::new_v4());
        let volume = VolumeRecord {
            status: VolumeStatus::Creating,
            backing_key: key,
            ..test_volume(&owner, &format!("incarnation-host-{suffix}"), suffix)
        };
        let now = Timestamp::now();
        let publish = |expected_backing_key| VolumeTransition {
            expected_status: VolumeStatus::Creating,
            expected_revision: volume.revision,
            expected_backing_key,
            status: VolumeStatus::Available,
            last_error: None,
            updated_at: now,
        };
        let others = [None, Some(Uuid::new_v4())];
        let result = async {
            fleet.insert_volume(&volume).await?;
            for other in others {
                assert!(fleet
                    .transition_volume(&owner, volume.id, publish(other))
                    .await
                    .is_err());
            }
            let available = fleet
                .transition_volume(&owner, volume.id, publish(key))
                .await?;
            for other in others {
                assert!(fleet
                    .begin_volume_delete(
                        &owner,
                        volume.id,
                        VolumeStatus::Available,
                        available.revision,
                        other,
                        now,
                    )
                    .await
                    .is_err());
            }
            let deleting = fleet
                .begin_volume_delete(
                    &owner,
                    volume.id,
                    VolumeStatus::Available,
                    available.revision,
                    key,
                    now,
                )
                .await?;
            for other in others {
                assert!(matches!(
                    fleet
                        .delete_volume_metadata(&owner, volume.id, deleting.revision, other)
                        .await,
                    Err(FleetError::Conflict(_))
                ));
            }
            fleet
                .delete_volume_metadata(&owner, volume.id, deleting.revision, key)
                .await
        }
        .await;
        let client = fleet.pool.get().await?;
        client
            .execute("DELETE FROM fleet_volumes WHERE owner_key = $1", &[&owner])
            .await?;
        result
    }

    /// `init_fingerprint` is an added nullable column: a v0.2.0 table
    /// migrates with its rows unmarked, and the statements a v0.2.0 taritd
    /// runs on `fleet_volumes` (copied from that release) still work on the
    /// new schema without disturbing a marked row.
    #[tokio::test]
    async fn fleet_volume_init_fingerprint_is_additive_and_v0_2_0_statements_still_work(
    ) -> Result<(), FleetError> {
        const V0_2_0_VOLUME_COLUMNS: &str =
            "id, owner_key, name, provider, storage_class, size_bytes, status,
  read_only_many, read_write_once, read_write_many, snapshots, clones,
  host_id, region, zone, generation, revision, last_error, created_at, updated_at";
        const V0_2_0_INSERT: &str = "INSERT INTO fleet_volumes (
                   id, owner_key, name, provider, storage_class, size_bytes, status,
                   read_only_many, read_write_once, read_write_many, snapshots, clones,
                   host_id, region, zone, generation, revision, last_error, created_at, updated_at
                 ) VALUES (
                   $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20
                 ) ON CONFLICT DO NOTHING";
        async fn v0_2_0_insert(
            client: &tokio_postgres::Client,
            volume: &VolumeRecord,
        ) -> Result<u64, FleetError> {
            Ok(client
                .execute(
                    V0_2_0_INSERT,
                    &[
                        &volume.id,
                        &volume.owner_key,
                        &volume.name,
                        &volume.provider,
                        &volume.storage_class.as_str(),
                        &u64_to_sql_i64(volume.size_bytes)?,
                        &volume.status.as_str(),
                        &volume.capabilities.read_only_many,
                        &volume.capabilities.read_write_once,
                        &volume.capabilities.read_write_many,
                        &volume.capabilities.snapshots,
                        &volume.capabilities.clones,
                        &volume.host_id,
                        &volume.region,
                        &volume.zone,
                        &u64_to_sql_i64(volume.generation)?,
                        &u64_to_sql_i64(volume.revision)?,
                        &volume.last_error,
                        &volume.created_at,
                        &volume.updated_at,
                    ],
                )
                .await?)
        }
        let Some(database_url) = postgres_test_database_url() else {
            eprintln!(
                "skipping PostgreSQL volume fingerprint test: TARIT_TEST_DATABASE_URL is absent"
            );
            return Ok(());
        };
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let client = fleet.pool.get().await?;
        let suffix = Uuid::new_v4();
        let owner = format!("fingerprint-owner-{suffix}");
        let host = format!("fingerprint-host-{suffix}");
        // PostgreSQL rounds timestamps to microseconds.
        let microseconds = |mut volume: VolumeRecord| {
            volume.created_at = volume.created_at.to_microsecond_precision();
            volume.updated_at = volume.updated_at.to_microsecond_precision();
            volume
        };

        // A database last migrated by v0.2.0, in a schema of its own.
        let schema = format!("fingerprint_{}", suffix.simple());
        client
            .batch_execute(&format!(
                "CREATE SCHEMA {schema};
                 SET search_path TO {schema};
                 CREATE TABLE IF NOT EXISTS fleet_volumes (
  id UUID PRIMARY KEY,
  owner_key TEXT NOT NULL,
  name TEXT NOT NULL,
  provider TEXT NOT NULL,
  storage_class TEXT NOT NULL CHECK (storage_class IN ('block','filesystem','object')),
  size_bytes BIGINT NOT NULL CHECK (size_bytes > 0),
  status TEXT NOT NULL CHECK (status IN ('creating','available','copying','deleting','error')),
  read_only_many BOOLEAN NOT NULL,
  read_write_once BOOLEAN NOT NULL,
  read_write_many BOOLEAN NOT NULL,
  snapshots BOOLEAN NOT NULL,
  clones BOOLEAN NOT NULL,
  host_id TEXT,
  region TEXT,
  zone TEXT,
  generation BIGINT NOT NULL CHECK (generation > 0),
  revision BIGINT NOT NULL CHECK (revision > 0),
  last_error TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  UNIQUE(owner_key, name)
);"
            ))
            .await?;
        let legacy = microseconds(test_volume(&owner, &host, Uuid::new_v4()));
        let inserted = v0_2_0_insert(&client, &legacy).await;
        client.batch_execute("RESET search_path").await?;
        let separator = if database_url.contains('?') { '&' } else { '?' };
        let migrated = async {
            inserted?;
            let old = PostgresFleet::connect(&format!(
                "{database_url}{separator}options=-csearch_path%3D{schema}"
            ))
            .await?;
            assert_eq!(old.get_volume(&owner, legacy.id).await?, legacy);
            Ok::<_, FleetError>(())
        }
        .await;
        client
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
        migrated?;

        let blank = "v1;kind=blank;source=;vm=;snapshot=0";
        let marked = microseconds(VolumeRecord {
            init_fingerprint: Some(blank.into()),
            ..test_volume(&owner, &host, Uuid::new_v4())
        });
        let written_by_old = microseconds(test_volume(&owner, &host, Uuid::new_v4()));
        let result = async {
            assert_eq!(fleet.insert_volume(&marked).await?, marked);
            assert_eq!(fleet.get_volume(&owner, marked.id).await?, marked);
            // Only the creating insert writes it: a replay that names
            // another source neither replaces it nor is refused here.
            let replay = VolumeRecord {
                init_fingerprint: Some(format!(
                    "v1;kind=volume;source={};vm=;snapshot=0",
                    legacy.id
                )),
                ..marked.clone()
            };
            assert_eq!(fleet.insert_volume(&replay).await?, marked);
            assert_eq!(fleet.list_volumes(&owner).await?, vec![marked.clone()]);
            let available = fleet
                .transition_volume(
                    &owner,
                    marked.id,
                    VolumeTransition {
                        expected_status: VolumeStatus::Creating,
                        expected_revision: 1,
                        status: VolumeStatus::Available,
                        last_error: None,
                        updated_at: Timestamp::now(),
                        expected_backing_key: None,
                    },
                )
                .await?;
            assert_eq!(available.init_fingerprint.as_deref(), Some(blank));

            // What a v0.2.0 taritd does with the same database.
            assert_eq!(v0_2_0_insert(&client, &written_by_old).await?, 1);
            assert_eq!(
                fleet.get_volume(&owner, written_by_old.id).await?,
                written_by_old
            );
            let row = client
                .query_one(
                    &format!(
                        "SELECT {V0_2_0_VOLUME_COLUMNS} FROM fleet_volumes
                     WHERE id = $1 OR (owner_key = $2 AND name = $3)"
                    ),
                    &[&marked.id, &owner, &marked.name],
                )
                .await?;
            assert_eq!(row.len(), 20);
            assert_eq!(row.get::<_, String>(6), "available");
            let now = Timestamp::now();
            let row = client
                .query_one(
                    &format!(
                        "UPDATE fleet_volumes
                     SET status = $5, revision = $6, last_error = $7, updated_at = $8
                     WHERE id = $1 AND owner_key = $2 AND status = $3 AND revision = $4
                     RETURNING {V0_2_0_VOLUME_COLUMNS}"
                    ),
                    &[
                        &marked.id,
                        &owner,
                        &"available",
                        &2_i64,
                        &"copying",
                        &3_i64,
                        &None::<String>,
                        &now,
                    ],
                )
                .await?;
            assert_eq!(row.len(), 20);
            assert_eq!(
                client
                    .execute(
                        "UPDATE fleet_volumes SET status = 'available', revision = revision + 1, updated_at = now()
                  WHERE status = 'copying' AND host_id = $1",
                        &[&host],
                    )
                    .await?,
                1
            );
            let row = client
                .query_one(
                    "SELECT status, revision FROM fleet_volumes
                 WHERE id = $1 AND owner_key = $2 FOR UPDATE",
                    &[&marked.id, &owner],
                )
                .await?;
            assert_eq!(
                (row.get::<_, String>(0), row.get::<_, i64>(1)),
                ("available".into(), 4)
            );
            let row = client
                .query_one(
                    &format!(
                        "UPDATE fleet_volumes
                     SET status = 'deleting', revision = $3, last_error = NULL, updated_at = $4
                     WHERE id = $1 AND owner_key = $2 RETURNING {V0_2_0_VOLUME_COLUMNS}"
                    ),
                    &[&marked.id, &owner, &5_i64, &now],
                )
                .await?;
            assert_eq!(row.len(), 20);
            let deleting = fleet.get_volume(&owner, marked.id).await?;
            assert_eq!(deleting.status, VolumeStatus::Deleting);
            assert_eq!(deleting.init_fingerprint.as_deref(), Some(blank));
            assert_eq!(
                client
                    .execute(
                        "DELETE FROM fleet_volumes v
                 WHERE v.id = $1 AND v.owner_key = $2 AND v.status = 'deleting'
                   AND v.revision = $3
                   AND NOT EXISTS (
                     SELECT 1 FROM fleet_vm_volume_attachments a WHERE a.volume_id = v.id
                   )",
                        &[&marked.id, &owner, &5_i64],
                    )
                    .await?,
                1
            );
            assert!(matches!(
                fleet.get_volume(&owner, marked.id).await,
                Err(FleetError::NotFound)
            ));
            Ok::<_, FleetError>(())
        }
        .await;
        client
            .execute(
                "DELETE FROM fleet_volumes WHERE id = ANY($1)",
                &[&vec![marked.id, written_by_old.id]],
            )
            .await?;
        result
    }

    #[tokio::test]
    async fn fleet_volumes_are_tenant_scoped_cas_fenced_and_single_writer() -> Result<(), FleetError>
    {
        let Some(database_url) = postgres_test_database_url() else {
            eprintln!("skipping PostgreSQL volume test: TARIT_TEST_DATABASE_URL is absent");
            return Ok(());
        };
        if database_url.is_empty() {
            return Ok(());
        }
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let suffix = Uuid::new_v4();
        let owner = format!("volume-owner-{suffix}");
        let foreign = format!("volume-foreign-{suffix}");
        let host = format!("volume-host-{suffix}");
        let volume = test_volume(&owner, &host, suffix);
        let mut rwx_a = test_volume(&owner, &host, Uuid::new_v4());
        rwx_a.status = VolumeStatus::Available;
        rwx_a.capabilities.read_write_once = false;
        rwx_a.capabilities.read_write_many = true;
        let mut rwx_b = test_volume(&owner, &host, Uuid::new_v4());
        rwx_b.status = VolumeStatus::Available;
        rwx_b.capabilities.read_write_once = false;
        rwx_b.capabilities.read_write_many = true;
        let vm_a = test_vm(Uuid::new_v4(), &host, &owner);
        let vm_b = test_vm(Uuid::new_v4(), &host, &owner);
        let vm_c = test_vm(Uuid::new_v4(), &host, &owner);

        let result = async {
            assert_eq!(fleet.insert_volume(&volume).await?, volume);
            assert_eq!(fleet.insert_volume(&volume).await?.id, volume.id);
            let mut conflicting = volume.clone();
            conflicting.size_bytes += 1;
            assert!(matches!(
                fleet.insert_volume(&conflicting).await,
                Err(FleetError::Conflict(_))
            ));
            assert!(matches!(
                fleet.get_volume(&foreign, volume.id).await,
                Err(FleetError::NotFound)
            ));
            assert_eq!(fleet.list_volumes(&owner).await?.len(), 1);

            let available = fleet
                .transition_volume(
                    &owner,
                    volume.id,
                    VolumeTransition {
                        expected_status: VolumeStatus::Creating,
                        expected_revision: 1,
                        status: VolumeStatus::Available,
                        last_error: None,
                        updated_at: Timestamp::now(),
                        expected_backing_key: None,
                    },
                )
                .await?;
            assert_eq!(available.status, VolumeStatus::Available);
            assert_eq!(available.revision, 2);
            assert!(matches!(
                fleet
                    .transition_volume(
                        &owner,
                        volume.id,
                        VolumeTransition {
                            expected_status: VolumeStatus::Creating,
                            expected_revision: 1,
                            status: VolumeStatus::Error,
                            last_error: Some("stale"),
                            updated_at: Timestamp::now(),
                            expected_backing_key: None,
                        },
                    )
                    .await,
                Err(FleetError::Conflict(_))
            ));

            for vm in [&vm_a, &vm_b, &vm_c] {
                fleet.upsert_vm(vm).await?;
            }
            fleet.insert_volume(&rwx_a).await?;
            fleet.insert_volume(&rwx_b).await?;
            let rwx_attachment = |vm_id, volume_id, device_index| VmVolumeAttachmentRecord {
                vm_id,
                volume_id,
                device_index,
                owner_key: owner.clone(),
                mode: VolumeAttachmentMode::ReadWrite,
                volume_generation: 1,
                created_at: Timestamp::now(),
                backing_key: None,
            };
            let forward = [
                rwx_attachment(vm_b.id, rwx_a.id, 0),
                rwx_attachment(vm_b.id, rwx_b.id, 1),
            ];
            let reverse = [
                rwx_attachment(vm_c.id, rwx_b.id, 0),
                rwx_attachment(vm_c.id, rwx_a.id, 1),
            ];
            tokio::time::timeout(Duration::from_secs(3), async {
                tokio::try_join!(
                    fleet.bind_vm_volumes(&forward),
                    fleet.bind_vm_volumes(&reverse)
                )
            })
            .await
            .map_err(|_| FleetError::Conflict("multi-volume bind deadlocked".into()))??;
            assert_eq!(fleet.volume_attachment_count(&owner, rwx_a.id).await?, 2);
            assert_eq!(fleet.volume_attachment_count(&owner, rwx_b.id).await?, 2);
            fleet.unbind_vm_volumes(&owner, vm_b.id).await?;
            fleet.unbind_vm_volumes(&owner, vm_c.id).await?;
            let attachment = |vm_id, device_index, mode| VmVolumeAttachmentRecord {
                vm_id,
                volume_id: volume.id,
                device_index,
                owner_key: owner.clone(),
                mode,
                volume_generation: 1,
                created_at: Timestamp::now(),
                backing_key: None,
            };
            let writer = attachment(vm_a.id, 0, VolumeAttachmentMode::ReadWrite);
            fleet.bind_vm_volumes(std::slice::from_ref(&writer)).await?;
            fleet.bind_vm_volumes(std::slice::from_ref(&writer)).await?;
            // Granting the writer advanced the revision once; the replay did not.
            assert_eq!(fleet.get_volume(&owner, volume.id).await?.revision, 3);
            let listed = fleet.list_vm_volume_attachments(&owner, vm_a.id).await?;
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].vm_id, writer.vm_id);
            assert_eq!(listed[0].volume_id, writer.volume_id);
            assert_eq!(listed[0].device_index, writer.device_index);
            assert_eq!(listed[0].owner_key, writer.owner_key);
            assert_eq!(listed[0].mode, writer.mode);
            assert_eq!(listed[0].volume_generation, writer.volume_generation);
            assert_eq!(fleet.volume_attachment_count(&owner, volume.id).await?, 1);
            assert!(matches!(
                fleet
                    .bind_vm_volumes(&[attachment(vm_b.id, 0, VolumeAttachmentMode::ReadOnly)])
                    .await,
                Err(FleetError::Conflict(_))
            ));
            assert!(matches!(
                fleet
                    .begin_volume_delete(
                        &owner,
                        volume.id,
                        VolumeStatus::Available,
                        3,
                        None,
                        Timestamp::now()
                    )
                    .await,
                Err(FleetError::Conflict(_))
            ));

            fleet.delete_vm(&vm_a).await?;
            let reader_b = attachment(vm_b.id, 0, VolumeAttachmentMode::ReadOnly);
            let reader_c = attachment(vm_c.id, 0, VolumeAttachmentMode::ReadOnly);
            fleet.bind_vm_volumes(&[reader_b]).await?;
            fleet.bind_vm_volumes(&[reader_c]).await?;
            assert_eq!(fleet.volume_attachment_count(&owner, volume.id).await?, 2);
            // Readers cannot change the contents.
            assert_eq!(fleet.get_volume(&owner, volume.id).await?.revision, 3);
            fleet.delete_vm(&vm_b).await?;
            fleet.delete_vm(&vm_c).await?;
            assert_eq!(fleet.volume_attachment_count(&owner, volume.id).await?, 0);

            let deleting = fleet
                .begin_volume_delete(
                    &owner,
                    volume.id,
                    VolumeStatus::Available,
                    3,
                    None,
                    Timestamp::now(),
                )
                .await?;
            assert_eq!(deleting.status, VolumeStatus::Deleting);
            assert_eq!(deleting.revision, 4);
            fleet
                .delete_volume_metadata(&owner, volume.id, 4, None)
                .await?;
            assert!(matches!(
                fleet.get_volume(&owner, volume.id).await,
                Err(FleetError::NotFound)
            ));
            Ok::<(), FleetError>(())
        }
        .await;

        let client = fleet.pool.get().await?;
        client
            .execute(
                "DELETE FROM fleet_vm_volume_attachments WHERE volume_id = $1",
                &[&volume.id],
            )
            .await?;
        client
            .execute(
                "DELETE FROM fleet_vms WHERE id = ANY($1)",
                &[&vec![vm_a.id, vm_b.id, vm_c.id]],
            )
            .await?;
        client
            .execute("DELETE FROM fleet_volumes WHERE id = $1", &[&volume.id])
            .await?;
        client
            .execute(
                "DELETE FROM fleet_volumes WHERE id = ANY($1)",
                &[&vec![rwx_a.id, rwx_b.id]],
            )
            .await?;
        result
    }

    #[tokio::test]
    async fn artifact_replication_and_branch_cas_use_postgres_when_database_is_configured(
    ) -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            eprintln!(
                "skipping PostgreSQL artifact/branch test: TARIT_TEST_DATABASE_URL is absent"
            );
            return Ok(());
        };
        if database_url.is_empty() {
            return Ok(());
        }
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect_with_replication_policy(&database_url, 2, 2).await?;
        let suffix = Uuid::new_v4();
        let owner = format!("tenant-{suffix}");
        let foreign_owner = format!("foreign-{suffix}");
        let host_a = format!("host-a-{suffix}");
        let host_b = format!("host-b-{suffix}");
        let host_c = format!("host-c-{suffix}");
        let session_a = Uuid::new_v4();
        let session_b = Uuid::new_v4();
        let session_c = Uuid::new_v4();
        let vm_id = Uuid::new_v4();
        let mut first = test_artifact(&owner, &host_a, suffix);
        first.source_vm_id = Some(vm_id);
        let second = test_artifact(&owner, &host_a, suffix);
        let foreign = test_artifact(&foreign_owner, &host_a, suffix);
        let branch = BranchRecord {
            branch_id: Uuid::new_v4(),
            owner_key: owner.clone(),
            name: format!("main-{suffix}"),
            head_artifact_id: first.artifact_id,
            source_vm_id: None,
            source_branch_id: None,
            revision: 1,
            created_at: Timestamp::now(),
            updated_at: Timestamp::now(),
        };
        let result = async {
            fleet
                .upsert_host(&host_record_from_capacity(
                    &host_a,
                    session_a,
                    None,
                    Some("https://host-a.invalid".into()),
                    0,
                    8,
                    8192,
                ))
                .await?;
            fleet
                .upsert_host(&host_record_from_capacity(
                    &host_c,
                    session_c,
                    None,
                    Some("https://host-c.invalid".into()),
                    0,
                    8,
                    8192,
                ))
                .await?;
            fleet
                .upsert_host(&host_record_from_capacity(
                    &host_b,
                    session_b,
                    None,
                    Some("https://host-b.invalid".into()),
                    0,
                    8,
                    8192,
                ))
                .await?;
            fleet.insert_artifact(&first).await?;
            fleet.insert_artifact(&first).await?;
            fleet.insert_artifact(&second).await?;
            fleet.insert_artifact(&foreign).await?;
            if fleet
                .list_artifact_replicas(&owner, first.artifact_id)
                .await?
                .len()
                != 1
            {
                return Err(FleetError::Config(
                    "idempotent artifact replay duplicated primary replica".into(),
                ));
            }
            let now = Timestamp::now();
            let replica = ArtifactReplicaRecord {
                artifact_id: first.artifact_id,
                owner_key: owner.clone(),
                host_id: host_b.clone(),
                failure_domain: "zone-b".into(),
                storage_locator: format!("/private/{suffix}/replica-b"),
                status: ArtifactReplicaStatus::Available,
                content_digest: first.content_digest.clone(),
                size_bytes: first.size_bytes,
                integrity_manifest_digest: first.integrity_manifest_digest.clone(),
                verified_at: Some(now),
                created_at: now,
                updated_at: now,
            };
            if fleet.upsert_artifact_replica(&replica).await? != ArtifactReplicationState::Ready {
                return Err(FleetError::Config(
                    "two verified failure domains did not become ready".into(),
                ));
            }
            let second_replica = ArtifactReplicaRecord {
                artifact_id: second.artifact_id,
                storage_locator: format!("/private/{suffix}/replica-b-second"),
                content_digest: second.content_digest.clone(),
                size_bytes: second.size_bytes,
                integrity_manifest_digest: second.integrity_manifest_digest.clone(),
                ..replica.clone()
            };
            if fleet.upsert_artifact_replica(&second_replica).await?
                != ArtifactReplicationState::Ready
            {
                return Err(FleetError::Config(
                    "second branch head did not satisfy replication policy".into(),
                ));
            }
            let mut hibernated_vm = test_vm(vm_id, &host_a, &owner);
            hibernated_vm.status = VmStatus::Hibernated;
            hibernated_vm = normalize_vm_timestamps_for_postgres(&hibernated_vm);
            fleet.upsert_vm(&hibernated_vm).await?;
            let policy = EgressPolicyRecord {
                vm_id,
                owner_key: owner.clone(),
                revision: 1,
                allowlist: vec!["203.0.113.10/32:443/tcp".into()],
                allow_existing: false,
                created_at: hibernated_vm.created_at,
                updated_at: hibernated_vm.updated_at,
            };
            let durable_hibernation = FleetHibernationRecord {
                vm_id,
                owner_key: owner.clone(),
                artifact_id: first.artifact_id,
                egress_policy: policy.clone(),
                idle_timeout_secs: Some(300),
                created_at: Timestamp::now(),
                updated_at: Timestamp::now(),
            };
            fleet.upsert_hibernation(&durable_hibernation).await?;
            assert_eq!(
                fleet.get_hibernation(&owner, vm_id).await?.idle_timeout_secs,
                Some(300)
            );
            if fleet
                .get_artifact(&owner, first.artifact_id)
                .await?
                .reference_count
                != 1
            {
                return Err(FleetError::Config(
                    "hibernation did not retain its artifact".into(),
                ));
            }
            if !matches!(
                fleet
                    .claim_hibernated_vm(
                        &owner,
                        vm_id,
                        &host_b,
                        session_b,
                    )
                    .await,
                Err(FleetError::Conflict(_))
            ) {
                return Err(FleetError::Config(
                    "healthy hibernated owner was stolen".into(),
                ));
            }
            if !matches!(
                fleet
                    .claim_hibernated_vm(
                        &foreign_owner,
                        vm_id,
                        &host_b,
                        session_b,
                    )
                    .await,
                Err(FleetError::NotFound)
            ) {
                return Err(FleetError::Config(
                    "cross-tenant hibernated claim was not hidden".into(),
                ));
            }
            let client = fleet.pool.get().await?;
            client
                .execute(
                    "UPDATE fleet_hosts SET last_heartbeat = NOW() - INTERVAL '1 hour'
                     WHERE host_id = $1",
                    &[&host_a],
                )
                .await?;
            let restarted =
                PostgresFleet::connect_with_replication_policy(&database_url, 2, 2).await?;
            if restarted
                .get_artifact(&owner, first.artifact_id)
                .await?
                .replication_state
                != ArtifactReplicationState::Degraded
            {
                return Err(FleetError::Config(
                    "startup trusted a replica on a stale host".into(),
                ));
            }
            let lease = fleet
                .try_acquire_artifact_repair_lease(
                    first.artifact_id,
                    &host_c,
                    session_c,
                    "zone-c",
                    Timestamp::now() + time::SignedDuration::seconds(30),
                )
                .await?
                .ok_or_else(|| FleetError::Config("repair lease was not acquired".into()))?;
            if fleet
                .try_acquire_artifact_repair_lease(
                    first.artifact_id,
                    &host_c,
                    session_c,
                    "zone-c",
                    Timestamp::now() + time::SignedDuration::seconds(30),
                )
                .await?
                .is_some()
                || fleet
                    .renew_artifact_repair_lease(
                        first.artifact_id,
                        &host_c,
                        Uuid::new_v4(),
                        lease,
                        Timestamp::now() + time::SignedDuration::seconds(30),
                    )
                    .await?
            {
                return Err(FleetError::Config(
                    "repair lease did not fence a duplicate or stale session".into(),
                ));
            }
            if !fleet
                .renew_artifact_repair_lease(
                    first.artifact_id,
                    &host_c,
                    session_c,
                    lease,
                    Timestamp::now() + time::SignedDuration::seconds(30),
                )
                .await?
            {
                return Err(FleetError::Config("repair lease did not renew".into()));
            }
            fleet
                .release_artifact_repair_lease(first.artifact_id, &host_c, session_c, lease)
                .await?;
            client.execute("UPDATE fleet_hosts SET last_heartbeat = statement_timestamp() + INTERVAL '1 hour' WHERE host_id = $1", &[&host_b]).await?;
            assert!(matches!(fleet.claim_hibernated_vm(&owner, vm_id, &host_b, session_b).await, Err(FleetError::Conflict(_))));
            client.execute("UPDATE fleet_hosts SET last_heartbeat = statement_timestamp() WHERE host_id = $1", &[&host_b]).await?;
            let claimed = fleet
                .claim_hibernated_vm(
                    &owner,
                    vm_id,
                    &host_b,
                    session_b,
                )
                .await?;
            if claimed.host_id != host_b || claimed.status != VmStatus::Hibernated {
                return Err(FleetError::Config(
                    "stale hibernated owner was not fenced and re-placed".into(),
                ));
            }
            if !matches!(
                fleet
                    .claim_hibernated_vm(
                        &owner,
                        vm_id,
                        &host_b,
                        Uuid::new_v4(),
                    )
                    .await,
                Err(FleetError::Conflict(_))
            ) {
                return Err(FleetError::Config(
                    "stale target boot session was accepted".into(),
                ));
            }
            let replacement_policy = EgressPolicyRecord {
                revision: 2,
                allow_existing: true,
                updated_at: Timestamp::now().to_microsecond_precision(),
                ..policy
            };
            fleet
                .update_hibernation_egress(&owner, vm_id, 1, &replacement_policy)
                .await?;
            if fleet.get_hibernation(&owner, vm_id).await?.egress_policy != replacement_policy {
                return Err(FleetError::Config(
                    "durable hibernation egress did not round-trip".into(),
                ));
            }
            fleet
                .upsert_host(&host_record_from_capacity(
                    &host_a,
                    Uuid::new_v4(),
                    None,
                    Some("https://host-a.invalid".into()),
                    0,
                    8,
                    8192,
                ))
                .await?;
            fleet.refresh_artifact_replication_health().await?;
            if fleet
                .get_artifact(&owner, first.artifact_id)
                .await?
                .replication_state
                != ArtifactReplicationState::Ready
            {
                return Err(FleetError::Config(
                    "fresh verified replica hosts did not restore readiness".into(),
                ));
            }
            let created = fleet.insert_branch(&branch).await?;
            let replay = fleet.insert_branch(&branch).await?;
            if created != replay
                || fleet
                    .get_artifact(&owner, first.artifact_id)
                    .await?
                    .reference_count
                    != 2
            {
                return Err(FleetError::Config(
                    "branch replay was not reference-idempotent".into(),
                ));
            }
            if !matches!(
                fleet
                    .delete_artifact_if_unreferenced(&owner, first.artifact_id)
                    .await,
                Err(FleetError::ArtifactReferenced(_))
            ) {
                return Err(FleetError::Config(
                    "branch head artifact was deleted while referenced".into(),
                ));
            }
            if !matches!(
                fleet
                    .update_branch_head(
                        &owner,
                        branch.branch_id,
                        1,
                        foreign.artifact_id,
                        Timestamp::now()
                    )
                    .await,
                Err(FleetError::NotFound)
            ) {
                return Err(FleetError::Config(
                    "cross-tenant branch head was accepted".into(),
                ));
            }
            let updated = fleet
                .update_branch_head(&owner, branch.branch_id, 1, second.artifact_id, Timestamp::now())
                .await?;
            if updated.revision != 2 || updated.head_artifact_id != second.artifact_id {
                return Err(FleetError::Config("branch CAS did not advance".into()));
            }
            if !matches!(
                fleet
                    .update_branch_head(&owner, branch.branch_id, 1, first.artifact_id, Timestamp::now())
                    .await,
                Err(FleetError::Conflict(_))
            ) {
                return Err(FleetError::Config("stale branch CAS was accepted".into()));
            }
            fleet.delete_branch(&owner, branch.branch_id).await?;
            if !matches!(
                fleet.get_artifact(&owner, second.artifact_id).await,
                Err(FleetError::NotFound)
            ) {
                return Err(FleetError::Config(
                    "branch deletion did not remove its unreferenced head".into(),
                ));
            }
            fleet.delete_vm(&claimed).await?;
            if !matches!(
                fleet.get_hibernation(&owner, vm_id).await,
                Err(FleetError::NotFound)
            ) {
                return Err(FleetError::Config(
                    "VM deletion retained its hibernation binding".into(),
                ));
            }
            if !matches!(
                fleet.get_artifact(&owner, first.artifact_id).await,
                Err(FleetError::NotFound)
            ) {
                return Err(FleetError::Config(
                    "VM deletion did not collect its final hibernation artifact".into(),
                ));
            }
            Ok::<(), FleetError>(())
        }
        .await;
        let client = fleet.pool.get().await?;
        client
            .execute(
                "DELETE FROM fleet_branches WHERE branch_id = $1",
                &[&branch.branch_id],
            )
            .await?;
        client
            .execute("DELETE FROM fleet_hibernations WHERE vm_id = $1", &[&vm_id])
            .await?;
        client
            .execute("DELETE FROM fleet_vms WHERE id = $1", &[&vm_id])
            .await?;
        for artifact in [&first, &second, &foreign] {
            client
                .execute(
                    "DELETE FROM fleet_artifacts WHERE artifact_id = $1",
                    &[&artifact.artifact_id],
                )
                .await?;
        }
        client
            .execute(
                "DELETE FROM fleet_hosts WHERE host_id = ANY($1)",
                &[&vec![host_a, host_b, host_c]],
            )
            .await?;
        result
    }

    #[test]
    fn vm_timestamp_normalization_matches_postgres_precision() {
        let mut vm = test_vm(Uuid::new_v4(), "host-a", "tenant-a");
        vm.created_at = Timestamp::from_timestamp(1_700_000_000, 123_456_789).unwrap();
        vm.updated_at = Timestamp::from_timestamp(1_700_000_001, 987_654_321).unwrap();

        let normalized = normalize_vm_timestamps_for_postgres(&vm);

        assert_eq!(normalized.created_at.nanosecond(), 123_456_000);
        assert_eq!(normalized.updated_at.nanosecond(), 987_654_000);
        assert_eq!(normalized.id, vm.id);
        assert_eq!(normalized.revision, vm.revision);
    }

    #[tokio::test]
    async fn replication_policy_rejects_impossible_failure_domain_minimum() {
        assert!(matches!(
            PostgresFleet::connect_with_replication_policy("unused", 1, 2).await,
            Err(FleetError::Config(_))
        ));
    }

    #[tokio::test]
    async fn opaque_snapshot_locator_round_trips_when_database_is_configured(
    ) -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            return Ok(());
        };
        if database_url.is_empty() {
            return Ok(());
        }
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let snapshot = SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            path: format!("/private/{}.ram", Uuid::new_v4()),
            overlay_path: None,
            host_id: "host-a".into(),
            owner_key: Some(format!("snapshot-owner-{}", Uuid::new_v4())),
            api_key_id: Some("key-a".into()),
            vm_id: Uuid::new_v4(),
            ephemeral_owner_vm_id: None,
            memory_mib: Some(256),
            vcpus: Some(1),
            kernel_path: Some("/private/vmlinux".into()),
            rootfs_path: None,
            rootfs_read_only: Some(true),
            cmdline: Some("console=ttyS0".into()),
            content_digest: Some("sha256:test".into()),
            size_bytes: Some(4096),
            allocated_bytes: None,
            created_at: Timestamp::now(),
        };
        fleet.upsert_snapshot(&snapshot).await?;
        let location = fleet
            .get_snapshot_location(snapshot.snapshot_id)
            .await?
            .ok_or(FleetError::NotFound)?;
        assert_eq!(location.snapshot_id, snapshot.snapshot_id);
        assert_eq!(location.host_id, snapshot.host_id);
        assert_eq!(location.owner_key, snapshot.owner_key.as_deref().unwrap());
        assert_eq!(location.snapshot_path, snapshot.path);
        let unrelated = SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            host_id: format!("other-snapshot-host-{}", Uuid::new_v4()),
            owner_key: Some(format!("other-snapshot-owner-{}", Uuid::new_v4())),
            path: format!("/private/{}.ram", Uuid::new_v4()),
            ..snapshot.clone()
        };
        fleet.upsert_snapshot(&unrelated).await?;
        assert_eq!(
            fleet
                .snapshot_hosts(snapshot.owner_key.as_deref().unwrap())
                .await?,
            vec![snapshot.host_id.clone()]
        );
        assert_eq!(
            fleet
                .snapshot_hosts(unrelated.owner_key.as_deref().unwrap())
                .await?,
            vec![unrelated.host_id.clone()]
        );
        let mut moved = snapshot.clone();
        moved.host_id = "host-b".into();
        moved.path = format!("/private/{}.ram", Uuid::new_v4());
        fleet.upsert_snapshot(&moved).await?;
        let mut other_tenant = moved.clone();
        other_tenant.owner_key = Some("tenant-b".into());
        other_tenant.host_id = "host-attacker".into();
        other_tenant.path = "/private/replacement.ram".into();
        assert!(matches!(
            fleet.upsert_snapshot(&other_tenant).await,
            Err(FleetError::Conflict(_))
        ));
        let retained = fleet
            .get_snapshot_location(snapshot.snapshot_id)
            .await?
            .unwrap();
        assert_eq!(retained.owner_key, snapshot.owner_key.as_deref().unwrap());
        assert_eq!(retained.host_id, moved.host_id);
        assert_eq!(retained.snapshot_path, moved.path);
        let mut ownerless = moved.clone();
        ownerless.owner_key = None;
        assert!(matches!(
            fleet.upsert_snapshot(&ownerless).await,
            Err(FleetError::Conflict(_))
        ));
        // Concurrent first publication has one immutable tenant winner, rather
        // than a last-writer owner transfer.
        let mut first = moved.clone();
        first.snapshot_id = Uuid::new_v4();
        let mut second = first.clone();
        second.owner_key = Some("tenant-b".into());
        let (left, right) = tokio::join!(
            fleet.upsert_snapshot(&first),
            fleet.upsert_snapshot(&second)
        );
        assert!(matches!(
            (&left, &right),
            (Ok(()), Err(FleetError::Conflict(_))) | (Err(FleetError::Conflict(_)), Ok(()))
        ));
        let winner = fleet
            .get_snapshot_location(first.snapshot_id)
            .await?
            .unwrap();
        assert_eq!(
            winner.owner_key,
            if left.is_ok() {
                snapshot.owner_key.as_deref().unwrap()
            } else {
                "tenant-b"
            }
        );
        let client = fleet.pool.get().await?;
        client
            .execute(
                "DELETE FROM fleet_snapshots WHERE snapshot_id = $1",
                &[&first.snapshot_id],
            )
            .await?;
        client
            .execute(
                "DELETE FROM fleet_snapshots WHERE snapshot_id = $1",
                &[&snapshot.snapshot_id],
            )
            .await?;
        fleet.delete_snapshot(&unrelated).await?;
        Ok(())
    }

    #[tokio::test]
    async fn retired_host_snapshot_locators_are_purged_without_touching_registered_hosts(
    ) -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            return Ok(());
        };
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let run = Uuid::new_v4();
        let live_host = format!("purge-live-{run}");
        let stale_host = format!("purge-stale-{run}");
        let retired_host = format!("purge-retired-{run}");
        let tenant_a = format!("purge-tenant-a-{run}");
        let tenant_b = format!("purge-tenant-b-{run}");
        let locator = |host: &str, owner: &str| SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            path: format!("/private/{}.ram", Uuid::new_v4()),
            overlay_path: None,
            host_id: host.into(),
            owner_key: Some(owner.into()),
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
            size_bytes: Some(4096),
            allocated_bytes: None,
            created_at: Timestamp::now(),
        };
        let kept = [
            locator(&live_host, &tenant_a),
            locator(&live_host, &tenant_b),
            locator(&stale_host, &tenant_a),
        ];
        let retired = [
            locator(&retired_host, &tenant_a),
            locator(&retired_host, &tenant_b),
        ];
        let result = async {
            for host in [&live_host, &stale_host, &retired_host] {
                fleet
                    .upsert_host(&host_record_from_capacity(
                        host,
                        Uuid::new_v4(),
                        None,
                        Some("http://127.0.0.1:9".into()),
                        0,
                        1,
                        256,
                    ))
                    .await?;
            }
            for snapshot in kept.iter().chain(retired.iter()) {
                fleet.upsert_snapshot(snapshot).await?;
            }
            let client = fleet.pool.get().await?;
            // A node that is down (stale heartbeat, unhealthy) is not retired:
            // it can come back with its snapshots.
            client
                .execute(
                    "UPDATE fleet_hosts SET healthy = FALSE, last_heartbeat = NOW() - INTERVAL '1 day'
                      WHERE host_id = $1",
                    &[&stale_host],
                )
                .await?;
            fleet.purge_retired_host_snapshots().await?;
            for snapshot in kept.iter().chain(retired.iter()) {
                assert!(
                    fleet
                        .get_snapshot_location(snapshot.snapshot_id)
                        .await?
                        .is_some(),
                    "registered hosts keep every locator"
                );
            }
            // Retire one node by removing its registration.
            client
                .execute("DELETE FROM fleet_hosts WHERE host_id = $1", &[&retired_host])
                .await?;
            assert!(fleet.purge_retired_host_snapshots().await? >= retired.len() as u64);
            for snapshot in &retired {
                assert!(fleet
                    .get_snapshot_location(snapshot.snapshot_id)
                    .await?
                    .is_none());
            }
            for snapshot in &kept {
                assert!(
                    fleet
                        .get_snapshot_location(snapshot.snapshot_id)
                        .await?
                        .is_some(),
                    "only the retired node's locators are removed"
                );
            }
            assert_eq!(fleet.snapshot_hosts(&tenant_a).await?, {
                let mut hosts = vec![live_host.clone(), stale_host.clone()];
                hosts.sort();
                hosts
            });
            assert_eq!(fleet.snapshot_hosts(&tenant_b).await?, vec![live_host.clone()]);
            Ok::<(), FleetError>(())
        }
        .await;
        let client = fleet.pool.get().await?;
        for snapshot in kept.iter().chain(retired.iter()) {
            client
                .execute(
                    "DELETE FROM fleet_snapshots WHERE snapshot_id = $1",
                    &[&snapshot.snapshot_id],
                )
                .await?;
        }
        client
            .execute(
                "DELETE FROM fleet_hosts WHERE host_id = ANY($1)",
                &[&vec![
                    live_host.clone(),
                    stale_host.clone(),
                    retired_host.clone(),
                ]],
            )
            .await?;
        result
    }

    #[tokio::test]
    async fn vm_claims_and_deletes_are_incarnation_fenced_when_database_is_configured(
    ) -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            return Ok(());
        };
        if database_url.is_empty() {
            return Ok(());
        }
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let id = Uuid::new_v4();
        let owner = format!("tenant-{id}");
        let mut vm = test_vm(id, "host-a", &owner);
        vm.created_at = Timestamp::from_timestamp(1_700_000_000, 123_456_789).unwrap();
        vm.updated_at = Timestamp::from_timestamp(1_700_000_001, 987_654_321).unwrap();
        let result = async {
            let first_generation = fleet.upsert_vm(&vm).await?;
            let retry_generation = fleet.upsert_vm(&vm).await?;
            assert_eq!(
                retry_generation, first_generation,
                "an identical retry must be idempotent at PostgreSQL timestamp precision"
            );
            let mut running = vm.clone();
            running.status = VmStatus::Running;
            running.revision += 1;
            running.updated_at += time::SignedDuration::seconds(1);
            let second_generation = fleet.upsert_vm(&running).await?;
            assert!(second_generation > first_generation);

            let mut conflicting_retry = running.clone();
            conflicting_retry.cmdline = "different".into();
            assert!(matches!(
                fleet.upsert_vm(&conflicting_retry).await,
                Err(FleetError::Conflict(_))
            ));

            let stale_owner = VmRecord {
                host_id: "host-b".into(),
                ..running.clone()
            };
            assert!(matches!(
                fleet.upsert_vm(&stale_owner).await,
                Err(FleetError::Conflict(_))
            ));
            assert!(matches!(
                fleet.delete_vm(&stale_owner).await,
                Err(FleetError::Conflict(_))
            ));
            assert_eq!(fleet.get_vm_host(id).await?, Some("host-a".into()));
            fleet.delete_vm(&running).await?;
            assert_eq!(fleet.get_vm_host(id).await?, None);
            Ok::<(), FleetError>(())
        }
        .await;
        let client = fleet.pool.get().await?;
        client
            .execute("DELETE FROM tenant_vm_reservations WHERE id = $1", &[&id])
            .await?;
        client
            .execute("DELETE FROM fleet_vms WHERE id = $1", &[&id])
            .await?;
        result
    }

    #[tokio::test]
    async fn lazy_restore_vm_reference_is_idempotent_incarnation_fenced_and_released(
    ) -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            return Ok(());
        };
        if database_url.is_empty() {
            return Ok(());
        }
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let suffix = Uuid::new_v4();
        let owner = format!("tenant-{suffix}");
        let artifact = test_artifact(&owner, "host-a", suffix);
        let second_artifact = test_artifact(&owner, "host-a", suffix);
        fleet.insert_artifact(&artifact).await?;
        let mut vm = test_vm(Uuid::new_v4(), "host-a", &owner);
        vm.created_at = Timestamp::from_timestamp(1_700_000_000, 123_456_789).unwrap();
        vm.updated_at = vm.created_at;
        let result = async {
            fleet
                .acquire_vm_artifact_ref(&vm, artifact.artifact_id)
                .await?;
            fleet
                .acquire_vm_artifact_ref(&vm, artifact.artifact_id)
                .await?;
            assert_eq!(
                fleet
                    .get_artifact(&owner, artifact.artifact_id)
                    .await?
                    .reference_count,
                1,
                "retrying the same restore must not double-acquire"
            );
            let mut reused_uuid = vm.clone();
            reused_uuid.created_at += time::SignedDuration::seconds(1);
            assert!(matches!(
                fleet.release_vm_artifact_ref(&reused_uuid).await,
                Err(FleetError::Conflict(_))
            ));
            fleet.release_vm_artifact_ref(&vm).await?;
            assert!(matches!(
                fleet.get_artifact(&owner, artifact.artifact_id).await,
                Err(FleetError::NotFound)
            ));

            fleet.insert_artifact(&second_artifact).await?;
            fleet
                .acquire_vm_artifact_ref(&vm, second_artifact.artifact_id)
                .await?;
            fleet.upsert_vm(&vm).await?;
            fleet.delete_vm(&vm).await?;
            assert!(matches!(
                fleet
                    .get_artifact(&owner, second_artifact.artifact_id)
                    .await,
                Err(FleetError::NotFound)
            ));
            Ok::<(), FleetError>(())
        }
        .await;
        let client = fleet.pool.get().await?;
        client
            .execute(
                "DELETE FROM fleet_vm_artifact_refs WHERE vm_id = $1",
                &[&vm.id],
            )
            .await?;
        client
            .execute("DELETE FROM fleet_vms WHERE id = $1", &[&vm.id])
            .await?;
        client
            .execute(
                "DELETE FROM fleet_artifacts WHERE artifact_id = $1",
                &[&artifact.artifact_id],
            )
            .await?;
        client
            .execute(
                "DELETE FROM fleet_artifacts WHERE artifact_id = $1",
                &[&second_artifact.artifact_id],
            )
            .await?;
        result
    }

    #[tokio::test]
    async fn durable_snapshot_retention_survives_restore_delete_and_parent_gc(
    ) -> Result<(), FleetError> {
        let Some(url) = postgres_test_database_url() else {
            return Ok(());
        };
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&url).await?;
        let suffix = Uuid::new_v4();
        let owner = format!("retention-{suffix}");
        for (durable, legacy) in [(true, false), (true, true), (false, false)] {
            let artifact = test_artifact(&owner, "host-a", suffix);
            let vm = test_vm(Uuid::new_v4(), "host-a", &owner);
            let snapshot = SnapshotRecord {
                snapshot_id: artifact.artifact_id,
                path: artifact.storage_locator.clone(),
                overlay_path: None,
                host_id: artifact.host_id.clone(),
                owner_key: Some(owner.clone()),
                api_key_id: None,
                vm_id: vm.id,
                ephemeral_owner_vm_id: (!durable).then_some(vm.id),
                memory_mib: Some(256),
                vcpus: Some(1),
                kernel_path: None,
                rootfs_path: None,
                rootfs_read_only: Some(true),
                cmdline: None,
                content_digest: Some(artifact.content_digest.clone()),
                size_bytes: Some(artifact.size_bytes),
                allocated_bytes: None,
                created_at: artifact.created_at,
            };
            // Match production's locator-before-artifact publication order.
            if legacy {
                // Old writers omit the new column; upgraded existing rows use
                // the same conservative default and must keep their hold.
                fleet.pool.get().await?.execute(
                    "INSERT INTO fleet_snapshots (snapshot_id, host_id, owner_key, snapshot_path, created_at)
                     VALUES ($1,$2,$3,$4,$5)",
                    &[&snapshot.snapshot_id, &snapshot.host_id, &owner, &snapshot.path, &snapshot.created_at],
                ).await?;
            } else {
                fleet.upsert_snapshot(&snapshot).await?;
            }
            fleet.insert_artifact(&artifact).await?;
            fleet
                .acquire_vm_artifact_ref(&vm, artifact.artifact_id)
                .await?;
            fleet
                .acquire_vm_artifact_ref(&vm, artifact.artifact_id)
                .await?;
            fleet.upsert_vm(&vm).await?;
            // Publication retries racing runtime release must preserve the hold.
            if legacy {
                fleet.delete_vm(&vm).await?;
            } else {
                let (published, deleted) =
                    tokio::join!(fleet.upsert_snapshot(&snapshot), fleet.delete_vm(&vm));
                published?;
                deleted?;
            }
            fleet.delete_vm(&vm).await?;
            if durable {
                assert_eq!(
                    fleet
                        .get_artifact(&owner, artifact.artifact_id)
                        .await?
                        .reference_count,
                    0
                );
                assert!(fleet
                    .get_snapshot_location(snapshot.snapshot_id)
                    .await?
                    .is_some());
                // A child owns one parent reference. Releasing the child must
                // stop at the durable parent's independent retention hold.
                let mut child = test_artifact(&owner, "host-a", suffix);
                // Test-only readiness avoids depending on a shared host heartbeat.
                fleet.pool.get().await?.execute(
                    "UPDATE fleet_artifacts SET replication_state = 'ready' WHERE artifact_id = $1",
                    &[&artifact.artifact_id],
                ).await?;
                child.parent_artifact_id = Some(artifact.artifact_id);
                fleet.insert_artifact(&child).await?;
                fleet
                    .acquire_vm_artifact_ref(&vm, child.artifact_id)
                    .await?;
                fleet.release_vm_artifact_ref(&vm).await?;
                assert!(matches!(
                    fleet.get_artifact(&owner, child.artifact_id).await,
                    Err(FleetError::NotFound)
                ));
                assert_eq!(
                    fleet
                        .get_artifact(&owner, artifact.artifact_id)
                        .await?
                        .reference_count,
                    0
                );
                // Explicit snapshot deletion can retire a retained zero-ref artifact.
                fleet
                    .delete_artifact_if_unreferenced(&owner, artifact.artifact_id)
                    .await?;
            }
            assert!(matches!(
                fleet.get_artifact(&owner, artifact.artifact_id).await,
                Err(FleetError::NotFound)
            ));
            fleet
                .delete_snapshot_by_id(&owner, snapshot.snapshot_id)
                .await?;
            fleet
                .delete_snapshot_by_id(&owner, snapshot.snapshot_id)
                .await?;
            assert!(fleet
                .get_snapshot_location(snapshot.snapshot_id)
                .await?
                .is_none());
        }
        Ok(())
    }

    #[allow(dead_code)]
    fn share_persistence_api_is_available(fleet: &PostgresFleet, share: &ShareRecord) {
        std::mem::drop(fleet.insert_share(share));
        std::mem::drop(fleet.get_share(share.id));
        std::mem::drop(fleet.get_share_by_slug(&share.slug));
        std::mem::drop(fleet.list_shares(&share.owner_key));
        std::mem::drop(fleet.update_share(share));
        std::mem::drop(fleet.update_share_if_current(share, share.token_version));
    }

    #[tokio::test]
    async fn deleting_vm_revokes_shares_and_fences_stale_publication_when_database_is_configured(
    ) -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            return Ok(());
        };
        if database_url.is_empty() {
            return Ok(());
        }
        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let suffix = Uuid::new_v4();
        let mut vm = test_vm(suffix, "share-lifetime-test", &format!("tenant-{suffix}"));
        vm.status = VmStatus::Running;
        let share = ShareRecord {
            vm_id: vm.id,
            revoked_at: None,
            ..test_share(
                format!("lifetime-{suffix}"),
                vm.owner_key.as_deref().unwrap(),
            )
        };
        let late = ShareRecord {
            id: Uuid::new_v4(),
            slug: format!("late-{suffix}"),
            ..share.clone()
        };
        let result = async {
            fleet.upsert_vm(&vm).await?;
            fleet.insert_share_for_vm(&share, &vm).await?;
            fleet.delete_vm(&vm).await?;
            assert!(fleet
                .get_share(share.id)
                .await?
                .unwrap()
                .revoked_at
                .is_some());
            let mut replacement = vm.clone();
            replacement.created_at += time::SignedDuration::seconds(1);
            fleet.upsert_vm(&replacement).await?;
            assert!(matches!(
                fleet.insert_share_for_vm(&late, &vm).await,
                Err(FleetError::ShareTargetChanged)
            ));
            fleet.insert_share_for_vm(&late, &replacement).await?;
            assert!(matches!(
                fleet
                    .update_share_for_vm_if_current(&share, share.token_version, &replacement)
                    .await,
                Err(FleetError::Conflict(_))
            ));
            fleet.delete_vm(&replacement).await?;
            assert!(fleet
                .get_share(late.id)
                .await?
                .unwrap()
                .revoked_at
                .is_some());
            Ok::<(), FleetError>(())
        }
        .await;
        let client = fleet.pool.get().await?;
        client
            .execute(
                "DELETE FROM fleet_shares WHERE id = $1 OR id = $2",
                &[&share.id, &late.id],
            )
            .await?;
        client
            .execute("DELETE FROM fleet_vms WHERE id = $1", &[&vm.id])
            .await?;
        result
    }

    #[tokio::test]
    async fn share_compare_and_swap_uses_postgres_when_database_is_configured(
    ) -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            eprintln!(
                "skipping PostgreSQL share compare-and-swap test: TARIT_TEST_DATABASE_URL is absent"
            );
            return Ok(());
        };
        if database_url.is_empty() {
            eprintln!(
                "skipping PostgreSQL share compare-and-swap test: TARIT_TEST_DATABASE_URL is empty"
            );
            return Ok(());
        }

        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let suffix = Uuid::new_v4();
        let mut share = test_share(format!("share-{suffix}-cas"), &format!("tenant-{suffix}"));
        share.revoked_at = None;
        let result = async {
            fleet.insert_share(&share).await?;

            let updated = ShareRecord {
                guest_port: 9090,
                token_version: share.token_version + 1,
                updated_at: share.updated_at + time::SignedDuration::seconds(1),
                ..share.clone()
            };
            fleet
                .update_share_if_current(&updated, share.token_version)
                .await?;
            assert_share_eq(
                &fleet
                    .get_share(share.id)
                    .await?
                    .ok_or_else(|| FleetError::Config("updated share is missing".into()))?,
                &updated,
            )?;

            let stale = ShareRecord {
                visibility: ShareVisibility::Public,
                token_version: share.token_version + 1,
                ..share.clone()
            };
            if !matches!(
                fleet
                    .update_share_if_current(&stale, share.token_version)
                    .await,
                Err(FleetError::Conflict(_))
            ) {
                return Err(FleetError::Config(
                    "stale compare-and-swap share update did not conflict".into(),
                ));
            }

            Ok::<(), FleetError>(())
        }
        .await;

        result.and(cleanup_test_shares(&fleet, &[share.id]).await)
    }

    #[tokio::test]
    async fn share_persistence_round_trip_matches_sqlite_when_database_is_configured(
    ) -> Result<(), FleetError> {
        let Some(database_url) = postgres_test_database_url() else {
            eprintln!(
                "skipping PostgreSQL share integration test: TARIT_TEST_DATABASE_URL is absent"
            );
            return Ok(());
        };
        if database_url.is_empty() {
            eprintln!(
                "skipping PostgreSQL share integration test: TARIT_TEST_DATABASE_URL is empty"
            );
            return Ok(());
        }

        let _database_guard = POSTGRES_TEST_LOCK.lock().await;
        let fleet = PostgresFleet::connect(&database_url).await?;
        let suffix = Uuid::new_v4();
        let tenant_a = format!("tenant-a-{suffix}");
        let tenant_b = format!("tenant-b-{suffix}");
        let mut first = test_share(format!("share-{suffix}-first"), &tenant_a);
        let mut second = test_share(format!("share-{suffix}-second"), &tenant_a);
        second.created_at += time::SignedDuration::seconds(1);
        let other_tenant = test_share(format!("share-{suffix}-other"), &tenant_b);
        let missing = test_share(format!("share-{suffix}-missing"), &tenant_a);
        let ids = [first.id, second.id, other_tenant.id, missing.id];

        let result = async {
            fleet.insert_share(&first).await?;
            fleet.insert_share(&second).await?;
            fleet.insert_share(&other_tenant).await?;

            assert_share_eq(
                &fleet
                    .get_share(first.id)
                    .await?
                    .ok_or_else(|| FleetError::Config("inserted share is missing".into()))?,
                &first,
            )?;
            assert_share_eq(
                &fleet
                    .get_share_by_slug(&first.slug)
                    .await?
                    .ok_or_else(|| FleetError::Config("inserted slug is missing".into()))?,
                &first,
            )?;

            let duplicate_slug = ShareRecord {
                id: Uuid::new_v4(),
                ..first.clone()
            };
            if !matches!(
                fleet.insert_share(&duplicate_slug).await,
                Err(FleetError::ShareCollision(_))
            ) {
                return Err(FleetError::Config(
                    "duplicate share slug was accepted".into(),
                ));
            }

            let duplicate_id = ShareRecord {
                slug: format!("other-{suffix}"),
                ..first.clone()
            };
            assert!(matches!(
                fleet.insert_share(&duplicate_id).await,
                Err(FleetError::ShareCollision(_))
            ));
            let invalid_port = ShareRecord {
                id: Uuid::new_v4(),
                slug: format!("invalid-{suffix}"),
                guest_port: 0,
                ..first.clone()
            };
            assert!(
                matches!(
                    fleet.insert_share(&invalid_port).await,
                    Err(FleetError::Conflict(_))
                ),
                "CHECK failures must not be retried as slug collisions"
            );

            let listed = fleet.list_shares(&tenant_a).await?;
            if listed.iter().map(|share| share.id).collect::<Vec<_>>() != vec![second.id, first.id]
            {
                return Err(FleetError::Config(
                    "tenant shares were not listed newest-first".into(),
                ));
            }
            if fleet
                .list_shares(&tenant_b)
                .await?
                .iter()
                .any(|share| share.id == first.id)
            {
                return Err(FleetError::Config(
                    "tenant shares leaked across owners".into(),
                ));
            }

            first.owner_key = tenant_b;
            first.guest_port = 9090;
            first.visibility = ShareVisibility::Public;
            first.token_version += 1;
            first.updated_at += time::SignedDuration::seconds(1);
            fleet.update_share(&first).await?;
            let updated = fleet
                .get_share(first.id)
                .await?
                .ok_or_else(|| FleetError::Config("updated share is missing".into()))?;
            if updated.owner_key != tenant_a {
                return Err(FleetError::Config("share owner was changed".into()));
            }
            first.owner_key = tenant_a;
            assert_share_eq(&updated, &first)?;

            if !matches!(
                fleet.update_share(&missing).await,
                Err(FleetError::NotFound)
            ) {
                return Err(FleetError::Config(
                    "missing share update did not return not found".into(),
                ));
            }

            Ok::<(), FleetError>(())
        }
        .await;

        result.and(cleanup_test_shares(&fleet, &ids).await)
    }
}
