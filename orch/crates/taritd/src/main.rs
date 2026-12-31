mod activity;
mod agent_session;
mod api;
mod audit;
mod autoscale;
mod checkpoints;
mod cli;
mod cluster;
mod config;
mod disk;
mod egress_exits;
mod egress_names;
mod egress_proxy;
mod events;
mod gateway;
mod handover;
mod idle;
mod image;
mod internal;
mod jail_assets;
mod labels;
mod metrics;
mod net;
mod openapi;
mod ops;
mod peer;
mod peer_tls;
mod proxy_headers;
mod pty;
mod readopt_wait;
mod recordings;
mod sandbox_api;
mod scheduler;
mod share_gateway;
mod shares;
mod ssh_keys;
mod supervisor;
mod tracked_exec;
mod usage;
mod vault;
mod verified_files;
mod vm_env;
mod volume_mounts;
mod volume_provider;
mod warmpool;

use anyhow::Context;
use api::{router, AppState};
use clap::Parser;
use config::{AgentLimits, Config, PtyConnectionLimits};
use peer::PeerClient;
use scheduler::Scheduler;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use supervisor::VmmSupervisor;
use tarit_store::Store;
use tarit_types::VmStatus;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use uuid::Uuid;

use tarit_fleet::PostgresFleet;

/// musl's own allocator takes one lock for the whole process, and a burst of
/// creates then spends most of its CPU time waiting for it. Only Rust
/// allocations move: C libraries such as SQLite keep musl's allocator.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// taritd runs blocking work on many short-lived threads. Few arenas and a
/// short decay give what they freed back to the system. jemalloc reads this
/// symbol as a `const char *`; `_RJEM_MALLOC_CONF` in the environment overrides
/// it. `scripts/check-taritd-allocator.sh` checks the values in a built binary.
#[cfg(target_env = "musl")]
#[export_name = "_rjem_malloc_conf"]
static MALLOC_CONF: Option<&libc::c_char> =
    // SAFETY: the literal is static, not null and ends in NUL.
    Some(unsafe { &*c"narenas:4,dirty_decay_ms:1000,muzzy_decay_ms:0".as_ptr() });

const HTTP_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a shutdown that leaves VMMs running spends finishing VM
/// publications its workers left half-done.
const PUBLICATION_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const BACKGROUND_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
const PEER_ACCEPT_ERROR_BACKOFF: Duration = Duration::from_secs(1);
const STORE_QUEUE_CAPACITY: usize = 8_192;
/// Heartbeat ticks (5 s each) between sweeps that drop the snapshot locators
/// of retired nodes, about once a minute.
const RETIRED_HOST_SNAPSHOT_PURGE_TICKS: u32 = 12;

#[derive(Clone)]
struct ShutdownCoordinator {
    tx: watch::Sender<Option<&'static str>>,
    supervisor: Arc<VmmSupervisor>,
}

impl ShutdownCoordinator {
    fn new(tx: watch::Sender<Option<&'static str>>, supervisor: Arc<VmmSupervisor>) -> Self {
        Self { tx, supervisor }
    }

    fn close_admission(&self) {
        self.supervisor.begin_shutdown();
    }

    fn request(&self, reason: &'static str) {
        self.close_admission();
        self.tx.send_if_modified(|current| {
            if current.is_none() {
                *current = Some(reason);
                true
            } else {
                false
            }
        });
    }
}

type FleetStartup = (
    Option<Arc<PostgresFleet>>,
    Option<JoinHandle<()>>,
    Option<JoinHandle<()>>,
);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = cli::Cli::parse();
    if cli.runs_server() {
        init_tracing();
        raise_open_file_limit();
        // Refuse an invalid configuration before touching any TAP: a refused
        // start leaves running guests exactly as a stopped taritd does, with
        // their installed rules, instead of taking any TAP down.
        let config = Config::from_env().context("load config")?;
        let pty_limits = PtyConnectionLimits::from_env().context("load PTY connection limits")?;
        let agent_limits = AgentLimits::from_env().context("load guest agent limits")?;
        let preflight_taps = net::HeldTaps::before_discovery(&config)
            .context("contain pre-existing Tarit TAPs before database, image, or VM discovery")?;
        run_server(config, preflight_taps, pty_limits, agent_limits).await
    } else {
        cli::run_client(cli).await
    }
}

/// Lift the soft open-file limit to the hard limit. taritd holds several
/// descriptors per VM (control and agent sockets, pidfds, TAP queues), and
/// the usual soft default of 1,024 runs out a few hundred VMs in.
fn raise_open_file_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit/setrlimit only read or write the struct passed in.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        tracing::warn!(error = %std::io::Error::last_os_error(), "reading the open-file limit failed");
        return;
    }
    if limit.rlim_cur >= limit.rlim_max {
        return;
    }
    let previous = limit.rlim_cur;
    limit.rlim_cur = limit.rlim_max;
    // SAFETY: as above.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
        tracing::warn!(error = %std::io::Error::last_os_error(), previous, "raising the open-file limit failed");
    }
}

fn init_tracing() {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "taritd=info,tower_http=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();
}

fn persist_startup_vm_observation(
    store: &Store,
    vm: &tarit_types::VmRecord,
    context: &str,
) -> anyhow::Result<()> {
    store
        .insert_vm(vm)
        .with_context(|| format!("{context}: {}", vm.id))
}

/// Mark each VM that could not be re-adopted failed (or Hibernated when an
/// interrupted hibernation can resume it) and persist that observation.
/// Returns the tenant and id of each failed VM whose disks were released.
fn fence_unadoptable_vms(
    store: &Store,
    supervisor: &VmmSupervisor,
    persisted_vms: &mut [tarit_types::VmRecord],
    persisted_hibernations: &[tarit_store::HibernationRecord],
    failures: &[supervisor::ReadoptWarning],
    first_stops: &readopt_wait::FirstStops,
) -> anyhow::Result<Vec<(String, Uuid)>> {
    let mut released = Vec::new();
    for failure in failures {
        let vm = match persisted_vms.iter_mut().find(|vm| vm.id == failure.id) {
            Some(vm) => vm,
            None => {
                anyhow::bail!(
                    "startup reconciliation lost persisted VM {} while fencing: {}",
                    failure.id,
                    failure.reason
                );
            }
        };
        // Counts only if the takeover, too, saw this process report the stop.
        let first = first_stops
            .get(&(vm.id, vm.pid))
            .filter(|_| vm.status == VmStatus::Stopped);
        let recoverable_hibernation = persisted_hibernations
            .iter()
            .find(|hibernation| hibernation.vm_id == vm.id);
        vm.status = if recoverable_hibernation.is_some() {
            VmStatus::Hibernated
        } else {
            VmStatus::Error
        };
        // N+1 may have reached the fleet before the previous process
        // crashed with SQLite still at N. Fence the terminal observation
        // at N+2 and publish this exact record to every store.
        vm.revision = match vm.revision.checked_add(2) {
            Some(revision) => revision,
            None => {
                anyhow::bail!(
                    "startup reconciliation exhausted VM {} revision while fencing: {}",
                    failure.id,
                    failure.reason
                );
            }
        };
        vm.updated_at = tarit_types::Timestamp::now();
        if recoverable_hibernation.is_some() {
            vm.runtime_layout = None;
            vm.socket_path = None;
            vm.pid = None;
            tracing::warn!(vm = %failure.id, reason = %failure.reason,
                "startup reconciliation recovered an interrupted hibernation");
        } else {
            tracing::warn!(vm = %failure.id, reason = %failure.reason,
                "startup reconciliation fenced an unrecoverable VM record");
        }
        let confirmed_end = supervisor
            .runtime_stopped_at(vm.id)
            .context("recover confirmed runtime death boundary")?;
        // An unadoptable runtime without a death journal has an unknown
        // crash tail. Do not charge downtime up to startup observation.
        let end = match confirmed_end {
            Some(end) => Some(
                first
                    .and_then(|first| first.elapsed().try_into().ok())
                    .and_then(|ago| tarit_types::Timestamp::now().checked_sub(ago))
                    .map_or(end, |first| end.min(first)),
            ),
            None => store
                .get_billing_watermark(vm.id)
                .context("read unconfirmed runtime usage tail")?,
        };
        if let Some(end) = end {
            store
                .freeze_billing_end(vm.id, end)
                .context("freeze recovered runtime usage before terminal publication")?;
        }
        persist_startup_vm_observation(
            store,
            vm,
            if recoverable_hibernation.is_some() {
                "persist recovered interrupted hibernation"
            } else {
                "persist terminal status for startup-reconciled VM"
            },
        )?;
        // Release only on a death recorded for this runtime, whichever
        // daemon recorded it after confirming the process exit: starting a
        // runtime under this id first removes any earlier record. Its disks
        // must also have no process left that can write them. Without both,
        // or with a resumable hibernation, which reads them, they stay.
        if let (Some(_), None, Some(owner_key), true) = (
            confirmed_end,
            recoverable_hibernation,
            vm.owner_key.as_deref(),
            supervisor.disk_writers_exited(vm.id),
        ) {
            match store.unbind_vm_volumes(owner_key, vm.id) {
                Ok(()) => released.push((owner_key.to_string(), vm.id)),
                Err(error) => tracing::warn!(vm = %vm.id, %error,
                    "startup reconciliation kept a dead VM's volume attachments"),
            }
        }
        supervisor
            .clear_runtime_stopped(vm.id)
            .context("retire finalized runtime death boundary")?;
    }
    Ok(released)
}

/// Release in the fleet store the disks of a VM whose death startup
/// confirmed, only while the fleet row is this exact failed record. On any
/// error the attachments stay, as before, for DELETE.
async fn release_dead_vm_fleet_volumes(fleet: &PostgresFleet, vm: &tarit_types::VmRecord) {
    if let Err(error) = fleet.unbind_failed_vm_volumes(vm).await {
        tracing::warn!(vm = %vm.id, %error,
            "startup reconciliation kept a dead VM's fleet volume attachments");
    }
}

/// Why a VM this node recorded as Hibernated is no longer its own.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StaleHibernation {
    /// Another node woke the VM while this one was down.
    Moved { host_id: String },
    /// The VM was deleted while this node was down.
    Deleted,
}

/// Compare a local Hibernated record with the fleet's. In cluster mode the
/// fleet row is authoritative: a hibernated VM may be claimed by a survivor
/// when its owner is stale, and may then be deleted, so a node coming back
/// must not publish its old copy again. Only Hibernated records can move;
/// a live record that conflicts still fails startup, because its VMM is
/// running here and must not be silently duplicated.
fn stale_hibernation(
    host_id: &str,
    local: &tarit_types::VmRecord,
    fleet: Option<&tarit_types::VmRecord>,
) -> Option<StaleHibernation> {
    if local.status != VmStatus::Hibernated {
        return None;
    }
    match fleet {
        None => Some(StaleHibernation::Deleted),
        Some(fleet) if fleet.host_id != host_id => Some(StaleHibernation::Moved {
            host_id: fleet.host_id.clone(),
        }),
        Some(_) => None,
    }
}

/// Retire a Hibernated record that moved or was deleted while this node was
/// down. Only local state changes: the record becomes Stopped and the local
/// wake binding is removed, so this node neither routes nor wakes the VM.
/// The snapshot bytes stay; while the fleet still names the artifact they are
/// a replica the new owner may rely on, and the physical replica GC removes
/// them once the fleet drops it.
fn retire_stale_hibernation(
    store: &Store,
    vm: &mut tarit_types::VmRecord,
    stale: &StaleHibernation,
) -> anyhow::Result<()> {
    vm.status = VmStatus::Stopped;
    vm.revision = vm
        .revision
        .checked_add(1)
        .with_context(|| format!("retire stale hibernated VM {}: revision exhausted", vm.id))?;
    vm.updated_at = tarit_types::Timestamp::now();
    vm.runtime_layout = None;
    vm.socket_path = None;
    vm.pid = None;
    persist_startup_vm_observation(store, vm, "retire stale hibernated VM")?;
    if let Some(owner_key) = vm.owner_key.as_deref() {
        match store.delete_hibernation(owner_key, vm.id) {
            Ok(_) | Err(tarit_store::StoreError::NotFound) => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("remove wake binding of stale hibernated VM {}", vm.id)
                })
            }
        }
        store
            .delete_egress_policy(owner_key, vm.id)
            .with_context(|| format!("remove egress policy of stale hibernated VM {}", vm.id))?;
    }
    match stale {
        StaleHibernation::Moved { host_id } => tracing::warn!(vm = %vm.id, owner = %host_id,
            "hibernated VM was woken on another node while this one was down; local copy retired"),
        StaleHibernation::Deleted => tracing::warn!(vm = %vm.id,
            "hibernated VM was deleted while this node was down; local copy retired"),
    }
    Ok(())
}

fn is_identityless_legacy_creating(config: &Config, record: &tarit_types::VmRecord) -> bool {
    record.host_id == config.host_id
        && record.status == VmStatus::Creating
        && record.runtime_layout.is_none()
        && record.socket_path.as_deref().is_none_or(str::is_empty)
        && record.pid.is_none_or(|pid| pid == 0)
}

fn reconcile_legacy_creating_records(
    config: &Config,
    store: &Store,
    supervisor: &VmmSupervisor,
    records: &mut [tarit_types::VmRecord],
) -> anyhow::Result<()> {
    for record in records
        .iter_mut()
        .filter(|record| is_identityless_legacy_creating(config, record))
    {
        let fenced_revision = record.revision.checked_add(2).ok_or_else(|| {
            anyhow::anyhow!(
                "legacy Creating VM {} revision is exhausted; cleanup cannot be fenced",
                record.id
            )
        })?;
        let terminated = supervisor
            .reconcile_legacy_creating_runtime(record.id)
            .with_context(|| {
                format!(
                    "contain legacy Creating runtime and clean owned artifacts for VM {}",
                    record.id
                )
            })?;
        record.status = VmStatus::Error;
        record.revision = fenced_revision;
        record.updated_at = tarit_types::Timestamp::now();
        persist_startup_vm_observation(
            store,
            record,
            "persist terminal legacy Creating VM before runtime-layout backfill",
        )?;
        tracing::warn!(
            vm = %record.id,
            revision = record.revision,
            terminated,
            "reconciled identity-less legacy Creating VM before runtime-layout backfill"
        );
    }
    Ok(())
}

fn backfill_legacy_runtime_layouts(
    config: &Config,
    store: &Store,
    records: &mut [tarit_types::VmRecord],
) -> anyhow::Result<()> {
    for record in records {
        let Some(layout) = supervisor::infer_legacy_nonjailed_runtime_layout(config, record)
            .with_context(|| format!("infer legacy runtime layout for VM {}", record.id))?
        else {
            continue;
        };
        record.runtime_layout = Some(layout);
        record.revision = record.revision.checked_add(1).ok_or_else(|| {
            anyhow::anyhow!(
                "legacy active VM {} revision is exhausted; drain required before upgrade",
                record.id
            )
        })?;
        record.updated_at = tarit_types::Timestamp::now();
        persist_startup_vm_observation(
            store,
            record,
            "persist inferred legacy runtime layout before adoption",
        )?;
        tracing::warn!(
            vm = %record.id,
            revision = record.revision,
            "persisted inferred legacy non-jailed runtime layout before adoption"
        );
    }
    Ok(())
}

// Startup reads the locally persisted attachment cache used to launch these
// VMMs, so readoption can limit attached volumes as a cold launch does. A VM
// whose attachments cannot be confirmed is still re-adopted, with limits on
// its rootfs and overlay only, as before this cache was consulted.
fn readopt_volume_configs(
    config: &Config,
    store: &Store,
    records: &[tarit_types::VmRecord],
) -> HashMap<Uuid, Vec<supervisor::VmDataVolumeConfig>> {
    let mut result = HashMap::new();
    if !config.vm_io_quota.is_configured() || config.vm_cgroup_parent.is_none() {
        return result;
    }
    for record in records.iter().filter(|record| {
        record.host_id == config.host_id
            && matches!(
                record.status,
                VmStatus::Running | VmStatus::Paused | VmStatus::Suspended
            )
    }) {
        let Some(owner) = record.owner_key.as_deref() else {
            continue;
        };
        match readopt_vm_volume_configs(config, store, owner, record.id) {
            Ok(volumes) => {
                result.insert(record.id, volumes);
            }
            Err(error) => tracing::warn!(vm = %record.id, %error,
                "re-adopting VM without attached-volume I/O limits"),
        }
    }
    result
}

fn readopt_vm_volume_configs(
    config: &Config,
    store: &Store,
    owner: &str,
    vm_id: Uuid,
) -> anyhow::Result<Vec<supervisor::VmDataVolumeConfig>> {
    let attachments = store.list_vm_volume_attachments(owner, vm_id)?;
    let mut volumes = Vec::with_capacity(attachments.len());
    for attachment in attachments {
        let volume = store.get_volume(owner, attachment.volume_id)?;
        // Only a local block volume has a local device to limit. Reopening a
        // network volume here would also mount it, and an unresponsive server
        // could then hold up the readoption of every VM on this host.
        if volume.provider != "local_block" {
            continue;
        }
        let target = volume_provider::placement_target(config, &volume)?;
        anyhow::ensure!(
            volume.generation == attachment.volume_generation
                && target.as_deref().is_none_or(|host| host == config.host_id),
            "attachment {} cannot be recovered on this host",
            volume.id
        );
        // The attachment row, written by the request that attached this
        // disk, names its file; this node's volume row may be older.
        volumes.push(supervisor::VmDataVolumeConfig {
            id: volume.id,
            provider: volume.provider,
            size_bytes: volume.size_bytes,
            read_only: attachment.mode == tarit_types::VolumeAttachmentMode::ReadOnly,
            generation: volume.generation,
            backing_key: attachment.backing_key,
        });
    }
    Ok(volumes)
}

/// The egress policy the API returns for each live VM. A VM without a stored
/// policy, or without a tenant, has no entry: it is denied everything. So is
/// one whose policy cannot be read, which must not keep the others down.
fn committed_egress(
    store: &Store,
    vms: &[tarit_types::VmRecord],
    live_vm_ids: &[Uuid],
) -> std::collections::HashMap<Uuid, net::CommittedEgress> {
    let mut committed = std::collections::HashMap::new();
    for vm in vms.iter().filter(|vm| live_vm_ids.contains(&vm.id)) {
        let Some(owner) = vm.owner_key.as_deref() else {
            continue;
        };
        let (policy, damage) = match store.read_egress_policy(owner, vm.id) {
            Ok(Some(read)) => read,
            Ok(None) => continue,
            Err(error) => {
                tracing::error!(vm = %vm.id, %error,
                    "cannot read the VM's stored egress policy; its egress stays blocked until a policy is set");
                continue;
            }
        };
        if let Some(damage) = damage {
            tracing::error!(vm = %vm.id, %damage,
                "the VM's stored egress policy is damaged; its egress stays blocked until a policy is set");
        } else {
            committed.insert(
                vm.id,
                net::CommittedEgress {
                    allowlist: policy.allowlist,
                    allow_existing: policy.allow_existing,
                },
            );
        }
    }
    committed
}

async fn run_server(
    mut config: Config,
    mut preflight_taps: net::HeldTaps,
    pty_limits: PtyConnectionLimits,
    agent_limits: AgentLimits,
) -> anyhow::Result<()> {
    tracing::info!(
        listen = %config.listen,
        host_id = %config.host_id,
        reap_on_shutdown = config.reap_on_shutdown,
        "starting taritd"
    );
    if let Some(warning) = config::insecure_peer_http_warning(&config) {
        tracing::warn!("{warning}");
        eprintln!("WARNING: {warning}");
    }

    // Bind every configured listener before startup begins. Dropping this local
    // releases all sockets if any subsequent setup step fails.
    let ServerListeners {
        control,
        peer: peer_listener,
        share,
        ssh,
    } = bind_server_listeners(&config).await?;

    std::fs::create_dir_all(&config.socket_dir).ok();
    std::fs::create_dir_all(&config.images_dir).ok();
    if let Some(parent) = config.db_path.parent() {
        std::fs::create_dir_all(parent).ok();
    }

    let store = Store::open(&config.db_path).context("open store")?;
    load_verified_files(&config);
    let mut persisted_vms = store
        .list_vms()
        .context("load persisted VMs during startup")?;
    let owned_vm_ids = persisted_vms
        .iter()
        .filter(|vm| {
            vm.host_id == config.host_id
                && !is_identityless_legacy_creating(&config, vm)
                && matches!(
                    vm.status,
                    VmStatus::Creating
                        | VmStatus::Running
                        | VmStatus::Paused
                        | VmStatus::Suspended
                        | VmStatus::Hibernated
                )
        })
        .map(|vm| vm.id)
        .collect::<Vec<_>>();
    let live_vm_ids = persisted_vms
        .iter()
        .filter(|vm| {
            vm.host_id == config.host_id
                && !is_identityless_legacy_creating(&config, vm)
                && matches!(
                    vm.status,
                    VmStatus::Creating | VmStatus::Running | VmStatus::Paused | VmStatus::Suspended
                )
        })
        .map(|vm| vm.id)
        .collect::<Vec<_>>();
    preflight_taps
        .keep_live(&live_vm_ids)
        .context("contain the networks of VMs that are not live")?;
    // A policy update writes the host's rules before the database. If taritd
    // was killed in between, the rules are of a policy that was never
    // committed: recovery installs the committed one.
    let committed_egress = committed_egress(&store, &persisted_vms, &live_vm_ids);
    preflight_taps
        .keep_committed_egress(&committed_egress)
        .context("contain networks whose egress policy was not committed")?;
    // Recovery checks each surviving VM's exit by the name it was granted,
    // not only by address, before any recovered network forwards again.
    let stored_exits = store
        .list_vm_exits()
        .context("read stored egress exits before network recovery")?
        .into_iter()
        .collect::<std::collections::HashMap<_, _>>();
    // Before anything slow: admitting warm-pool images reads whole root
    // filesystems.
    preflight_taps
        .keep_servable_exits(&stored_exits, &config.egress_exits)
        .context("contain networks whose egress exit changed")?;
    image::resolve_warm_pool_images(&mut config, &store).context("resolve warm-pool images")?;
    warmpool::validate_exact_classes(&config).context("validate warm-pool classes")?;
    let persisted_hibernations = store
        .list_hibernations()
        .context("load pending hibernations during startup")?;
    let mut aborted_fleet_hibernations = Vec::new();
    let scheduler = Arc::new(Scheduler::new(config.clone()));
    let supervisor = Arc::new(
        VmmSupervisor::new_with_live_vms(
            config.clone(),
            live_vm_ids.iter().copied(),
            &preflight_taps.all,
            Arc::clone(&scheduler),
            &stored_exits,
            &committed_egress,
        )
        .context("initialize fail-closed network recovery")?,
    );
    preflight_taps.release();
    supervisor.ensure_socket_paths_fit()?;
    reconcile_legacy_creating_records(&config, &store, &supervisor, &mut persisted_vms)
        .context("reconcile legacy Creating VMs before runtime-layout backfill")?;
    backfill_legacy_runtime_layouts(&config, &store, &mut persisted_vms)
        .context("backfill legacy active VM runtime layouts")?;
    let mut first_stops = Default::default();
    if let Some(max_wait) = config.readopt_max_wait {
        (_, first_stops) =
            readopt_wait::wait_for_answers(&persisted_vms, &config.host_id, max_wait).await;
    }
    // Re-adopt VMs that survived this restart so the control plane can manage
    // them again. Their network policy was reconciled during supervisor
    // construction; this restores the exec/pause/snapshot/delete path. VMs that
    // can no longer be controlled (dead or reused PID, missing socket, or
    // missing network allocation) are marked terminal so the API never reports
    // an uncontrollable VM as running. Persisting that terminal state is
    // mandatory: if it fails, startup aborts rather than serve stale durable
    // Running/Paused/Suspended records for VMs that no longer exist.
    let released_disks = {
        let volumes = readopt_volume_configs(&config, &store, &persisted_vms);
        let failures = supervisor
            .readopt_running_vms(&mut persisted_vms, &volumes)
            .await
            .context("re-adopt locally owned VMMs")?;
        let failed_ids = failures
            .iter()
            .map(|failure| failure.id)
            .collect::<Vec<_>>();
        let released_disks = fence_unadoptable_vms(
            &store,
            &supervisor,
            &mut persisted_vms,
            &persisted_hibernations,
            &failures,
            &first_stops,
        )?;
        for vm in &persisted_vms {
            if vm.host_id == config.host_id
                && matches!(
                    vm.status,
                    VmStatus::Running | VmStatus::Paused | VmStatus::Suspended
                )
                && !failed_ids.contains(&vm.id)
            {
                persist_startup_vm_observation(
                    &store,
                    vm,
                    "persist observed status for re-adopted VM",
                )?;
            }
        }
        // If the old VMM was successfully re-adopted, the process crashed
        // before hibernation teardown took effect. Abort that prepared intent;
        // the still-running VM remains authoritative and can be hibernated
        // again. Failed readoption above intentionally retains the row as the
        // durable resume source.
        for hibernation in &persisted_hibernations {
            let re_adopted = persisted_vms.iter().any(|vm| {
                vm.id == hibernation.vm_id
                    && matches!(
                        vm.status,
                        VmStatus::Running | VmStatus::Paused | VmStatus::Suspended
                    )
                    && !failed_ids.contains(&vm.id)
            });
            if re_adopted {
                store
                    .delete_hibernation(&hibernation.owner_key, hibernation.vm_id)
                    .with_context(|| {
                        format!(
                            "clear aborted hibernation for re-adopted VM {}",
                            hibernation.vm_id
                        )
                    })?;
                aborted_fleet_hibernations.push((hibernation.owner_key.clone(), hibernation.vm_id));
            }
        }
        released_disks
    };
    // Only sweep after every durable Creating/live record and every owned
    // unpersisted jail/cgroup runtime has been adopted or confirmed dead.
    // Otherwise GC could remove a live jail or free its UID/GID lease.
    let read_at = std::time::SystemTime::now();
    let startup_references = artifact_references(
        read_at,
        &persisted_vms,
        &store
            .list_snapshots()
            .context("load durable snapshot references for startup GC")?,
    );
    let startup_gc = supervisor
        .sweep_owned_artifacts(startup_references)
        .context("sweep owned artifacts during startup")?;
    tracing::info!(
        removed_files = startup_gc.removed_files,
        removed_jails = startup_gc.removed_jails,
        "startup owned-artifact sweep completed"
    );
    // Build the peer HTTP client off the async runtime. `reqwest::blocking`
    // spins up its own current-thread runtime; constructing it inside a tokio
    // context panics on current tokio ("Cannot drop a runtime ... from within
    // an asynchronous context"). A plain OS thread has no ambient runtime, so
    // construction is safe there. All runtime peer calls already run via
    // spawn_blocking, so this only moves the one-time construction off-thread.
    let peer = {
        let secret = config.peer_secret.clone();
        let allow_insecure = config.allow_insecure_peer_http;
        let host_id = config.host_id.clone();
        let session_id = config.host_session_id;
        let tls = config.peer_tls.clone();
        std::thread::spawn(move || {
            PeerClient::new_for_host(secret, allow_insecure, host_id, session_id, tls.as_ref())
        })
        .join()
        .map_err(|_| anyhow::anyhow!("peer client init thread panicked"))??
    };

    let peer_certificate_sha256 = config
        .peer_tls
        .as_ref()
        .map(peer_tls::leaf_certificate_sha256)
        .transpose()
        .context("fingerprint peer TLS leaf certificate")?;

    // Register self in local roster for single-host / scheduler.
    {
        let cap = scheduler.local_capacity(1, 256);
        let host = tarit_store::HostRecord {
            host_id: config.host_id.clone(),
            boot_session_id: Some(config.host_session_id),
            peer_certificate_sha256: peer_certificate_sha256.clone(),
            rpc_addr: Some(config.rpc_addr.clone()),
            sandbox_count: cap.sandbox_count,
            free_vcpus: cap.free_vcpus,
            free_memory_mib: cap.free_memory_mib,
            healthy: true,
            last_heartbeat: tarit_types::Timestamp::now(),
            serves_sandbox_routes: true,
        };
        store.upsert_host(&host).ok();
    }

    let store = Arc::new(Mutex::new(store));

    // Write-behind store: an in-memory VM cache is the read source of truth, and a
    // single background writer owns all SQLite mutation, so no request blocks on
    // the store mutex on the hot path. Load any persisted VMs into the cache first.
    let vm_cache: Arc<RwLock<HashMap<Uuid, tarit_types::VmRecord>>> =
        Arc::new(RwLock::new(HashMap::new()));
    {
        let mut c = vm_cache.write().unwrap();
        let now = tarit_types::Timestamp::now();
        // Deleted VMs past the cache grace are only kept on disk (see
        // usage::evict_stopped_vms_from_cache).
        for vm in persisted_vms
            .iter()
            .filter(|vm| !usage::stopped_vm_is_evictable(vm, now, usage::STOPPED_VM_CACHE_GRACE))
        {
            c.insert(vm.id, vm.clone());
        }
    }
    let (store_tx, mut store_rx) =
        tokio::sync::mpsc::channel::<api::StoreWrite>(STORE_QUEUE_CAPACITY);
    let (shutdown_tx, shutdown_rx) = watch::channel(None::<&'static str>);
    let shutdown = ShutdownCoordinator::new(shutdown_tx.clone(), Arc::clone(&supervisor));

    // Connect the global fleet registry (Postgres) if configured. In cluster
    // mode this drives cross-node placement, VM->owner routing, and membership;
    // single-host mode leaves it None and everything runs locally.
    let (fleet, fleet_sync, autoscaler): FleetStartup = if let Some(ref url) = config.database_url {
        let fleet = Arc::new(
            PostgresFleet::connect(url)
                .await
                .context("postgres fleet")?,
        );
        let (now, hosts) = fleet
            .list_hosts_with_clock()
            .await
            .context("read fleet hosts")?;
        if let Some(older) = live_older_host(&hosts, now, &config.host_id) {
            anyhow::bail!(
                "host {} is running an older taritd that cannot share this fleet; \
                 stop every taritd, upgrade them all, then start them",
                older.host_id
            );
        }
        let initial_capacity = scheduler.local_capacity(1, 256);
        let initial_host = tarit_fleet::host_record_from_capacity(
            &config.host_id,
            config.host_session_id,
            peer_certificate_sha256.clone(),
            Some(config.rpc_addr.clone()),
            initial_capacity.sandbox_count,
            initial_capacity.free_vcpus,
            initial_capacity.free_memory_mib,
        );
        // Publish this process incarnation before serving or routing any peer
        // request. A previous process with the same host_id is fenced as soon
        // as this transaction commits.
        fleet
            .upsert_host_with_repair_policy(&initial_host, config.require_post_fork_hook)
            .await
            .context("publish initial host boot session")?;
        supervisor.set_cordoned(
            !fleet
                .host_is_schedulable(&config.host_id)
                .await
                .context("read this node's cordon state")?,
        );
        // SQLite and the local read cache already contain the restart-fenced
        // VMM observation. Publish that same record to the fleet before any
        // listener can serve or route traffic.
        // A Hibernated record may be stale: survivors can wake a hibernated VM
        // while its owner is down, and the VM can be deleted after that.
        // Publishing the old copy would fail startup with an ownership conflict
        // (leaving every VM re-adopted above unreachable) or bring a deleted VM
        // back, so retire such records locally instead.
        let mut stale_hibernations = Vec::new();
        for vm in persisted_vms
            .iter()
            .filter(|vm| owned_vm_ids.contains(&vm.id) && vm.status == VmStatus::Hibernated)
        {
            let current = match fleet.get_vm(vm.id).await {
                Ok(current) => Some(current),
                Err(tarit_fleet::FleetError::NotFound) => None,
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("read fleet owner of hibernated VM {}", vm.id))
                }
            };
            if let Some(stale) = stale_hibernation(&config.host_id, vm, current.as_ref()) {
                stale_hibernations.push((vm.id, stale));
            }
        }
        let retired = stale_hibernations
            .iter()
            .map(|(id, _)| *id)
            .collect::<HashSet<_>>();
        for vm in persisted_vms
            .iter()
            .filter(|vm| owned_vm_ids.contains(&vm.id))
            .filter(|vm| !retired.contains(&vm.id))
        {
            match fleet.upsert_vm(vm).await {
                Ok(_) => {}
                // Claimed by a survivor between the read above and this write.
                Err(tarit_fleet::FleetError::Conflict(message))
                    if vm.status == VmStatus::Hibernated =>
                {
                    match fleet.get_vm_host(vm.id).await {
                        Ok(Some(host_id)) if host_id != config.host_id => {
                            stale_hibernations.push((vm.id, StaleHibernation::Moved { host_id }));
                        }
                        _ => anyhow::bail!(
                            "publish restart-reconciled VM {} to fleet: conflict: {message}",
                            vm.id
                        ),
                    }
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("publish restart-reconciled VM {} to fleet", vm.id)
                    })
                }
            }
        }
        // Every failed VM above was just published by this host. Its disks
        // follow the SQLite release made when its death was confirmed.
        for (_, id) in &released_disks {
            if let Some(vm) = persisted_vms.iter().find(|vm| vm.id == *id) {
                release_dead_vm_fleet_volumes(&fleet, vm).await;
            }
        }
        if !stale_hibernations.is_empty() {
            let store = store
                .lock()
                .map_err(|_| anyhow::anyhow!("store lock poisoned during startup"))?;
            let mut cache = vm_cache
                .write()
                .map_err(|_| anyhow::anyhow!("VM cache lock poisoned during startup"))?;
            for (id, stale) in &stale_hibernations {
                let Some(vm) = persisted_vms.iter_mut().find(|vm| vm.id == *id) else {
                    continue;
                };
                retire_stale_hibernation(&store, vm, stale)?;
                cache.insert(vm.id, vm.clone());
            }
        }
        // A successfully re-adopted VMM is authoritative over an interrupted
        // hibernation prepared by the previous process. SQLite was cleared
        // before connecting to Postgres; now that the Running observation is
        // durably published, remove the matching fleet intent as well so its
        // artifact reference cannot leak. NotFound is already converged (for
        // example, if the previous process crashed after the fleet deletion).
        for (owner_key, vm_id) in &aborted_fleet_hibernations {
            match fleet.delete_hibernation(owner_key, *vm_id).await {
                Ok(()) | Err(tarit_fleet::FleetError::NotFound) => {}
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("clear aborted fleet hibernation for re-adopted VM {vm_id}")
                    });
                }
            }
        }
        let interrupted = fleet
            .fail_incomplete_executions_for_host(
                &config.host_id,
                "accepting taritd restarted before execution reached a terminal state",
            )
            .await
            .context("reconcile incomplete fleet executions")?;
        if interrupted > 0 {
            tracing::warn!(interrupted, "marked interrupted global executions failed");
        }
        let owned: Vec<_> = persisted_vms
            .iter()
            .filter(|vm| owned_vm_ids.contains(&vm.id))
            .cloned()
            .collect();
        vm_env::seed_fleet(&fleet, &store, &owned)
            .await
            .context("publish this node's VM environments to the fleet")?;
        let owned: Vec<_> = persisted_vms
            .iter()
            .filter(|vm| owned_vm_ids.contains(&vm.id))
            .cloned()
            .collect();
        labels::seed_fleet(&fleet, &store, &owned)
            .await
            .context("publish this node's VM labels to the fleet")?;
        let fleet_sync = spawn_fleet_sync(
            Arc::clone(&fleet),
            Arc::clone(&store),
            config.clone(),
            peer_certificate_sha256.clone(),
            Arc::clone(&scheduler),
            Arc::clone(&supervisor),
            shutdown_rx.clone(),
        );
        let autoscaler = autoscale::spawn(
            Arc::clone(&fleet),
            config.clone(),
            supervisor.admission_gate(),
            shutdown_rx.clone(),
        );
        tracing::info!("fleet: connected to global control-plane store");
        (Some(fleet), Some(fleet_sync), autoscaler)
    } else {
        (None, None, None)
    };

    let share_runtime = Arc::new(share_gateway::ShareRuntime::new(
        shutdown_tx.clone(),
        shutdown_rx.clone(),
    ));
    let shares = shares::ShareRepository::new(Arc::clone(&store), fleet.clone());
    let state = AppState {
        config: config.clone(),
        audit_outbox: Arc::new(audit::LocalAuditOutbox::new(Arc::clone(&store))),
        store,
        exec_cache: Arc::new(RwLock::new(HashMap::new())),
        vm_cache,
        store_tx,
        lifecycle: Arc::new(Mutex::new(HashMap::new())),
        activation_gates: Arc::new(Mutex::new(HashMap::new())),
        #[cfg(test)]
        lifecycle_faults: Arc::new(Mutex::new(Vec::new())),
        #[cfg(test)]
        lifecycle_pauses: Arc::new(Mutex::new(HashMap::new())),
        terminal_transition_gate: Arc::new(tokio::sync::Mutex::new(())),
        pty_registry: Arc::new(pty::PtyRegistry::new(pty_limits)),
        activity: Arc::new(activity::VmActivity::new(agent_limits.sessions_per_vm)),
        agent_limits,
        egress_names: Arc::new(egress_names::EgressNames::new(
            Arc::new(egress_names::DnsLookup::new(&config.guest_dns)),
            egress_names::EgressDnsLimits::from_env().context("load egress DNS settings")?,
        )),
        vault: Arc::new(vault::Vault::from_env().context("load the secrets key")?),
        egress_proxy: Default::default(),
        events: Default::default(),
        supervisor: Arc::clone(&supervisor),
        scheduler: scheduler.clone(),
        peer: Arc::new(peer),
        shares,
        fleet,
        metrics: Arc::new(metrics::Metrics::default()),
        share_runtime: Arc::clone(&share_runtime),
    };

    // Start every background worker only after all listener binds succeeded.
    let store_writer = {
        let store = Arc::clone(&state.store);
        let metrics = Arc::clone(&state.metrics);
        let shutdown_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                let op = tokio::select! {
                    biased;
                    _ = wait_for_shutdown(shutdown_rx.clone()) => break,
                    op = store_rx.recv() => op,
                };
                let Some(op) = op else {
                    break;
                };
                // Whatever queued up behind the last commit shares the next
                // one, so a burst of creates does not pay for a commit each.
                let mut batch = vec![op];
                while batch.len() < STORE_BATCH_MAX {
                    match store_rx.try_recv() {
                        Ok(op) => batch.push(op),
                        Err(_) => break,
                    }
                }
                write_store_batch(&store, &metrics, batch);
            }
        })
    };
    let _store_checkpointer = spawn_store_checkpointer(&state, shutdown_rx.clone())?;
    let warm_pool = warmpool::spawn_replenisher(
        Arc::clone(&supervisor),
        config.clone(),
        Arc::clone(&scheduler),
        shutdown_rx.clone(),
    );
    let background_reading = background_reading(&config, &supervisor);
    // It only records classes; the replenisher does the VM work.
    let _image_seeder = warmpool::spawn_image_seeder(
        Arc::clone(&supervisor),
        config.clone(),
        Arc::clone(&state.store),
        Arc::clone(&background_reading),
        shutdown_rx.clone(),
    );

    // Usage metering (VM runtime seconds) plus write-behind flush of usage and
    // audit events to the primary store. The meter always runs. Without a fleet
    // the local outbox is the source of truth and is pruned by age.
    let meter_secs = std::env::var("TARIT_USAGE_METER_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);
    let flush_secs = std::env::var("TARIT_USAGE_FLUSH_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);
    let usage_meter = usage::spawn_usage_meter(state.clone(), meter_secs, shutdown_rx.clone());
    let local_retention_days = std::env::var("TARIT_LOCAL_USAGE_RETENTION_DAYS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(90);
    let stopped_vm_retention_hours = std::env::var("TARIT_STOPPED_VM_RETENTION_HOURS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(24);
    let outbox_flusher = usage::spawn_outbox_flusher(
        state.clone(),
        flush_secs,
        local_retention_days,
        state.config.execution_retention_hours,
        stopped_vm_retention_hours,
        shutdown_rx.clone(),
    );
    let vm_exit_reconciler = spawn_vm_exit_reconciler(state.clone(), shutdown_rx.clone());
    {
        let state = state.clone();
        tokio::spawn(async move { api::finish_interrupted_forks(&state).await });
    }
    ops::remove_interrupted_setups(&state)
        .await
        .context("clean up interrupted VM setup before serving requests")?;
    let artifact_gc = spawn_artifact_gc(state.clone(), shutdown_rx.clone());
    let idle_reaper = idle::spawn_idle_reaper(state.clone(), shutdown_rx.clone());
    egress_exits::load(&state).context("load stored egress exits")?;
    let egress_refresher = egress_names::spawn_refresher(state.clone(), shutdown_rx.clone());
    let egress_proxy_reconciler =
        egress_proxy::spawn_reconciler(state.clone(), shutdown_rx.clone());
    let event_watcher = events::spawn_watcher(state.clone(), shutdown_rx.clone());
    let recording_sweeper = recordings::spawn_sweeper(state.clone(), shutdown_rx.clone());
    api::release_unfinished_copies(&state).await;
    prewarm_file_digests(&state, background_reading);
    let artifact_repair = spawn_artifact_repair(state.clone(), shutdown_rx.clone());

    let shutdown_signal_task = spawn_shutdown_signal(shutdown.clone(), shutdown_rx.clone());
    let worker_tasks = BackgroundTasks::new(
        shutdown.clone(),
        [
            Some(store_writer),
            fleet_sync,
            Some(usage_meter),
            outbox_flusher,
            Some(vm_exit_reconciler),
            Some(artifact_gc),
            Some(idle_reaper),
            Some(egress_refresher),
            Some(egress_proxy_reconciler),
            Some(event_watcher),
            Some(recording_sweeper),
            Some(artifact_repair),
            Some(shutdown_signal_task),
        ],
        warm_pool,
        autoscaler,
    );

    let (app, peer_app, share_app) = server_routers(state.clone());
    tracing::info!("control listener listening on http://{}", config.listen);
    if let Some(peer_addr) = config.peer_listen {
        tracing::info!(
            transport = if config.peer_tls.is_some() {
                "mTLS"
            } else {
                "plaintext-development"
            },
            "peer listener listening on {peer_addr}"
        );
    }
    if let Some(share_addr) = config.share_listen {
        tracing::info!("share listener listening on http://{}", share_addr);
    }
    let control_server = spawn_http_server(control, app, shutdown_rx.clone());
    let peer_server = match peer_listener {
        Some(listener) => Some(spawn_peer_server(
            listener,
            peer_app,
            config.peer_tls.as_ref(),
            shutdown_rx.clone(),
        )?),
        None => None,
    };
    let share_server =
        share.map(|listener| spawn_http_server(listener, share_app, shutdown_rx.clone()));
    let ssh_server = ssh.map(|listener| spawn_ssh_server(listener, state.clone()));
    let outcome = supervise_servers(
        control_server,
        peer_server,
        share_server,
        ssh_server,
        shutdown,
        shutdown_rx,
        HTTP_DRAIN_TIMEOUT,
    )
    .await;

    let shutdown_state = state.clone();
    let shutdown_share_runtime = Arc::clone(&share_runtime);
    finalize_lifecycle(
        outcome,
        move || async move {
            shutdown_share_runtime.stop(HTTP_DRAIN_TIMEOUT).await;
        },
        move || async move {
            worker_tasks.stop().await;
        },
        move |reason| async move { shutdown_sweep(&shutdown_state, reason).await },
    )
    .await
}

/// `read_at` is a moment before `snapshots` was read.
fn artifact_references(
    read_at: std::time::SystemTime,
    vms: &[tarit_types::VmRecord],
    snapshots: &[tarit_store::SnapshotRecord],
) -> disk::ArtifactReferences {
    let active_vms = vms.iter().filter(|vm| {
        matches!(
            vm.status,
            VmStatus::Creating | VmStatus::Running | VmStatus::Paused | VmStatus::Suspended
        )
    });
    let active_vm_ids = active_vms.clone().map(|vm| vm.id).collect::<HashSet<_>>();
    let mut runtime_paths = HashSet::new();
    for vm in active_vms {
        if let Some(layout) = &vm.runtime_layout {
            runtime_paths.extend(layout.artifact_paths.iter().map(std::path::PathBuf::from));
            if let Some(path) = &layout.overlay_path {
                runtime_paths.insert(std::path::PathBuf::from(path));
            }
            if let Some(path) = &layout.jail_path {
                runtime_paths.insert(std::path::PathBuf::from(path));
            }
        }
    }
    let mut snapshot_paths = HashSet::new();
    for snapshot in snapshots {
        snapshot_paths.insert(std::path::PathBuf::from(&snapshot.path));
        snapshot_paths.insert(std::path::PathBuf::from(format!(
            "{}.integrity",
            snapshot.path
        )));
        if let Some(path) = &snapshot.overlay_path {
            snapshot_paths.insert(std::path::PathBuf::from(path));
        }
    }
    disk::ArtifactReferences {
        read_at,
        active_vm_ids,
        snapshot_paths,
        runtime_paths,
    }
}

/// How often to look whether the store's write-ahead log is due a checkpoint.
const STORE_CHECKPOINT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// Checkpoint the store in the background, so that no create waits for the
/// disk syncs of a checkpoint.
fn spawn_store_checkpointer(
    state: &AppState,
    shutdown_rx: watch::Receiver<Option<&'static str>>,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    let checkpointer = tarit_store::Checkpointer::open(&state.config.db_path)
        .context("open the store's checkpoint connection")?;
    state
        .store
        .lock()
        .map_err(|_| anyhow::anyhow!("store lock poisoned"))?
        .defer_checkpoints()
        .context("defer store checkpoints")?;
    let checkpointer = Arc::new(std::sync::Mutex::new(checkpointer));
    Ok(tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(STORE_CHECKPOINT_INTERVAL) => {}
                _ = wait_for_shutdown(shutdown_rx.clone()) => break,
            }
            let checkpointer = Arc::clone(&checkpointer);
            let result = tokio::task::spawn_blocking(move || {
                checkpointer
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .run_if_due()
            })
            .await;
            // The store still checkpoints itself once its log grows large.
            match result {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => tracing::warn!(%error, "store checkpoint failed"),
                Err(error) => tracing::warn!(%error, "store checkpoint task failed"),
            }
        }
    }))
}

/// Most queued store writes committed together. Bounds how long one commit
/// keeps the store lock.
const STORE_BATCH_MAX: usize = 32;

/// Store queued writes in one transaction and answer the ones waiting for it.
/// If the transaction as a whole fails, each write is stored on its own;
/// repeating a write is harmless.
fn write_store_batch(
    store: &std::sync::Mutex<tarit_store::Store>,
    metrics: &metrics::Metrics,
    batch: Vec<api::StoreWrite>,
) {
    let write = |store: &tarit_store::Store, op: &api::StoreWrite| match op {
        api::StoreWrite::VmDurable(record, _) => store.insert_vm(record),
        api::StoreWrite::Usage(event) => store.enqueue_usage(event),
        api::StoreWrite::Audit(event) => store.enqueue_audit(event),
    };
    let results = match store.lock() {
        Ok(store) => {
            let write_all =
                |store: &tarit_store::Store| batch.iter().map(|op| write(store, op)).collect();
            let results: Vec<Result<(), tarit_store::StoreError>> = if batch.len() == 1 {
                write_all(&store)
            } else {
                store.in_one_transaction(write_all).unwrap_or_else(|error| {
                    tracing::warn!(writes = batch.len(), %error,
                        "batched store commit failed; storing each write on its own");
                    write_all(&store)
                })
            };
            results
                .into_iter()
                .map(|result| result.map_err(api::store_err))
                .collect::<Vec<_>>()
        }
        Err(_) => batch
            .iter()
            .map(|_| {
                Err(tarit_types::OrchError::Internal(
                    "store lock poisoned during shutdown persistence".into(),
                ))
            })
            .collect(),
    };
    for (op, result) in batch.into_iter().zip(results) {
        if let Err(error) = &result {
            metrics.inc_store_write_failure();
            match &op {
                api::StoreWrite::VmDurable(record, _) => {
                    tracing::error!(vm = %record.id, %error, "persist durable VM record");
                }
                api::StoreWrite::Usage(event) => {
                    tracing::error!(event = %event.id, %error, "persist usage outbox event");
                }
                api::StoreWrite::Audit(event) => {
                    tracing::error!(event = %event.id, %error, "persist audit outbox event");
                }
            }
        }
        if let api::StoreWrite::VmDurable(_, completion) = op {
            let _ = completion.send(result);
        }
    }
}

/// Take over what taritd had verified before it was restarted. Before anything
/// is verified: from here on that is recorded.
fn load_verified_files(config: &Config) {
    if !config.verified_files.keep {
        return;
    }
    let Some(boot_id) = verified_files::boot_id() else {
        return;
    };
    let path = verified_files::path_beside(&config.db_path);
    let files = verified_files::start(path, boot_id);
    tracing::info!(
        files = files.len(),
        "unchanged files known from before the restart"
    );
    for file in files {
        match file.kind {
            verified_files::Kind::File => image::keep_digest(file.identity, file.digest),
            verified_files::Kind::SnapshotDisk => {
                supervisor::keep_verified_disk(file.identity, file.digest)
            }
        }
    }
}

fn background_reading(
    config: &Config,
    supervisor: &Arc<VmmSupervisor>,
) -> Arc<verified_files::BackgroundReading> {
    let (starting, stopping) = (Arc::clone(supervisor), Arc::clone(supervisor));
    verified_files::BackgroundReading::new(
        config.verified_files.max_wait,
        move || starting.is_starting_vms(),
        move || stopping.is_shutting_down(),
    )
}

/// Hash the configured kernel and every registered image once in the
/// background, so the first create or snapshot after a restart does not wait
/// on a full-image digest. The digests are recomputed (not trusted) if a file
/// changes; this only warms the cache.
fn prewarm_file_digests(state: &AppState, reading: Arc<verified_files::BackgroundReading>) {
    let mut paths = vec![state.config.kernel.clone()];
    if let Ok(store) = state.store.lock() {
        if let Ok(images) = store.list_images() {
            paths.extend(
                images
                    .into_iter()
                    .map(|image| std::path::PathBuf::from(image.rootfs_path)),
            );
        }
    }
    tokio::task::spawn_blocking(move || {
        for path in paths {
            if let Err(error) = image::sha256_regular_file_in_steps(&path, || reading.step()) {
                tracing::debug!(path = %path.display(), %error, "digest prewarm skipped");
            }
        }
    });
}

fn spawn_artifact_gc(
    state: AppState,
    shutdown_rx: watch::Receiver<Option<&'static str>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(state.supervisor.disk_sweep_interval());
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = wait_for_shutdown(shutdown_rx.clone()) => break,
                _ = interval.tick() => {}
            }
            let read_at = std::time::SystemTime::now();
            let vms = state
                .vm_cache
                .read()
                .map(|cache| cache.values().cloned().collect::<Vec<_>>())
                .unwrap_or_default();
            let mut snapshots = match state.store.lock() {
                Ok(store) => match store.list_snapshots() {
                    Ok(snapshots) => snapshots,
                    Err(error) => {
                        tracing::error!(%error, "load snapshot references for artifact GC failed");
                        continue;
                    }
                },
                Err(_) => {
                    tracing::error!("store lock poisoned during artifact GC");
                    continue;
                }
            };
            if let Some(fleet) = state.fleet.as_ref() {
                let mut removed_ids = HashSet::new();
                let minimum_age = time::SignedDuration::seconds(
                    i64::try_from(state.config.disk_pressure.artifact_min_age_secs)
                        .unwrap_or(i64::MAX),
                );
                for snapshot in &snapshots {
                    if snapshot.host_id != state.config.host_id
                        || tarit_types::Timestamp::now() - snapshot.created_at < minimum_age
                    {
                        continue;
                    }
                    let Some(owner_key) = snapshot.owner_key.as_deref() else {
                        continue;
                    };
                    let local_artifact = match state.store.lock() {
                        Ok(store) => store.get_artifact(owner_key, snapshot.snapshot_id),
                        Err(_) => {
                            tracing::error!("store lock poisoned during replica GC");
                            break;
                        }
                    };
                    let Ok(local_artifact) = local_artifact else {
                        continue;
                    };
                    if local_artifact.reference_count != 0
                        || local_artifact.storage_locator != snapshot.path
                    {
                        continue;
                    }
                    match fleet.get_artifact(owner_key, snapshot.snapshot_id).await {
                        Ok(_) => continue,
                        Err(tarit_fleet::FleetError::NotFound) => {}
                        Err(error) => {
                            tracing::warn!(artifact = %snapshot.snapshot_id, %error,
                                "fleet lookup for physical replica GC failed");
                            continue;
                        }
                    }
                    let removed_files = match disk::delete_owned_snapshot_components(
                        &state.config.socket_dir,
                        snapshot,
                    ) {
                        Ok(removed) => removed,
                        Err(error) => {
                            tracing::error!(artifact = %snapshot.snapshot_id, %error,
                                "physical replica deletion failed");
                            continue;
                        }
                    };
                    let metadata_deleted = match state.store.lock() {
                        Ok(store) => store.delete_local_replica_metadata_if_unreferenced(
                            owner_key,
                            snapshot.snapshot_id,
                            &snapshot.path,
                        ),
                        Err(_) => {
                            tracing::error!("store lock poisoned during replica metadata GC");
                            continue;
                        }
                    };
                    match metadata_deleted {
                        Ok(_) => {
                            removed_ids.insert(snapshot.snapshot_id);
                            tracing::info!(artifact = %snapshot.snapshot_id, removed_files,
                                "unreferenced physical replica removed");
                        }
                        Err(error) => tracing::error!(artifact = %snapshot.snapshot_id, %error,
                            "physical replica bytes removed but metadata cleanup will retry"),
                    }
                }
                snapshots.retain(|snapshot| !removed_ids.contains(&snapshot.snapshot_id));
            }
            match state
                .supervisor
                .sweep_owned_artifacts(artifact_references(read_at, &vms, &snapshots))
            {
                Ok(report) if report.removed_files > 0 || report.removed_jails > 0 => {
                    tracing::info!(
                        removed_files = report.removed_files,
                        removed_jails = report.removed_jails,
                        "periodic owned-artifact sweep completed"
                    );
                }
                Ok(_) => {}
                Err(error) => tracing::error!(%error, "periodic owned-artifact sweep failed"),
            }
        }
    })
}

fn spawn_artifact_repair(
    state: AppState,
    shutdown_rx: watch::Receiver<Option<&'static str>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Some(fleet) = state.fleet.clone() else {
            return;
        };
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = wait_for_shutdown(shutdown_rx.clone()) => break,
                _ = interval.tick() => {}
            }
            if state.supervisor.disk_pressure_snapshot().pressured {
                continue;
            }
            let artifacts = match fleet.list_degraded_artifacts(8).await {
                Ok(artifacts) => artifacts,
                Err(error) => {
                    tracing::warn!(%error, "list degraded artifacts for repair failed");
                    continue;
                }
            };
            for artifact in artifacts {
                let lease_token = match fleet
                    .try_acquire_artifact_repair_lease(
                        artifact.artifact_id,
                        &state.config.host_id,
                        state.config.host_session_id,
                        &state.config.zone,
                        tarit_types::Timestamp::now() + time::SignedDuration::seconds(30),
                    )
                    .await
                {
                    Ok(Some(token)) => token,
                    Ok(None) => continue,
                    Err(error) => {
                        tracing::warn!(artifact = %artifact.artifact_id, %error,
                            "artifact repair lease acquisition failed");
                        continue;
                    }
                };
                let renew_fleet = Arc::clone(&fleet);
                let renew_host = state.config.host_id.clone();
                let renew_session = state.config.host_session_id;
                let renew_artifact = artifact.artifact_id;
                let renewal = tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(10));
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        match renew_fleet
                            .renew_artifact_repair_lease(
                                renew_artifact,
                                &renew_host,
                                renew_session,
                                lease_token,
                                tarit_types::Timestamp::now() + time::SignedDuration::seconds(30),
                            )
                            .await
                        {
                            Ok(true) => {}
                            Ok(false) | Err(_) => break,
                        }
                    }
                });
                let identity = config::ApiIdentity {
                    tenant: artifact.owner_key.clone(),
                    role: config::ApiRole::User,
                    max_vms: None,
                    api_key_id: format!("artifact-repair:{}", state.config.host_id),
                };
                let result =
                    ops::localize_branch_artifact(&state, &artifact, &identity, false).await;
                renewal.abort();
                let _ = renewal.await;
                if let Err(error) = fleet
                    .release_artifact_repair_lease(
                        artifact.artifact_id,
                        &state.config.host_id,
                        state.config.host_session_id,
                        lease_token,
                    )
                    .await
                {
                    tracing::warn!(artifact = %artifact.artifact_id, %error,
                        "artifact repair lease release failed");
                }
                match result {
                    Ok(_) => tracing::info!(artifact = %artifact.artifact_id,
                        "artifact replica repair published"),
                    Err(error) => tracing::warn!(artifact = %artifact.artifact_id, %error,
                        "artifact replica repair attempt failed"),
                }
                break;
            }
        }
    })
}

fn spawn_vm_exit_reconciler(
    state: AppState,
    shutdown_rx: watch::Receiver<Option<&'static str>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(200));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = wait_for_shutdown(shutdown_rx.clone()) => break,
                _ = interval.tick() => {}
            }
            for failure in ops::reconcile_unexpected_vmm_exits(&state).await {
                tracing::error!(%failure, "unexpected VMM exit reconciliation failed");
            }
        }
    })
}

struct ServerListeners {
    control: tokio::net::TcpListener,
    peer: Option<tokio::net::TcpListener>,
    share: Option<tokio::net::TcpListener>,
    ssh: Option<tokio::net::TcpListener>,
}

async fn bind_server_listeners(config: &Config) -> anyhow::Result<ServerListeners> {
    let (control, share) = bind_http_listeners(config.listen, config.share_listen).await?;
    let ssh = match config.ssh_gateway_enabled {
        true => Some(
            tokio::net::TcpListener::bind(config.ssh_gateway_addr)
                .await
                .with_context(|| format!("bind SSH gateway {}", config.ssh_gateway_addr))?,
        ),
        false => None,
    };
    let peer = match config.peer_listen {
        Some(address) => Some(
            tokio::net::TcpListener::bind(address)
                .await
                .with_context(|| format!("bind peer listener {address}"))?,
        ),
        None => None,
    };
    Ok(ServerListeners {
        control,
        peer,
        share,
        ssh,
    })
}

struct BackgroundTasks {
    shutdown: ShutdownCoordinator,
    handles: Vec<JoinHandle<()>>,
    warm_pool: Option<warmpool::Replenisher>,
    autoscaler: Option<JoinHandle<()>>,
}

impl BackgroundTasks {
    fn new<const N: usize>(
        shutdown: ShutdownCoordinator,
        handles: [Option<JoinHandle<()>>; N],
        warm_pool: Option<warmpool::Replenisher>,
        autoscaler: Option<JoinHandle<()>>,
    ) -> Self {
        Self {
            shutdown,
            handles: handles.into_iter().flatten().collect(),
            warm_pool,
            autoscaler,
        }
    }

    async fn stop(self) {
        self.stop_with_timeout(BACKGROUND_DRAIN_TIMEOUT).await;
    }

    async fn stop_with_timeout(self, timeout: Duration) {
        self.shutdown.request("shutdown");
        if let Some(autoscaler) = self.autoscaler {
            await_quiescent_task("autoscaler", autoscaler, timeout).await;
        }
        if let Some(warm_pool) = self.warm_pool {
            warm_pool.quiesce(timeout).await;
        }

        let deadline = tokio::time::Instant::now() + timeout;
        let mut timed_out = Vec::new();
        for mut handle in self.handles {
            if tokio::time::timeout_at(deadline, &mut handle)
                .await
                .is_err()
            {
                timed_out.push(handle);
            }
        }
        for handle in &timed_out {
            handle.abort();
        }
        for handle in timed_out {
            let _ = handle.await;
        }
    }
}

async fn await_quiescent_task(
    name: &'static str,
    mut task: JoinHandle<()>,
    warning_after: Duration,
) {
    match tokio::time::timeout(warning_after, &mut task).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::warn!(task = name, %error, "background task failed while stopping")
        }
        Err(_) => {
            tracing::warn!(
                task = name,
                "background task is still quiescing after shutdown; waiting before sweep"
            );
            if let Err(error) = task.await {
                tracing::warn!(task = name, %error, "background task failed while stopping");
            }
        }
    }
}

fn spawn_shutdown_signal(
    shutdown: ShutdownCoordinator,
    shutdown_rx: watch::Receiver<Option<&'static str>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        tokio::select! {
            reason = shutdown_signal() => shutdown.request(reason),
            _ = wait_for_shutdown(shutdown_rx.clone()) => {}
        }
    })
}

type ServerHandle = tokio::task::JoinHandle<anyhow::Result<()>>;

fn server_routers(state: AppState) -> (axum::Router, axum::Router, axum::Router) {
    (
        router(state.clone()),
        internal::internal_router(state.clone()),
        share_gateway::router(state),
    )
}

async fn bind_http_listeners(
    control_addr: std::net::SocketAddr,
    share_addr: Option<std::net::SocketAddr>,
) -> anyhow::Result<(tokio::net::TcpListener, Option<tokio::net::TcpListener>)> {
    let control = tokio::net::TcpListener::bind(control_addr)
        .await
        .with_context(|| format!("bind {control_addr}"))?;
    let share = match share_addr {
        Some(share_addr) => Some(
            tokio::net::TcpListener::bind(share_addr)
                .await
                .with_context(|| format!("bind share {share_addr}"))?,
        ),
        None => None,
    };
    Ok((control, share))
}

fn spawn_http_server(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    shutdown_rx: watch::Receiver<Option<&'static str>>,
) -> ServerHandle {
    // Served as a bare `Router`, axum copies every route and its middleware
    // for each accepted connection, one connection at a time.
    let app = app.into_make_service();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = wait_for_shutdown(shutdown_rx).await;
            })
            .await
            .context("HTTP server serve")
    })
}

/// Delay before the peer listener accepts again after `error`. Failures of a
/// single pending connection retry at once; anything else, such as EMFILE or
/// ENFILE, pauses briefly so finishing connections can release descriptors.
fn peer_accept_backoff(error: &std::io::Error) -> Duration {
    match error.kind() {
        std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::ConnectionRefused
        | std::io::ErrorKind::Interrupted => Duration::ZERO,
        _ => PEER_ACCEPT_ERROR_BACKOFF,
    }
}

fn spawn_peer_server(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    tls: Option<&config::PeerTlsConfig>,
    shutdown_rx: watch::Receiver<Option<&'static str>>,
) -> anyhow::Result<ServerHandle> {
    let Some(tls) = tls else {
        return Ok(spawn_http_server(listener, app, shutdown_rx));
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(peer_tls::server_config(tls)?);
    Ok(tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let accepted = tokio::select! {
                biased;
                _ = wait_for_shutdown(shutdown_rx.clone()) => break,
                Some(joined) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(error) = joined {
                        tracing::warn!(%error, "peer TLS connection task failed");
                    }
                    continue;
                }
                accepted = listener.accept() => accepted,
            };
            let (stream, address) = match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    // An accept failure belongs to one connection or to a
                    // transient resource limit; it must never stop the node.
                    let backoff = peer_accept_backoff(&error);
                    tracing::warn!(
                        %error,
                        backoff_ms = backoff.as_millis() as u64,
                        "peer TLS accept failed"
                    );
                    if !backoff.is_zero() {
                        tokio::select! {
                            biased;
                            _ = wait_for_shutdown(shutdown_rx.clone()) => break,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                    }
                    continue;
                }
            };
            let acceptor = acceptor.clone();
            let app = app.clone();
            let connection_shutdown = shutdown_rx.clone();
            connections.spawn(async move {
                let stream = match tokio::time::timeout(
                    Duration::from_secs(5),
                    acceptor.accept(stream),
                )
                .await
                {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(error)) => {
                        tracing::warn!(peer = %address, %error, "rejected peer TLS handshake");
                        return;
                    }
                    Err(_) => {
                        tracing::warn!(peer = %address, "peer TLS handshake timed out");
                        return;
                    }
                };
                let peer_certificate_sha256 = stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|certificates| certificates.first())
                    .map(peer_tls::certificate_sha256);
                let Some(peer_certificate_sha256) = peer_certificate_sha256 else {
                    tracing::warn!(peer = %address, "peer TLS connection has no authenticated leaf certificate");
                    return;
                };
                let app = app.layer(axum::Extension(
                    internal::VerifiedPeerCertificate(peer_certificate_sha256),
                ));
                let io = hyper_util::rt::TokioIo::new(stream);
                let service = hyper_util::service::TowerToHyperService::new(app);
                let builder = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                );
                let connection = builder.serve_connection_with_upgrades(io, service);
                tokio::pin!(connection);
                tokio::select! {
                    result = &mut connection => {
                        if let Err(error) = result {
                            tracing::debug!(peer = %address, %error, "peer TLS connection closed");
                        }
                    }
                    _ = wait_for_shutdown(connection_shutdown) => {
                        connection.as_mut().graceful_shutdown();
                        if let Err(error) = connection.await {
                            tracing::debug!(peer = %address, %error, "peer TLS connection drain failed");
                        }
                    }
                }
            });
        }
        while connections.join_next().await.is_some() {}
        Ok(())
    }))
}

fn spawn_ssh_server(listener: tokio::net::TcpListener, state: AppState) -> ServerHandle {
    tokio::spawn(async move { gateway::run(state, listener).await })
}

struct LifecycleOutcome {
    reason: &'static str,
    error: Option<anyhow::Error>,
}

impl LifecycleOutcome {
    fn normal(reason: &'static str) -> Self {
        Self {
            reason,
            error: None,
        }
    }

    fn failed(reason: &'static str, error: anyhow::Error) -> Self {
        Self {
            reason,
            error: Some(error),
        }
    }
}

async fn finalize_lifecycle<
    StopBridges,
    StopBridgesFuture,
    StopWorkers,
    StopWorkersFuture,
    Sweep,
    SweepFuture,
>(
    outcome: LifecycleOutcome,
    stop_bridges: StopBridges,
    stop_workers: StopWorkers,
    sweep: Sweep,
) -> anyhow::Result<()>
where
    StopBridges: FnOnce() -> StopBridgesFuture,
    StopBridgesFuture: Future<Output = ()>,
    StopWorkers: FnOnce() -> StopWorkersFuture,
    StopWorkersFuture: Future<Output = ()>,
    Sweep: FnOnce(&'static str) -> SweepFuture,
    SweepFuture: Future<Output = anyhow::Result<()>>,
{
    stop_bridges().await;
    stop_workers().await;
    let sweep_result = sweep(outcome.reason).await;
    match outcome.error {
        Some(error) => Err(error),
        None => sweep_result,
    }
}

enum ServerEvent {
    Shutdown(&'static str),
    Control(Result<anyhow::Result<()>, tokio::task::JoinError>),
    Peer(Result<anyhow::Result<()>, tokio::task::JoinError>),
    Share(Result<anyhow::Result<()>, tokio::task::JoinError>),
    Ssh(Result<anyhow::Result<()>, tokio::task::JoinError>),
}

async fn supervise_servers(
    mut control: ServerHandle,
    mut peer: Option<ServerHandle>,
    mut share: Option<ServerHandle>,
    mut ssh: Option<ServerHandle>,
    shutdown: ShutdownCoordinator,
    shutdown_rx: watch::Receiver<Option<&'static str>>,
    drain_timeout: Duration,
) -> LifecycleOutcome {
    let event = match (peer.as_mut(), share.as_mut(), ssh.as_mut()) {
        (Some(peer), Some(share), Some(ssh)) => {
            tokio::select! {
                biased;
                reason = wait_for_shutdown(shutdown_rx.clone()) => ServerEvent::Shutdown(reason),
                result = &mut control => ServerEvent::Control(result),
                result = &mut *peer => ServerEvent::Peer(result),
                result = &mut *share => ServerEvent::Share(result),
                result = &mut *ssh => ServerEvent::Ssh(result),
            }
        }
        (Some(peer), Some(share), None) => {
            tokio::select! {
                biased;
                reason = wait_for_shutdown(shutdown_rx.clone()) => ServerEvent::Shutdown(reason),
                result = &mut control => ServerEvent::Control(result),
                result = &mut *peer => ServerEvent::Peer(result),
                result = &mut *share => ServerEvent::Share(result),
            }
        }
        (Some(peer), None, Some(ssh)) => {
            tokio::select! {
                biased;
                reason = wait_for_shutdown(shutdown_rx.clone()) => ServerEvent::Shutdown(reason),
                result = &mut control => ServerEvent::Control(result),
                result = &mut *peer => ServerEvent::Peer(result),
                result = &mut *ssh => ServerEvent::Ssh(result),
            }
        }
        (Some(peer), None, None) => {
            tokio::select! {
                biased;
                reason = wait_for_shutdown(shutdown_rx.clone()) => ServerEvent::Shutdown(reason),
                result = &mut control => ServerEvent::Control(result),
                result = &mut *peer => ServerEvent::Peer(result),
            }
        }
        (None, Some(share), Some(ssh)) => {
            tokio::select! {
                biased;
                reason = wait_for_shutdown(shutdown_rx.clone()) => ServerEvent::Shutdown(reason),
                result = &mut control => ServerEvent::Control(result),
                result = &mut *share => ServerEvent::Share(result),
                result = &mut *ssh => ServerEvent::Ssh(result),
            }
        }
        (None, Some(share), None) => {
            tokio::select! {
                biased;
                reason = wait_for_shutdown(shutdown_rx.clone()) => ServerEvent::Shutdown(reason),
                result = &mut control => ServerEvent::Control(result),
                result = &mut *share => ServerEvent::Share(result),
            }
        }
        (None, None, Some(ssh)) => {
            tokio::select! {
                biased;
                reason = wait_for_shutdown(shutdown_rx.clone()) => ServerEvent::Shutdown(reason),
                result = &mut control => ServerEvent::Control(result),
                result = &mut *ssh => ServerEvent::Ssh(result),
            }
        }
        (None, None, None) => {
            tokio::select! {
                biased;
                reason = wait_for_shutdown(shutdown_rx.clone()) => ServerEvent::Shutdown(reason),
                result = &mut control => ServerEvent::Control(result),
            }
        }
    };

    // Close VM admission at the lifecycle edge, before classifying a failed
    // task or giving any listener a drain timeout.
    shutdown.close_admission();

    let mut control_exited = false;
    let mut peer_exited = false;
    let mut share_exited = false;
    let mut ssh_exited = false;
    let mut first_error = None;
    let reason = match event {
        ServerEvent::Shutdown(reason) => reason,
        ServerEvent::Control(result) => {
            control_exited = true;
            classify_server_exit(
                "control",
                result,
                shutdown_rx.borrow().is_some(),
                &mut first_error,
            );
            shutdown_after_server_exit(&shutdown, &shutdown_rx, &first_error)
        }
        ServerEvent::Peer(result) => {
            peer_exited = true;
            classify_server_exit(
                "peer",
                result,
                shutdown_rx.borrow().is_some(),
                &mut first_error,
            );
            shutdown_after_server_exit(&shutdown, &shutdown_rx, &first_error)
        }
        ServerEvent::Share(result) => {
            share_exited = true;
            classify_server_exit(
                "share",
                result,
                shutdown_rx.borrow().is_some(),
                &mut first_error,
            );
            shutdown_after_server_exit(&shutdown, &shutdown_rx, &first_error)
        }
        ServerEvent::Ssh(result) => {
            ssh_exited = true;
            classify_server_exit(
                "SSH gateway",
                result,
                shutdown_rx.borrow().is_some(),
                &mut first_error,
            );
            shutdown_after_server_exit(&shutdown, &shutdown_rx, &first_error)
        }
    };

    tracing::info!(
        reason,
        drain_timeout_secs = drain_timeout.as_secs(),
        "shutdown signal received; draining HTTP listeners"
    );
    let deadline = tokio::time::Instant::now() + drain_timeout;
    if !control_exited {
        record_first_error(
            &mut first_error,
            drain_server("control", &mut control, deadline).await,
        );
    }
    if !peer_exited {
        if let Some(peer) = peer.as_mut() {
            record_first_error(&mut first_error, drain_server("peer", peer, deadline).await);
        }
    }
    if !share_exited {
        if let Some(share) = share.as_mut() {
            record_first_error(
                &mut first_error,
                drain_server("share", share, deadline).await,
            );
        }
    }
    if !ssh_exited {
        if let Some(ssh) = ssh.as_mut() {
            abort_server(ssh).await;
        }
    }

    match first_error {
        Some(error) => LifecycleOutcome::failed(reason, error),
        None => LifecycleOutcome::normal(reason),
    }
}

fn shutdown_after_server_exit(
    shutdown: &ShutdownCoordinator,
    shutdown_rx: &watch::Receiver<Option<&'static str>>,
    first_error: &Option<anyhow::Error>,
) -> &'static str {
    if first_error.is_some() {
        shutdown.request("server error");
    }
    shutdown_rx.borrow().as_ref().copied().unwrap_or("shutdown")
}

fn classify_server_exit(
    name: &str,
    result: Result<anyhow::Result<()>, tokio::task::JoinError>,
    shutdown_requested: bool,
    first_error: &mut Option<anyhow::Error>,
) {
    match server_result(name, result) {
        Ok(()) if !shutdown_requested => {
            record_first_error(
                first_error,
                Err(anyhow::anyhow!("{name} server exited unexpectedly")),
            );
        }
        Ok(()) => {}
        Err(error) => record_first_error(
            first_error,
            Err(error.context(format!("{name} server exited unexpectedly"))),
        ),
    }
}

fn record_first_error(first_error: &mut Option<anyhow::Error>, result: anyhow::Result<()>) {
    if let Err(error) = result {
        if first_error.is_none() {
            *first_error = Some(error);
        } else {
            tracing::error!(error = %error, "additional shutdown error");
        }
    }
}
async fn wait_for_shutdown(mut rx: watch::Receiver<Option<&'static str>>) -> &'static str {
    loop {
        if let Some(reason) = *rx.borrow() {
            return reason;
        }
        if rx.changed().await.is_err() {
            return "shutdown";
        }
    }
}

fn server_result(
    name: &str,
    result: Result<anyhow::Result<()>, tokio::task::JoinError>,
) -> anyhow::Result<()> {
    result.map_err(|error| anyhow::anyhow!("{name} server task panicked: {error}"))?
}

async fn drain_server(
    name: &str,
    server: &mut ServerHandle,
    deadline: tokio::time::Instant,
) -> anyhow::Result<()> {
    match tokio::time::timeout_at(deadline, &mut *server).await {
        Ok(result) => server_result(name, result),
        Err(_) => {
            tracing::warn!(
                server = name,
                "HTTP drain timed out; aborting remaining connections"
            );
            server.abort();
            let _ = server.await;
            Ok(())
        }
    }
}

async fn abort_server(server: &mut ServerHandle) {
    server.abort();
    let _ = server.await;
}

#[cfg(unix)]
async fn shutdown_signal() -> &'static str {
    let sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate());
    let Ok(mut sigterm) = sigterm else {
        tracing::warn!("failed to install SIGTERM handler; falling back to SIGINT only");
        let _ = tokio::signal::ctrl_c().await;
        return "SIGINT";
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => "SIGINT",
        _ = sigterm.recv() => "SIGTERM",
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() -> &'static str {
    let _ = tokio::signal::ctrl_c().await;
    "SIGINT"
}

async fn shutdown_sweep(state: &AppState, reason: &'static str) -> anyhow::Result<()> {
    let started = Instant::now();
    if !state.config.reap_on_shutdown {
        let waited = state.supervisor.wait_all_owned_tasks().await;
        // The VMMs outlive this process, so each must be durably recorded as
        // running first; nothing here stops or rolls back a VM. The work runs
        // as its own task so a blocking store write cannot hold this deadline.
        let deadline = tokio::time::Instant::now() + PUBLICATION_DRAIN_TIMEOUT;
        let drain_state = state.clone();
        let drain =
            tokio::spawn(
                async move { ops::finish_pending_publications(&drain_state, deadline).await },
            );
        match tokio::time::timeout_at(deadline, drain).await {
            Ok(Ok(failures)) => {
                for failure in failures {
                    tracing::error!(%failure, "shutdown left a VM publication unfinished");
                }
            }
            Ok(Err(error)) => {
                tracing::error!(%error, "shutdown publication drain task failed");
            }
            Err(_) => tracing::error!(
                timeout_secs = PUBLICATION_DRAIN_TIMEOUT.as_secs(),
                "shutdown stopped waiting for VM publications to finish"
            ),
        }
        waited?;
        tracing::warn!(
            reason = reason,
            "shutdown drain summary: local VM reaping disabled by TARIT_REAP_ON_SHUTDOWN"
        );
        return Ok(());
    }

    let summary = ops::stop_all_local(state)
        .await
        .map_err(|e| anyhow::anyhow!("shutdown sweep failed: {e}"))?;
    tracing::info!(
        reason = reason,
        reaped_total = summary.total(),
        running = summary.running,
        warm = summary.warm,
        booting = summary.booting,
        internal_booting = summary.internal_booting,
        elapsed_ms = started.elapsed().as_millis(),
        "shutdown drain summary: reaped local VMs"
    );
    Ok(())
}

fn spawn_fleet_sync(
    fleet: Arc<PostgresFleet>,
    store: Arc<Mutex<Store>>,
    config: Config,
    peer_certificate_sha256: Option<String>,
    scheduler: Arc<Scheduler>,
    supervisor: Arc<VmmSupervisor>,
    shutdown_rx: watch::Receiver<Option<&'static str>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        let mut ticks_since_purge = 0_u32;
        loop {
            tokio::select! {
                biased;
                _ = wait_for_shutdown(shutdown_rx.clone()) => break,
                _ = interval.tick() => {}
            }
            let cap = scheduler.local_capacity(1, 256);
            let host = tarit_fleet::host_record_from_capacity(
                &config.host_id,
                config.host_session_id,
                peer_certificate_sha256.clone(),
                Some(config.rpc_addr.clone()),
                cap.sandbox_count,
                cap.free_vcpus,
                cap.free_memory_mib,
            );
            if fleet
                .upsert_host_with_repair_policy(&host, config.require_post_fork_hook)
                .await
                .is_err()
            {
                tracing::warn!("fleet heartbeat failed");
                continue;
            }
            match fleet.host_is_schedulable(&config.host_id).await {
                Ok(schedulable) => supervisor.set_cordoned(!schedulable),
                Err(error) => tracing::warn!(%error, "fleet cordon state read failed"),
            }
            if let Err(error) = fleet.refresh_artifact_replication_health().await {
                tracing::warn!(%error, "fleet artifact health reconciliation failed");
            }
            ticks_since_purge += 1;
            if ticks_since_purge >= RETIRED_HOST_SNAPSHOT_PURGE_TICKS {
                ticks_since_purge = 0;
                match fleet.purge_retired_host_snapshots().await {
                    Ok(0) => {}
                    Ok(removed) => tracing::info!(
                        removed,
                        "dropped snapshot locators of retired (deregistered) nodes"
                    ),
                    Err(error) => {
                        tracing::warn!(%error, "retired node snapshot locator cleanup failed")
                    }
                }
            }
            match fleet.list_hosts().await {
                Ok(hosts) => {
                    if let Ok(guard) = store.lock() {
                        for host in hosts {
                            let _ = guard.upsert_host(&host);
                        }
                    }
                }
                Err(e) => tracing::warn!("fleet peer sync failed: {e}"),
            }
        }
    })
}

/// A live worker from before data volumes named their storage per
/// incarnation: such a release never advertises the sandbox routes. Checked
/// once at startup; it cannot see a worker started later.
fn live_older_host<'a>(
    hosts: &'a [tarit_store::HostRecord],
    now: tarit_types::Timestamp,
    host_id: &str,
) -> Option<&'a tarit_store::HostRecord> {
    hosts.iter().find(|host| {
        host.host_id != host_id
            && host.healthy
            && !host.serves_sandbox_routes
            && tarit_fleet::host_heartbeat_is_fresh(host.last_heartbeat, now)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{header::HOST, Request, StatusCode},
    };
    use std::path::{Path, PathBuf};
    #[cfg(target_os = "linux")]
    use std::{
        io::{Read, Write},
        os::unix::ffi::OsStrExt,
        process::{Command, Stdio},
        thread,
    };
    use tokio::net::TcpListener;
    use tower::ServiceExt;

    /// Counts how often the service it wraps is cloned.
    struct CloneCounter<S>(S, Arc<std::sync::atomic::AtomicUsize>);

    impl<S: Clone> Clone for CloneCounter<S> {
        fn clone(&self) -> Self {
            self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Self(self.0.clone(), Arc::clone(&self.1))
        }
    }

    impl<S: tower::Service<R>, R> tower::Service<R> for CloneCounter<S> {
        type Response = S::Response;
        type Error = S::Error;
        type Future = S::Future;

        fn poll_ready(
            &mut self,
            context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), S::Error>> {
            self.0.poll_ready(context)
        }

        fn call(&mut self, request: R) -> S::Future {
            self.0.call(request)
        }
    }

    #[tokio::test]
    async fn a_connection_does_not_copy_the_routes_it_does_not_use() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const ROUTES: usize = 100;
        const CONNECTIONS: usize = 5;
        let clones = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut app = axum::Router::new();
        for route in 0..ROUTES {
            app = app.route(&format!("/{route}"), axum::routing::get(|| async { "ok" }));
        }
        let counted = Arc::clone(&clones);
        let app = app.layer(tower::layer::layer_fn(move |service| {
            CloneCounter(service, Arc::clone(&counted))
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown, shutdown_rx) = watch::channel(None);
        let server = spawn_http_server(listener, app, shutdown_rx);
        let get = || async {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            stream
                .write_all(b"GET /7 HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        };
        get().await;
        let before = clones.load(std::sync::atomic::Ordering::Relaxed);
        for _ in 0..CONNECTIONS {
            get().await;
        }
        let copied = clones.load(std::sync::atomic::Ordering::Relaxed) - before;
        assert!(
            copied < ROUTES,
            "{CONNECTIONS} connections cloned {copied} routes"
        );
        shutdown.send(Some("test")).unwrap();
        server.await.unwrap().unwrap();
    }

    #[test]
    fn a_store_batch_answers_each_write_with_its_own_result() {
        let store = std::sync::Mutex::new(tarit_store::Store::open(":memory:").unwrap());
        let now = tarit_types::Timestamp::now();
        let vm = |vcpus: u8, id: Uuid| tarit_types::VmRecord {
            id,
            host_id: "host-a".into(),
            owner_key: Some("tenant-a".into()),
            api_key_id: None,
            status: tarit_types::VmStatus::Running,
            revision: 1,
            startup_path: None,
            memory_mib: 256,
            vcpus,
            kernel_path: "/kernel".into(),
            rootfs_path: None,
            rootfs_read_only: false,
            cmdline: "quiet".into(),
            runtime_layout: None,
            socket_path: None,
            pid: None,
            created_at: now,
            updated_at: now,
        };
        let audit = tarit_types::AuditEvent {
            id: Uuid::new_v4(),
            api_key_id: "key".into(),
            owner_key: "tenant-a".into(),
            host_id: "host-a".into(),
            vm_id: None,
            action: "create".into(),
            outcome: "ok".into(),
            detail: None,
            created_at: now,
        };
        let (first, last) = (Uuid::new_v4(), Uuid::new_v4());
        // The second write repeats a revision with other contents, which the
        // store refuses. Its neighbours must still be stored and answered.
        let mut answers = Vec::new();
        let mut batch = Vec::new();
        for record in [vm(1, first), vm(2, first), vm(1, last)] {
            let (completion, answer) = tokio::sync::oneshot::channel();
            answers.push(answer);
            batch.push(api::StoreWrite::VmDurable(record, completion));
        }
        batch.insert(1, api::StoreWrite::Audit(audit.clone()));
        write_store_batch(&store, &metrics::Metrics::default(), batch);
        let answers: Vec<bool> = answers
            .iter_mut()
            .map(|answer| answer.try_recv().expect("every write is answered").is_ok())
            .collect();
        assert_eq!(answers, [true, false, true]);
        let store = store.lock().unwrap();
        assert_eq!(store.get_vm(first).unwrap().vcpus, 1);
        assert!(store.get_vm(last).is_ok());
        let audits = store.list_unsent_audit(10).unwrap();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].id, audit.id);
    }

    /// A fresh, healthy worker that heartbeats as v0.2.0 does stops startup;
    /// a stale or unhealthy one, a current one, or this host's own row do not.
    #[test]
    fn startup_refuses_beside_a_live_older_worker() {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        let Some(url) = url else { return };
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let fleet = PostgresFleet::connect(&url).await.unwrap();
            let run = Uuid::new_v4().simple().to_string();
            let host = |name: &str, healthy: bool| {
                let mut host = tarit_fleet::host_record_from_capacity(
                    &format!("{name}-{run}"),
                    Uuid::new_v4(),
                    None,
                    None,
                    0,
                    1,
                    256,
                );
                host.healthy = healthy;
                host
            };
            let ours = host("starting", true);
            let current = host("current", true);
            fleet.upsert_host(&current).await.unwrap();
            fleet.upsert_host_as_v0_2_0(&ours).await.unwrap();
            let unhealthy = host("unhealthy-older", false);
            fleet.upsert_host_as_v0_2_0(&unhealthy).await.unwrap();
            async fn check(fleet: &PostgresFleet, run: &str, ours: &str) -> Option<String> {
                let (now, hosts) = fleet.list_hosts_with_clock().await.unwrap();
                let hosts: Vec<_> = hosts
                    .into_iter()
                    .filter(|host| host.host_id.ends_with(run))
                    .collect();
                live_older_host(&hosts, now, ours).map(|host| host.host_id.clone())
            }
            assert_eq!(check(&fleet, &run, &ours.host_id).await, None);
            let older = host("older", true);
            fleet.upsert_host_as_v0_2_0(&older).await.unwrap();
            assert_eq!(
                check(&fleet, &run, &ours.host_id).await,
                Some(older.host_id.clone())
            );
            // Once its heartbeat is stale it no longer counts.
            let (now, mut hosts) = fleet.list_hosts_with_clock().await.unwrap();
            hosts.retain(|host| host.host_id == older.host_id);
            hosts[0].last_heartbeat = now - time::SignedDuration::seconds(16);
            assert!(live_older_host(&hosts, now, &ours.host_id).is_none());
            // Upgraded, it advertises the routes and stops counting.
            fleet.upsert_host(&older).await.unwrap();
            assert_eq!(check(&fleet, &run, &ours.host_id).await, None);
        });
    }

    #[tokio::test]
    async fn peer_tls_listener_serves_trusted_client_and_rejects_missing_certificate() {
        let pki = peer_tls::tests::test_pki();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (shutdown_tx, shutdown_rx) = watch::channel(None);
        let app = axum::Router::new().route(
            "/probe",
            axum::routing::get(|| async { StatusCode::NO_CONTENT }),
        );
        let server = spawn_peer_server(listener, app, Some(&pki.server), shutdown_rx).unwrap();

        let mut authenticated_builder = reqwest::Client::builder()
            .no_proxy()
            .tls_built_in_root_certs(false)
            .identity(peer_tls::reqwest_identity(&pki.client).unwrap());
        let mut unauthenticated_builder = reqwest::Client::builder()
            .no_proxy()
            .tls_built_in_root_certs(false);
        for root in peer_tls::reqwest_roots(&pki.client).unwrap() {
            authenticated_builder = authenticated_builder.add_root_certificate(root.clone());
            unauthenticated_builder = unauthenticated_builder.add_root_certificate(root);
        }
        let authenticated = authenticated_builder.build().unwrap();
        let unauthenticated = unauthenticated_builder.build().unwrap();
        let url = format!("https://localhost:{port}/probe");

        assert_eq!(
            authenticated.get(&url).send().await.unwrap().status(),
            StatusCode::NO_CONTENT
        );
        assert!(unauthenticated.get(&url).send().await.is_err());

        shutdown_tx.send(Some("test")).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("peer TLS listener drains")
            .unwrap()
            .unwrap();
    }

    #[test]
    fn peer_accept_errors_back_off_only_for_resource_exhaustion() {
        for errno in [libc::ECONNABORTED, libc::ECONNRESET, libc::EINTR] {
            assert_eq!(
                peer_accept_backoff(&std::io::Error::from_raw_os_error(errno)),
                Duration::ZERO
            );
        }
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert_eq!(
                peer_accept_backoff(&std::io::Error::from_raw_os_error(errno)),
                PEER_ACCEPT_ERROR_BACKOFF
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn short_test_root(prefix: &str) -> PathBuf {
        let suffix = Uuid::new_v4().simple().to_string();
        PathBuf::from("target/t").join(format!("{prefix}-{suffix}"))
    }

    fn test_shutdown(tx: watch::Sender<Option<&'static str>>) -> ShutdownCoordinator {
        ShutdownCoordinator::new(tx, Arc::new(VmmSupervisor::new(test_config())))
    }

    #[test]
    fn artifact_gc_uses_persisted_runtime_layout_paths() {
        let now = tarit_types::Timestamp::now();
        let persisted_overlay = PathBuf::from("/old-layout/overlays/vm.cow");
        let persisted_jail = PathBuf::from("/old-layout/jails/vm");
        let vm = tarit_types::VmRecord {
            id: Uuid::new_v4(),
            host_id: "host-a".into(),
            owner_key: None,
            api_key_id: None,
            status: VmStatus::Running,
            revision: 1,
            startup_path: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "kernel".into(),
            rootfs_path: Some("rootfs".into()),
            rootfs_read_only: true,
            cmdline: "console=ttyS0".into(),
            runtime_layout: Some(tarit_types::VmRuntimeLayout {
                overlay_path: Some(persisted_overlay.display().to_string()),
                jail_path: Some(persisted_jail.display().to_string()),
                artifact_paths: vec!["/old-layout/control.sock".into()],
            }),
            socket_path: Some("/old-layout/control.sock".into()),
            pid: Some(42),
            created_at: now,
            updated_at: now,
        };

        let references = artifact_references(std::time::SystemTime::now(), &[vm], &[]);
        assert!(references.runtime_paths.contains(&persisted_overlay));
        assert!(references.runtime_paths.contains(&persisted_jail));
        assert!(references
            .runtime_paths
            .contains(Path::new("/old-layout/control.sock")));
    }

    fn legacy_active_record(
        config: &Config,
        id: Uuid,
        socket_path: PathBuf,
        pid: Option<u32>,
    ) -> tarit_types::VmRecord {
        let now = tarit_types::Timestamp::now();
        tarit_types::VmRecord {
            id,
            host_id: config.host_id.clone(),
            owner_key: Some("tenant-a".into()),
            api_key_id: Some("test-key".into()),
            status: VmStatus::Running,
            revision: 7,
            startup_path: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: config.kernel.display().to_string(),
            rootfs_path: Some(config.rootfs.display().to_string()),
            rootfs_read_only: true,
            cmdline: supervisor::DEFAULT_CMDLINE.into(),
            runtime_layout: None,
            socket_path: Some(socket_path.display().to_string()),
            pid,
            created_at: now,
            updated_at: now,
        }
    }

    fn hibernated_record(config: &Config) -> tarit_types::VmRecord {
        let mut record = legacy_active_record(
            config,
            Uuid::new_v4(),
            config.socket_dir.join("unused.sock"),
            None,
        );
        record.status = VmStatus::Hibernated;
        record.socket_path = None;
        record
    }

    #[test]
    fn stale_hibernation_follows_the_fleet_owner() {
        let config = test_config();
        let local = hibernated_record(&config);
        let mut fleet = local.clone();
        assert_eq!(
            stale_hibernation(&config.host_id, &local, Some(&fleet)),
            None
        );

        fleet.host_id = "survivor".into();
        assert_eq!(
            stale_hibernation(&config.host_id, &local, Some(&fleet)),
            Some(StaleHibernation::Moved {
                host_id: "survivor".into()
            })
        );
        assert_eq!(
            stale_hibernation(&config.host_id, &local, None),
            Some(StaleHibernation::Deleted)
        );

        // A live record is never retired here: its VMM runs on this node.
        let mut running = local.clone();
        running.status = VmStatus::Running;
        assert_eq!(
            stale_hibernation(&config.host_id, &running, Some(&fleet)),
            None
        );
        assert_eq!(stale_hibernation(&config.host_id, &running, None), None);
    }

    #[test]
    fn retiring_a_stale_hibernation_stops_the_record_and_removes_its_wake_binding() {
        let config = test_config();
        let store = Store::open(":memory:").unwrap();
        let mut vm = hibernated_record(&config);
        store.insert_vm(&vm).unwrap();
        let now = tarit_types::Timestamp::now();
        store
            .insert_snapshot(&tarit_store::SnapshotRecord {
                snapshot_id: Uuid::new_v4(),
                path: "/snapshots/unused".into(),
                overlay_path: None,
                host_id: config.host_id.clone(),
                owner_key: Some("tenant-a".into()),
                api_key_id: None,
                vm_id: vm.id,
                ephemeral_owner_vm_id: Some(vm.id),
                memory_mib: None,
                vcpus: None,
                kernel_path: None,
                rootfs_path: None,
                rootfs_read_only: None,
                cmdline: None,
                content_digest: None,
                size_bytes: None,
                allocated_bytes: None,
                created_at: now,
            })
            .unwrap();
        store
            .upsert_hibernation(&tarit_store::HibernationRecord {
                vm_id: vm.id,
                owner_key: "tenant-a".into(),
                snapshot_path: "/snapshots/unused".into(),
                created_at: now,
                updated_at: now,
            })
            .unwrap();
        let revision = vm.revision;

        retire_stale_hibernation(&store, &mut vm, &StaleHibernation::Deleted).unwrap();

        let stored = store.get_vm(vm.id).unwrap();
        assert_eq!(stored.status, VmStatus::Stopped);
        assert_eq!(stored.revision, revision + 1);
        assert!(matches!(
            store.get_hibernation("tenant-a", vm.id),
            Err(tarit_store::StoreError::NotFound)
        ));
        // The snapshot row stays for the physical replica GC.
        assert_eq!(store.list_snapshots().unwrap().len(), 1);
        // Retrying after a crash between the two writes converges.
        vm.status = VmStatus::Hibernated;
        retire_stale_hibernation(&store, &mut vm, &StaleHibernation::Deleted).unwrap();
        assert_eq!(store.get_vm(vm.id).unwrap().status, VmStatus::Stopped);
    }

    #[test]
    fn readoption_loads_tenant_scoped_persisted_volume_attachments() {
        use tarit_types::{
            VmVolumeAttachmentRecord, VolumeAttachmentMode, VolumeCapabilities, VolumeRecord,
            VolumeStatus, VolumeStorageClass,
        };
        let mut config = test_config();
        config.vm_cgroup_parent = Some("/unused/test-cgroups".into());
        config.vm_io_quota.read_bps_max = Some(1048576);
        let store = Store::open(":memory:").unwrap();
        let id = Uuid::new_v4();
        let record = legacy_active_record(&config, id, PathBuf::from("socket"), Some(42));
        let now = tarit_types::Timestamp::now();
        let volume = VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: "tenant-a".into(),
            name: "disk".into(),
            provider: "local_block".into(),
            storage_class: VolumeStorageClass::Block,
            size_bytes: 4194304,
            status: VolumeStatus::Available,
            capabilities: VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: false,
                clones: false,
            },
            host_id: Some(config.host_id.clone()),
            region: None,
            zone: None,
            generation: 1,
            revision: 1,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint: None,
            backing_key: Some(Uuid::new_v4()),
        };
        store.insert_volume(&volume).unwrap();
        store.insert_vm(&record).unwrap();
        let attachment = |backing_key| VmVolumeAttachmentRecord {
            vm_id: id,
            volume_id: volume.id,
            device_index: 0,
            owner_key: "tenant-a".into(),
            mode: VolumeAttachmentMode::ReadOnly,
            volume_generation: 1,
            created_at: now,
            backing_key,
        };
        // A node's own row refuses an attachment naming another incarnation;
        // a fleet worker's copy leaves that to the fleet.
        for other in [None, Some(Uuid::new_v4())] {
            assert!(store.bind_vm_volumes(&[attachment(other)], true).is_err());
        }
        store
            .bind_vm_volumes(&[attachment(volume.backing_key)], true)
            .unwrap();
        let configs = readopt_volume_configs(&config, &store, std::slice::from_ref(&record));
        let recovered = &configs[&id];
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].id, volume.id);
        assert_eq!(recovered[0].backing_key, volume.backing_key);
        assert_eq!(recovered[0].generation, 1);
        assert!(recovered[0].read_only);
        let mut other_tenant = record.clone();
        other_tenant.owner_key = Some("tenant-b".into());
        assert!(readopt_volume_configs(&config, &store, &[other_tenant])[&id].is_empty());
        let mut wrong_host = config.clone();
        wrong_host.host_id = "other-host".into();
        let mut moved = record;
        moved.host_id = wrong_host.host_id.clone();
        // A VM whose attachment cannot be confirmed is still re-adopted, with
        // limits on its rootfs and overlay only.
        assert!(!readopt_volume_configs(&wrong_host, &store, &[moved]).contains_key(&id));
    }

    /// A VM persisted as running whose VMM could not be re-adopted at
    /// startup, holding a read-write disk, beside a second VM of the same
    /// tenant that may take the disk and another tenant's attached disk.
    struct UnadoptableVm {
        root: PathBuf,
        state: AppState,
        vm: tarit_types::VmRecord,
        replacement: tarit_types::VmRecord,
        volume: tarit_types::VolumeRecord,
        other_tenant: (String, Uuid, Uuid),
    }

    fn test_volume(config: &Config, owner_key: &str) -> tarit_types::VolumeRecord {
        let now = tarit_types::Timestamp::now();
        tarit_types::VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: owner_key.into(),
            name: format!("disk-{}", Uuid::new_v4()),
            provider: "local_block".into(),
            storage_class: tarit_types::VolumeStorageClass::Block,
            size_bytes: 4194304,
            status: tarit_types::VolumeStatus::Available,
            capabilities: tarit_types::VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: false,
                clones: false,
            },
            host_id: Some(config.host_id.clone()),
            region: None,
            zone: None,
            generation: 1,
            revision: 1,
            last_error: None,
            created_at: now,
            updated_at: now,
            init_fingerprint: None,
            backing_key: Some(Uuid::new_v4()),
        }
    }

    fn writer(
        vm: &tarit_types::VmRecord,
        volume: &tarit_types::VolumeRecord,
    ) -> tarit_types::VmVolumeAttachmentRecord {
        tarit_types::VmVolumeAttachmentRecord {
            vm_id: vm.id,
            volume_id: volume.id,
            device_index: 0,
            owner_key: volume.owner_key.clone(),
            mode: tarit_types::VolumeAttachmentMode::ReadWrite,
            volume_generation: volume.generation,
            created_at: tarit_types::Timestamp::now(),
            backing_key: volume.backing_key,
        }
    }

    fn unadoptable_vm() -> UnadoptableVm {
        unadoptable_vm_with(|_, _| {})
    }

    /// Jail configuration a PID-namespace launcher runs the VMM under.
    fn pid_namespace_jail(root: &Path) -> config::VmJailConfig {
        config::VmJailConfig {
            base_dir: root.join("jails"),
            uid_base: 20_000,
            gid_base: 30_000,
            id_count: 4,
            profile: config::SUPPORTED_VM_JAIL_PROFILE.into(),
            seccomp: true,
            pid_namespace: true,
            network_namespace: true,
        }
    }

    fn unadoptable_vm_with(configure: impl FnOnce(&mut Config, &Path)) -> UnadoptableVm {
        // Under the working directory, whose ancestors a jail base accepts.
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/dead-vm-{}", Uuid::new_v4().simple()));
        let mut config = test_config();
        config.host_id = format!("startup-host-{}", Uuid::new_v4());
        config.socket_dir = root.join("sockets");
        // Recovery on Linux resolves the configured VMM binary and scans
        // /proc for its processes; a real file that runs no VMM for this id
        // leaves nothing to contain, as for a dead VM's leftovers.
        config.vmm_bin = std::env::current_exe().unwrap();
        configure(&mut config, &root);
        let mut state = test_state();
        state.supervisor = Arc::new(VmmSupervisor::new(config.clone()));
        state.config = config.clone();
        let owner = format!("tenant-{}", Uuid::new_v4());
        let id = Uuid::new_v4();
        // No PID: re-adoption cannot pin a process and fences the record.
        let mut vm = legacy_active_record(&config, id, config.socket_dir.join("vm.sock"), None);
        vm.owner_key = Some(owner.clone());
        vm.runtime_layout = Some(state.supervisor.runtime_layout_for_config(
            id,
            &supervisor::VmSpawnConfig {
                boot_memory_mib: None,
                target_memory_mib: None,
                memory_mib: vm.memory_mib,
                vcpus: vm.vcpus,
                kernel_path: PathBuf::from(&vm.kernel_path),
                rootfs_path: vm.rootfs_path.as_ref().map(PathBuf::from),
                cmdline: vm.cmdline.clone(),
                read_only: vm.rootfs_read_only,
                egress_declared: Vec::new(),
                egress_allowlist: Vec::new(),
                egress_allow_existing: false,
                data_volumes: Vec::new(),
            },
        ));
        let mut replacement = vm.clone();
        replacement.id = Uuid::new_v4();
        replacement.runtime_layout = None;
        let volume = test_volume(&config, &owner);
        let other_owner = format!("tenant-{}", Uuid::new_v4());
        let mut other_vm = replacement.clone();
        other_vm.id = Uuid::new_v4();
        other_vm.owner_key = Some(other_owner.clone());
        let other_volume = test_volume(&config, &other_owner);
        {
            let store = state.store.lock().unwrap();
            for record in [&vm, &replacement, &other_vm] {
                store.insert_vm(record).unwrap();
            }
            store.insert_volume(&volume).unwrap();
            store.insert_volume(&other_volume).unwrap();
            store
                .bind_vm_volumes(&[writer(&vm, &volume)], true)
                .unwrap();
            store
                .bind_vm_volumes(&[writer(&other_vm, &other_volume)], true)
                .unwrap();
        }
        UnadoptableVm {
            root,
            state,
            vm,
            replacement,
            volume,
            other_tenant: (other_owner, other_vm.id, other_volume.id),
        }
    }

    impl UnadoptableVm {
        fn attachments(&self) -> u64 {
            self.state
                .store
                .lock()
                .unwrap()
                .volume_attachment_count(&self.volume.owner_key, self.volume.id)
                .unwrap()
        }

        fn other_tenant_attached(&self) -> bool {
            let (owner, vm_id, volume_id) = &self.other_tenant;
            let attached = self
                .state
                .store
                .lock()
                .unwrap()
                .list_vm_volume_attachments(owner, *vm_id)
                .unwrap();
            attached.len() == 1 && attached[0].volume_id == *volume_id
        }

        /// The startup sequence: re-adopt, then fence what failed.
        async fn restart(
            &self,
            hibernations: &[tarit_store::HibernationRecord],
        ) -> (tarit_types::VmRecord, Vec<(String, Uuid)>) {
            let mut records = vec![self.state.store.lock().unwrap().get_vm(self.vm.id).unwrap()];
            let failures = self
                .state
                .supervisor
                .readopt_running_vms(&mut records, &HashMap::new())
                .await
                .unwrap();
            let released = fence_unadoptable_vms(
                &self.state.store.lock().unwrap(),
                &self.state.supervisor,
                &mut records,
                hibernations,
                &failures,
                &Default::default(),
            )
            .unwrap();
            (records.remove(0), released)
        }
    }

    impl Drop for UnadoptableVm {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// Runs startup steps outside any ambient runtime: the test state's peer
    /// client owns a blocking runtime that must not drop inside one.
    fn on_runtime<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn startup_releases_disks_on_a_death_recorded_for_this_runtime() {
        let fixture = unadoptable_vm();
        on_runtime(async {
            let id = fixture.vm.id;
            // The daemon before this one confirmed this runtime's exit and
            // recorded it, then crashed before persisting the failed record.
            fixture.state.supervisor.record_runtime_stopped(id).unwrap();

            let (failed, released) = fixture.restart(&[]).await;

            assert_eq!(failed.status, VmStatus::Error);
            assert_eq!(failed.revision, fixture.vm.revision + 2);
            let stored = fixture.state.store.lock().unwrap().get_vm(id).unwrap();
            assert_eq!(
                (stored.status, stored.revision),
                (VmStatus::Error, failed.revision)
            );
            assert_eq!(released, vec![(fixture.volume.owner_key.clone(), id)]);
            assert_eq!(fixture.attachments(), 0, "the dead VM still holds its disk");
            assert!(fixture.other_tenant_attached());
            assert_eq!(
                fixture.state.supervisor.runtime_stopped_at(id).unwrap(),
                None
            );
            // Another VM of the same tenant may take the disk read-write.
            fixture
                .state
                .store
                .lock()
                .unwrap()
                .bind_vm_volumes(&[writer(&fixture.replacement, &fixture.volume)], true)
                .unwrap();

            // A second restart finds nothing to release.
            let (again, released) = fixture.restart(&[]).await;
            assert_eq!(again.status, VmStatus::Error);
            assert!(released.is_empty());
            assert_eq!(fixture.attachments(), 1);

            // DELETE of the failed VM succeeds and leaves the new attachment.
            fixture
                .state
                .vm_cache
                .write()
                .unwrap()
                .insert(id, again.clone());
            ops::stop_local(&fixture.state, id).await.unwrap();
            assert_eq!(
                fixture
                    .state
                    .store
                    .lock()
                    .unwrap()
                    .get_vm(id)
                    .unwrap()
                    .status,
                VmStatus::Stopped
            );
            let attached = fixture
                .state
                .store
                .lock()
                .unwrap()
                .list_vm_volume_attachments(&fixture.volume.owner_key, fixture.replacement.id)
                .unwrap();
            assert_eq!(attached.len(), 1);
            assert!(fixture.other_tenant_attached());
        });
    }

    #[test]
    fn startup_keeps_disks_without_a_death_recorded_for_this_runtime() {
        let fixture = unadoptable_vm();

        let (failed, released) = on_runtime(fixture.restart(&[]));

        assert_eq!(failed.status, VmStatus::Error);
        assert!(released.is_empty());
        assert_eq!(fixture.attachments(), 1);
        assert!(fixture.other_tenant_attached());
    }

    #[test]
    fn startup_keeps_disks_while_a_pid_namespace_vmm_child_may_live() {
        // The recorded death is the launcher's; with no exact cgroup nothing
        // shows its VMM child has closed the disks.
        let fixture = unadoptable_vm_with(|config, root| {
            config.vm_jail = Some(pid_namespace_jail(root));
        });
        let id = fixture.vm.id;
        fixture.state.supervisor.record_runtime_stopped(id).unwrap();

        let (failed, released) = on_runtime(fixture.restart(&[]));

        assert_eq!(failed.status, VmStatus::Error);
        assert!(released.is_empty());
        assert_eq!(fixture.attachments(), 1);
    }

    #[test]
    fn startup_releases_disks_of_a_pid_namespace_vm_once_its_cgroup_is_gone() {
        let fixture = unadoptable_vm_with(|config, root| {
            config.vm_jail = Some(pid_namespace_jail(root));
            config.vm_cgroup_parent = Some(root.join("cgroups").display().to_string());
        });
        let id = fixture.vm.id;
        let cgroup = fixture.root.join("cgroups").join(format!("tarit-{id}"));
        // Containment removes the empty exact cgroup, which only exits allow.
        std::fs::create_dir_all(&cgroup).unwrap();
        fixture.state.supervisor.record_runtime_stopped(id).unwrap();

        let (failed, released) = on_runtime(fixture.restart(&[]));

        assert!(!cgroup.exists());
        assert_eq!(failed.status, VmStatus::Error);
        assert_eq!(released, vec![(fixture.volume.owner_key.clone(), id)]);
        assert_eq!(fixture.attachments(), 0);
    }

    #[test]
    fn startup_keeps_the_disks_of_a_recovered_hibernation() {
        let fixture = unadoptable_vm();
        let id = fixture.vm.id;
        fixture.state.supervisor.record_runtime_stopped(id).unwrap();
        let now = tarit_types::Timestamp::now();
        let hibernation = tarit_store::HibernationRecord {
            vm_id: id,
            owner_key: fixture.volume.owner_key.clone(),
            snapshot_path: "/snapshots/unused".into(),
            created_at: now,
            updated_at: now,
        };

        let (recovered, released) = on_runtime(fixture.restart(&[hibernation]));

        assert_eq!(recovered.status, VmStatus::Hibernated);
        assert!(released.is_empty());
        assert_eq!(fixture.attachments(), 1, "a wake reads these attachments");
    }

    #[test]
    fn startup_keeps_the_disks_of_a_vm_that_was_not_fenced() {
        // A re-adopted VM is not among the failures. Re-adoption itself needs
        // a live Linux VMM; this checks the release follows failures only.
        let fixture = unadoptable_vm();
        let id = fixture.vm.id;
        fixture.state.supervisor.record_runtime_stopped(id).unwrap();
        let mut records = vec![fixture.vm.clone()];

        let released = fence_unadoptable_vms(
            &fixture.state.store.lock().unwrap(),
            &fixture.state.supervisor,
            &mut records,
            &[],
            &[],
            &Default::default(),
        )
        .unwrap();

        assert!(released.is_empty());
        assert_eq!(records[0], fixture.vm);
        assert_eq!(fixture.attachments(), 1);
    }

    #[test]
    fn startup_releases_fleet_disks_only_for_this_hosts_dead_vm() {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        let Some(url) = url else {
            return;
        };
        let _guard = crate::api::tests::API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let fixture = unadoptable_vm();
        on_runtime(async {
            let fleet = PostgresFleet::connect(&url).await.unwrap();
            let owner = fixture.volume.owner_key.clone();
            let id = fixture.vm.id;
            let (other_owner, other_vm_id, other_volume_id) = fixture.other_tenant.clone();
            let mut other_vm = fixture.replacement.clone();
            other_vm.id = other_vm_id;
            other_vm.owner_key = Some(other_owner.clone());
            let mut other_volume = test_volume(&fixture.state.config, &other_owner);
            other_volume.id = other_volume_id;
            fleet.insert_volume(&fixture.volume).await.unwrap();
            fleet.insert_volume(&other_volume).await.unwrap();
            for record in [&fixture.vm, &fixture.replacement, &other_vm] {
                fleet.upsert_vm(record).await.unwrap();
            }
            fleet
                .bind_vm_volumes(&[writer(&fixture.vm, &fixture.volume)])
                .await
                .unwrap();
            fleet
                .bind_vm_volumes(&[writer(&other_vm, &other_volume)])
                .await
                .unwrap();
            fixture.state.supervisor.record_runtime_stopped(id).unwrap();

            let (failed, released) = fixture.restart(&[]).await;
            // Startup publishes the fenced record, then releases its disks.
            fleet.upsert_vm(&failed).await.unwrap();
            for (_, vm_id) in &released {
                assert_eq!(*vm_id, id);
                release_dead_vm_fleet_volumes(&fleet, &failed).await;
            }

            assert_eq!(fleet.get_vm(id).await.unwrap().status, VmStatus::Error);
            assert_eq!(
                fleet
                    .volume_attachment_count(&owner, fixture.volume.id)
                    .await
                    .unwrap(),
                0,
                "the fleet store still holds the dead VM's disk"
            );
            assert_eq!(fixture.attachments(), 0);
            let other = fleet
                .list_vm_volume_attachments(&other_owner, other_vm_id)
                .await
                .unwrap();
            assert_eq!(other.len(), 1);
            fleet
                .bind_vm_volumes(&[writer(&fixture.replacement, &fixture.volume)])
                .await
                .unwrap_or_else(|error| panic!("replacement attach: {error}"));
            // Idempotent: a repeat finds nothing and leaves the new owner.
            release_dead_vm_fleet_volumes(&fleet, &failed).await;
            assert_eq!(
                fleet
                    .list_vm_volume_attachments(&owner, fixture.replacement.id)
                    .await
                    .unwrap()
                    .len(),
                1
            );

            // A row this host no longer holds keeps its attachments.
            let mut moved = other_vm.clone();
            moved.host_id = format!("other-host-{}", Uuid::new_v4());
            moved.id = Uuid::new_v4();
            let moved_volume = test_volume(&fixture.state.config, &other_owner);
            fleet.insert_volume(&moved_volume).await.unwrap();
            fleet.upsert_vm(&moved).await.unwrap();
            fleet
                .bind_vm_volumes(&[writer(&moved, &moved_volume)])
                .await
                .unwrap();
            // That host failed it too: only the host differs from this copy.
            moved.status = VmStatus::Error;
            moved.revision += 2;
            fleet.upsert_vm(&moved).await.unwrap();
            let mut local_copy = moved.clone();
            local_copy.host_id = fixture.state.config.host_id.clone();
            release_dead_vm_fleet_volumes(&fleet, &local_copy).await;
            // Nor does a copy of an earlier incarnation of that id.
            let mut earlier = moved.clone();
            earlier.created_at =
                tarit_types::Timestamp::from_timestamp(moved.created_at.unix_timestamp() - 3600, 0)
                    .unwrap();
            release_dead_vm_fleet_volumes(&fleet, &earlier).await;
            assert_eq!(
                fleet
                    .volume_attachment_count(&other_owner, moved_volume.id)
                    .await
                    .unwrap(),
                1
            );

            // DELETE of the failed VM withdraws its row.
            fleet.delete_vm(&failed).await.unwrap();
            assert!(matches!(
                fleet.get_vm(id).await,
                Err(tarit_fleet::FleetError::NotFound)
            ));
            for record in [&fixture.replacement, &other_vm, &moved] {
                fleet.delete_vm(record).await.unwrap();
            }
            for volume in [&fixture.volume, &other_volume, &moved_volume] {
                // Writable attachments advance the disk's revision.
                let current = fleet
                    .get_volume(&volume.owner_key, volume.id)
                    .await
                    .unwrap();
                let deleting = fleet
                    .begin_volume_delete(
                        &volume.owner_key,
                        volume.id,
                        tarit_types::VolumeStatus::Available,
                        current.revision,
                        current.backing_key,
                        tarit_types::Timestamp::now(),
                    )
                    .await
                    .unwrap();
                fleet
                    .delete_volume_metadata(
                        &volume.owner_key,
                        volume.id,
                        deleting.revision,
                        deleting.backing_key,
                    )
                    .await
                    .unwrap();
            }
        });
    }

    #[test]
    fn ambiguous_legacy_runtime_layout_requires_drain() {
        let config = test_config();
        let id = Uuid::new_v4();
        let mut records = vec![legacy_active_record(
            &config,
            id,
            config.socket_dir.join("not-the-vm-id.sock"),
            None,
        )];
        let store = Store::open(":memory:").unwrap();
        store.insert_vm(&records[0]).unwrap();

        let error = backfill_legacy_runtime_layouts(&config, &store, &mut records)
            .expect_err("ambiguous legacy layout must block startup");
        let error = format!("{error:#}");
        assert!(error.contains("drain required before upgrade"));
        assert!(error.contains("legacy UUID-scoped socket"));
        assert_eq!(store.get_vm(id).unwrap().runtime_layout, None);
    }

    #[test]
    fn identity_less_legacy_creating_is_fenced_before_layout_backfill() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/legacy-creating-upgrade-{}", Uuid::new_v4()));
        let mut config = test_config();
        config.vmm_bin = std::env::current_exe().unwrap();
        config.socket_dir = root.join("sockets");
        config.db_path = root.join("fleet.db");
        config.net_state_path = root.join("net-state.json");
        config.images_dir = root.join("images");
        let supervisor = VmmSupervisor::new(config.clone());
        let id = Uuid::new_v4();
        let socket_path = config.socket_dir.join(format!("{id}.sock"));
        let overlay_path = config.socket_dir.join("overlays").join(format!("{id}.cow"));
        std::fs::write(&socket_path, b"stale socket artifact").unwrap();
        std::fs::write(&overlay_path, b"stale overlay artifact").unwrap();
        let mut record = legacy_active_record(&config, id, socket_path.clone(), None);
        record.status = VmStatus::Creating;
        record.socket_path = None;
        let store = Store::open(":memory:").unwrap();
        store.insert_vm(&record).unwrap();
        let mut records = vec![record];

        reconcile_legacy_creating_records(&config, &store, &supervisor, &mut records).unwrap();
        backfill_legacy_runtime_layouts(&config, &store, &mut records).unwrap();

        let durable = store.get_vm(id).unwrap();
        assert_eq!(durable.status, VmStatus::Error);
        assert_eq!(durable.revision, 9);
        assert_eq!(durable.runtime_layout, None);
        assert!(!socket_path.exists());
        assert!(!overlay_path.exists());
        drop(supervisor);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn network_recovery_reads_the_policy_the_api_returns_for_each_live_vm() {
        let config = test_config();
        let store = Store::open(":memory:").unwrap();
        let rules = vec!["1.1.1.1:443/tcp".to_string()];
        let mut vms = Vec::new();
        for (owner, policy) in [
            (Some("tenant-a"), true),
            (Some("tenant-a"), false),
            (None, false),
            (Some("tenant-a"), true),
        ] {
            let id = Uuid::new_v4();
            let mut vm = legacy_active_record(&config, id, format!("/tmp/{id}.sock").into(), None);
            vm.owner_key = owner.map(Into::into);
            store.insert_vm(&vm).unwrap();
            if policy {
                store
                    .update_egress_policy(
                        "tenant-a",
                        id,
                        1,
                        &rules,
                        true,
                        tarit_types::Timestamp::now(),
                    )
                    .unwrap();
            }
            vms.push(vm);
        }
        let live = vms[..3].iter().map(|vm| vm.id).collect::<Vec<_>>();
        let committed = committed_egress(&store, &vms, &live);
        // Not the VMs without a stored policy, nor the one that is not live.
        assert_eq!(committed.keys().collect::<Vec<_>>(), [&vms[0].id]);
        assert_eq!(committed[&vms[0].id].allowlist, rules);
        assert!(committed[&vms[0].id].allow_existing);
    }

    #[test]
    fn identity_less_legacy_creating_is_excluded_from_live_recovery() {
        let config = test_config();
        let id = Uuid::new_v4();
        let mut record = legacy_active_record(
            &config,
            id,
            config.socket_dir.join(format!("{id}.sock")),
            None,
        );
        record.status = VmStatus::Creating;
        record.socket_path = None;

        assert!(is_identityless_legacy_creating(&config, &record));
        record.host_id = "other-host".into();
        assert!(!is_identityless_legacy_creating(&config, &record));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn identity_less_legacy_creating_terminates_discovered_owned_runtime() {
        let root = short_test_root("lcr");
        let mut config = test_config();
        config.vmm_bin = PathBuf::from("sh");
        config.socket_dir = root.join("sockets");
        config.db_path = root.join("fleet.db");
        config.net_state_path = root.join("net-state.json");
        config.images_dir = root.join("images");
        let supervisor = VmmSupervisor::new(config.clone());
        let id = Uuid::new_v4();
        let socket_path = config.socket_dir.join(format!("{id}.sock"));
        let listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("read _line")
            .arg("tarit-vmm")
            .arg("serve")
            .arg("--socket")
            .arg(&socket_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut published = false;
        for _ in 0..200 {
            published =
                std::fs::read(format!("/proc/{}/cmdline", child.id())).is_ok_and(|cmdline| {
                    cmdline
                        .windows(socket_path.as_os_str().as_bytes().len())
                        .any(|window| window == socket_path.as_os_str().as_bytes())
                });
            if published {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(published, "legacy VMM stand-in did not publish its argv");
        let mut record = legacy_active_record(&config, id, socket_path.clone(), None);
        record.status = VmStatus::Creating;
        record.socket_path = None;
        let store = Store::open(":memory:").unwrap();
        store.insert_vm(&record).unwrap();
        let mut records = vec![record];

        reconcile_legacy_creating_records(&config, &store, &supervisor, &mut records).unwrap();

        child.wait().unwrap();
        assert_eq!(store.get_vm(id).unwrap().status, VmStatus::Error);
        assert!(!socket_path.exists());
        drop(listener);
        drop(supervisor);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn legacy_active_runtime_is_persisted_before_adoption() {
        let root = short_test_root("lla");
        let mut config = test_config();
        config.vmm_bin = PathBuf::from("sh");
        config.socket_dir = root.join("sockets");
        config.db_path = root.join("fleet.db");
        config.net_state_path = root.join("net-state.json");
        config.images_dir = root.join("images");
        config.kernel = root.join("kernel");
        config.rootfs = root.join("rootfs");
        std::fs::create_dir_all(config.socket_dir.join("overlays")).unwrap();

        let id = Uuid::new_v4();
        let socket_path = config.socket_dir.join(format!("{id}.sock"));
        let overlay_path = config.socket_dir.join("overlays").join(format!("{id}.cow"));
        std::fs::write(&overlay_path, b"legacy overlay").unwrap();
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
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("read _line")
            .arg("tarit-vmm")
            .arg("serve")
            .arg("--socket")
            .arg(&socket_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut published = false;
        for _ in 0..200 {
            published =
                std::fs::read(format!("/proc/{}/cmdline", child.id())).is_ok_and(|cmdline| {
                    cmdline
                        .windows(socket_path.as_os_str().as_bytes().len())
                        .any(|window| window == socket_path.as_os_str().as_bytes())
                });
            if published {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(published, "legacy VMM stand-in did not publish its argv");

        let store = Store::open(":memory:").unwrap();
        let mut records = vec![legacy_active_record(
            &config,
            id,
            socket_path.clone(),
            Some(child.id()),
        )];
        store.insert_vm(&records[0]).unwrap();
        backfill_legacy_runtime_layouts(&config, &store, &mut records).unwrap();

        let durable = store.get_vm(id).unwrap();
        assert_eq!(durable.revision, 8);
        assert_eq!(
            durable.runtime_layout,
            Some(tarit_types::VmRuntimeLayout {
                overlay_path: Some(overlay_path.display().to_string()),
                jail_path: None,
                artifact_paths: vec![
                    socket_path.display().to_string(),
                    overlay_path.display().to_string(),
                ],
            })
        );

        let supervisor = Arc::new(VmmSupervisor::new(config));
        let warnings = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(supervisor.readopt_running_vms(&mut records, &HashMap::new()))
            .unwrap();
        server.join().unwrap();
        assert!(warnings.is_empty());
        assert_eq!(records[0].status, VmStatus::Paused);
        assert_eq!(records[0].revision, 10);
        supervisor.stop_vm(id).unwrap();
        child.wait().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn share_bind_failure_releases_the_unserved_control_listener() {
        let occupied_share_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let share_addr = occupied_share_listener.local_addr().unwrap();
        let reserved_control_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control_addr = reserved_control_listener.local_addr().unwrap();
        drop(reserved_control_listener);

        let error = bind_http_listeners(control_addr, Some(share_addr))
            .await
            .unwrap_err();

        assert!(error
            .to_string()
            .contains(&format!("bind share {share_addr}")));
        assert!(
            TcpListener::bind(control_addr).await.is_ok(),
            "a failed share bind must release the not-yet-served control listener"
        );
    }

    #[tokio::test]
    async fn share_bind_failure_has_no_worker_or_sweep_side_effects() {
        let occupied_share_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let share_addr = occupied_share_listener.local_addr().unwrap();
        let reserved_control_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control_addr = reserved_control_listener.local_addr().unwrap();
        drop(reserved_control_listener);

        let root = PathBuf::from(format!("target/taritd-bind-failure-{}", Uuid::new_v4()));
        let mut config = test_config();
        config.listen = control_addr;
        config.share_listen = Some(share_addr);
        config.ssh_gateway_enabled = true;
        config.socket_dir = root.join("sockets");
        config.images_dir = root.join("images");
        config.db_path = root.join("fleet.db");
        config.net_state_path = root.join("net-state.json");
        config.ssh_gateway_host_key_path = root.join("ssh-host");

        let error = run_server(
            config,
            net::HeldTaps::default(),
            PtyConnectionLimits::default(),
            AgentLimits::default(),
        )
        .await
        .unwrap_err();

        assert!(error
            .to_string()
            .contains(&format!("bind share {share_addr}")));
        assert!(
            TcpListener::bind(control_addr).await.is_ok(),
            "control listener must be released when share binding fails"
        );
        assert!(
            !root.exists(),
            "binding failure must precede store, worker, SSH-key, and sweep side effects"
        );
    }

    #[tokio::test]
    async fn ssh_bind_failure_releases_the_http_listeners() {
        let occupied_ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_addr = occupied_ssh_listener.local_addr().unwrap();
        let reserved_control_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control_addr = reserved_control_listener.local_addr().unwrap();
        let reserved_share_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let share_addr = reserved_share_listener.local_addr().unwrap();
        drop((reserved_control_listener, reserved_share_listener));

        let mut config = test_config();
        config.listen = control_addr;
        config.share_listen = Some(share_addr);
        config.ssh_gateway_enabled = true;
        config.ssh_gateway_addr = ssh_addr;

        let error = match bind_server_listeners(&config).await {
            Ok(_) => panic!("SSH bind should fail"),
            Err(error) => error,
        };

        assert!(error
            .to_string()
            .contains(&format!("bind SSH gateway {ssh_addr}")));
        assert!(TcpListener::bind(control_addr).await.is_ok());
        assert!(TcpListener::bind(share_addr).await.is_ok());
    }

    #[test]
    fn server_routers_keep_control_peer_and_share_routes_separate() {
        let (control, peer, share) = server_routers(test_state());
        let share_host = "calm-red-fox.shares.example.com";
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let control_test = control.clone();
        let peer_test = peer.clone();
        let share_test = share.clone();

        runtime.block_on(async move {
            let control_response = control_test
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/")
                        .header(HOST, share_host)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            // A share-style request pointed at the control listener hits the
            // control router's not-found fallback, not a share handler.
            assert_eq!(control_response.status(), StatusCode::NOT_FOUND);

            let public_internal_response = control_test
                .oneshot(
                    Request::builder()
                        .uri("/internal/v1/vms")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(public_internal_response.status(), StatusCode::NOT_FOUND);

            let peer_public_response = peer_test
                .oneshot(
                    Request::builder()
                        .uri("/health")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            // Peer authentication is applied before routing, so an unsigned
            // public-looking request is rejected without revealing whether a
            // path exists on the internal listener.
            assert_eq!(peer_public_response.status(), StatusCode::UNAUTHORIZED);

            let share_response = share_test
                .oneshot(
                    Request::builder()
                        .uri("/health")
                        .header(HOST, share_host)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(share_response.status(), StatusCode::NOT_FOUND);
        });
        drop(control);
        drop(peer);
        drop(share);
        drop(runtime);
    }

    type Events = Arc<Mutex<Vec<&'static str>>>;

    fn event(events: &Events, value: &'static str) {
        events.lock().unwrap().push(value);
    }

    async fn shutdown_server(
        shutdown_rx: watch::Receiver<Option<&'static str>>,
        events: Events,
        name: &'static str,
    ) -> anyhow::Result<()> {
        wait_for_shutdown(shutdown_rx).await;
        event(&events, name);
        Ok(())
    }

    #[test]
    fn shutdown_without_reaping_waits_for_owned_work() {
        let mut state = test_state();
        state.config.reap_on_shutdown = false;
        let task = state
            .supervisor
            .begin_owned_task(Uuid::new_v4(), supervisor::SpawnPurpose::Live)
            .unwrap();
        state.supervisor.begin_shutdown();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let mut sweep = Box::pin(shutdown_sweep(&state, "test"));
                let pending = futures_util::poll!(&mut sweep).is_pending();
                state.supervisor.finish_owned_task(
                    &task,
                    Err(tarit_types::OrchError::Internal("restore failed".into())),
                );
                assert!(pending, "shutdown returned while the worker was registered");
                assert!(sweep
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("restore failed"));
                assert!(!task.is_cancelled());
            });
    }

    #[test]
    fn shutdown_without_reaping_finishes_a_pending_running_publication() {
        let mut state = test_state();
        state.config.reap_on_shutdown = false;
        let id = Uuid::new_v4();
        let mut record =
            legacy_active_record(&state.config, id, PathBuf::from("/nonexistent"), None);
        record.status = VmStatus::Hibernated;
        state.store.lock().unwrap().insert_vm(&record).unwrap();
        state.vm_cache.write().unwrap().insert(id, record.clone());
        record.status = VmStatus::Running;
        record.revision += 1;
        state.lifecycle.lock().unwrap().insert(
            id,
            api::LifecycleState::Publishing {
                record,
                phase: api::PublicationPhase::FleetUpdated,
            },
        );
        state.supervisor.begin_shutdown();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(shutdown_sweep(&state, "test"))
            .unwrap();
        let durable = state.store.lock().unwrap().get_vm(id).unwrap();
        assert_eq!(durable.status, VmStatus::Running);
        assert!(matches!(
            state.lifecycle.lock().unwrap().get(&id),
            Some(api::LifecycleState::Running { .. })
        ));
    }

    #[tokio::test]
    async fn normal_shutdown_closes_vm_admission_before_draining_servers() {
        let (shutdown_tx, shutdown_rx) = watch::channel(None::<&'static str>);
        let supervisor = Arc::new(VmmSupervisor::new(test_config()));
        let shutdown = ShutdownCoordinator::new(shutdown_tx.clone(), Arc::clone(&supervisor));
        let drain_supervisor = Arc::clone(&supervisor);
        let control_rx = shutdown_rx.clone();
        let control = tokio::spawn(async move {
            wait_for_shutdown(control_rx).await;
            assert!(
                drain_supervisor.admission_is_closed(),
                "normal shutdown must close admission before server drain"
            );
            Ok(())
        });
        let share = tokio::spawn(async move {
            wait_for_shutdown(shutdown_rx).await;
            Ok(())
        });

        shutdown_tx.send(Some("test")).unwrap();
        let outcome = supervise_servers(
            control,
            None,
            Some(share),
            None,
            shutdown,
            shutdown_tx.subscribe(),
            Duration::from_secs(1),
        )
        .await;

        assert!(outcome.error.is_none());
    }

    #[tokio::test]
    async fn fatal_server_exit_closes_vm_admission_before_sibling_drain() {
        let (shutdown_tx, shutdown_rx) = watch::channel(None::<&'static str>);
        let supervisor = Arc::new(VmmSupervisor::new(test_config()));
        let shutdown = ShutdownCoordinator::new(shutdown_tx.clone(), Arc::clone(&supervisor));
        let drain_supervisor = Arc::clone(&supervisor);
        let control = tokio::spawn(async { Err(anyhow::anyhow!("control failed")) });
        let share = tokio::spawn(async move {
            wait_for_shutdown(shutdown_rx).await;
            assert!(
                drain_supervisor.admission_is_closed(),
                "fatal server exit must close admission before sibling drain"
            );
            Ok(())
        });

        let outcome = supervise_servers(
            control,
            None,
            Some(share),
            None,
            shutdown,
            shutdown_tx.subscribe(),
            Duration::from_secs(1),
        )
        .await;

        assert!(outcome.error.is_some());
    }

    async fn finish_for_test(outcome: LifecycleOutcome, events: Events) -> anyhow::Result<()> {
        let stopped = Arc::clone(&events);
        let swept = Arc::clone(&events);
        finalize_lifecycle(
            outcome,
            || async {},
            move || async move {
                event(&stopped, "workers");
            },
            move |_| async move {
                event(&swept, "sweep");
                Ok(())
            },
        )
        .await
    }

    #[tokio::test]
    async fn unexpected_control_exit_drains_share_then_sweeps() {
        let (shutdown_tx, shutdown_rx) = watch::channel(None::<&'static str>);
        let events = Arc::new(Mutex::new(Vec::new()));
        let control = tokio::spawn(async { Err(anyhow::anyhow!("control failed")) });
        let share = tokio::spawn(shutdown_server(
            shutdown_rx.clone(),
            Arc::clone(&events),
            "share",
        ));

        let outcome = supervise_servers(
            control,
            None,
            Some(share),
            None,
            test_shutdown(shutdown_tx),
            shutdown_rx,
            Duration::from_secs(1),
        )
        .await;

        assert!(outcome
            .error
            .as_ref()
            .unwrap()
            .to_string()
            .contains("control server exited unexpectedly"));
        let error = finish_for_test(outcome, Arc::clone(&events))
            .await
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("control server exited unexpectedly"));
        assert_eq!(*events.lock().unwrap(), ["share", "workers", "sweep"]);
    }

    #[tokio::test]
    async fn unexpected_share_exit_drains_control_then_sweeps() {
        let (shutdown_tx, shutdown_rx) = watch::channel(None::<&'static str>);
        let events = Arc::new(Mutex::new(Vec::new()));
        let control = tokio::spawn(shutdown_server(
            shutdown_rx.clone(),
            Arc::clone(&events),
            "control",
        ));
        let share = tokio::spawn(async { Err(anyhow::anyhow!("share failed")) });

        let outcome = supervise_servers(
            control,
            None,
            Some(share),
            None,
            test_shutdown(shutdown_tx),
            shutdown_rx,
            Duration::from_secs(1),
        )
        .await;

        assert!(outcome
            .error
            .as_ref()
            .unwrap()
            .to_string()
            .contains("share server exited unexpectedly"));
        finish_for_test(outcome, Arc::clone(&events))
            .await
            .unwrap_err();
        assert_eq!(*events.lock().unwrap(), ["control", "workers", "sweep"]);
    }

    #[tokio::test]
    async fn drain_failure_still_awaits_sibling_and_runs_sweep() {
        let (shutdown_tx, shutdown_rx) = watch::channel(Some("test"));
        let events = Arc::new(Mutex::new(Vec::new()));
        let control = tokio::spawn(async { Err(anyhow::anyhow!("control drain failure")) });
        let share = tokio::spawn(shutdown_server(
            shutdown_rx.clone(),
            Arc::clone(&events),
            "share",
        ));

        let outcome = supervise_servers(
            control,
            None,
            Some(share),
            None,
            test_shutdown(shutdown_tx),
            shutdown_rx,
            Duration::from_secs(1),
        )
        .await;

        let error = finish_for_test(outcome, Arc::clone(&events))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("control drain failure"));
        assert_eq!(*events.lock().unwrap(), ["share", "workers", "sweep"]);
    }

    #[tokio::test]
    async fn first_server_error_is_preserved_after_other_drains() {
        let (shutdown_tx, shutdown_rx) = watch::channel(Some("test"));
        let events = Arc::new(Mutex::new(Vec::new()));
        let control = tokio::spawn(async { Err(anyhow::anyhow!("first control failure")) });
        let share = tokio::spawn(async { Err(anyhow::anyhow!("second share failure")) });

        let outcome = supervise_servers(
            control,
            None,
            Some(share),
            None,
            test_shutdown(shutdown_tx),
            shutdown_rx,
            Duration::from_secs(1),
        )
        .await;

        let error = finish_for_test(outcome, events).await.unwrap_err();
        assert!(error.to_string().contains("first control failure"));
    }

    #[tokio::test]
    async fn normal_shutdown_drains_servers_stops_workers_then_sweeps_once() {
        let (shutdown_tx, shutdown_rx) = watch::channel(Some("test"));
        let events = Arc::new(Mutex::new(Vec::new()));
        let control = tokio::spawn(shutdown_server(
            shutdown_rx.clone(),
            Arc::clone(&events),
            "control",
        ));
        let share = tokio::spawn(shutdown_server(
            shutdown_rx.clone(),
            Arc::clone(&events),
            "share",
        ));

        let outcome = supervise_servers(
            control,
            None,
            Some(share),
            None,
            test_shutdown(shutdown_tx),
            shutdown_rx,
            Duration::from_secs(1),
        )
        .await;

        finish_for_test(outcome, Arc::clone(&events)).await.unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            ["control", "share", "workers", "sweep"]
        );
        assert_eq!(
            events
                .lock()
                .unwrap()
                .iter()
                .filter(|event| **event == "sweep")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn lifecycle_stops_bridges_before_workers_and_the_single_sweep() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let bridges = Arc::clone(&events);
        let workers = Arc::clone(&events);
        let sweep = Arc::clone(&events);

        finalize_lifecycle(
            LifecycleOutcome::normal("test"),
            move || async move {
                event(&bridges, "bridges");
            },
            move || async move {
                event(&workers, "workers");
            },
            move |_| async move {
                event(&sweep, "sweep");
                Ok(())
            },
        )
        .await
        .unwrap();

        assert_eq!(*events.lock().unwrap(), ["bridges", "workers", "sweep"]);
    }

    #[tokio::test]
    async fn background_stop_aborts_and_awaits_a_stuck_worker_before_returning() {
        struct Notifier(Option<tokio::sync::oneshot::Sender<()>>);

        impl Drop for Notifier {
            fn drop(&mut self) {
                let _ = self.0.take().unwrap().send(());
            }
        }

        let (shutdown_tx, _shutdown_rx) = watch::channel(None);
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _notifier = Notifier(Some(dropped_tx));
            std::future::pending::<()>().await;
        });

        BackgroundTasks::new(test_shutdown(shutdown_tx), [Some(task)], None, None)
            .stop_with_timeout(Duration::from_millis(5))
            .await;

        dropped_rx.await.unwrap();
    }

    #[tokio::test]
    async fn held_warm_blocking_work_quiesces_before_sweep_without_creating_a_vm() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            mpsc,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(None);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let created = Arc::new(AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        let worker_created = Arc::clone(&created);
        let warm_worker = tokio::spawn(async move {
            let mut child = tokio::task::spawn_blocking(move || {
                let _ = started_tx.send(());
                release_rx.recv().unwrap();
                if !worker_cancelled.load(Ordering::Acquire) {
                    worker_created.store(true, Ordering::Release);
                }
            });
            tokio::select! {
                _ = wait_for_shutdown(shutdown_rx) => {
                    cancelled.store(true, Ordering::Release);
                    child.await.unwrap();
                }
                _ = &mut child => {}
            }
        });
        started_rx.await.unwrap();

        let workers = BackgroundTasks::new(
            test_shutdown(shutdown_tx),
            [],
            Some(warmpool::Replenisher::for_test(warm_worker)),
            None,
        );
        let swept = Arc::new(AtomicBool::new(false));
        let sweep_marker = Arc::clone(&swept);
        let mut lifecycle = tokio::spawn(async move {
            finalize_lifecycle(
                LifecycleOutcome::normal("test"),
                || async {},
                move || async move {
                    workers.stop_with_timeout(Duration::from_millis(5)).await;
                },
                move |_| async move {
                    sweep_marker.store(true, Ordering::Release);
                    Ok(())
                },
            )
            .await
        });

        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut lifecycle)
                .await
                .is_err(),
            "sweep must wait for the held spawn_blocking child"
        );
        assert!(!swept.load(Ordering::Acquire));
        assert!(!created.load(Ordering::Acquire));

        release_tx.send(()).unwrap();
        lifecycle.await.unwrap().unwrap();
        assert!(swept.load(Ordering::Acquire));
        assert!(
            !created.load(Ordering::Acquire),
            "the cancellation signal must make a late warm create harmless"
        );
    }

    pub(crate) fn test_config() -> Config {
        Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            api_keys: config::ApiKeyRegistry::from_plaintext_entries(vec![(
                "test-key".into(),
                "tenant-a".into(),
                config::ApiRole::Admin,
                0,
            )])
            .unwrap(),
            host_id: "test-host".into(),
            host_session_id: Uuid::nil(),
            vmm_bin: PathBuf::from("target/taritd-main-test/vmm"),
            kernel: PathBuf::from("target/taritd-main-test/kernel"),
            rootfs: PathBuf::from("target/taritd-main-test/rootfs"),
            socket_dir: PathBuf::from("target/taritd-main-test/sockets"),
            db_path: PathBuf::from("target/taritd-main-test/fleet.db"),
            net_state_path: PathBuf::from("target/taritd-main-test/net-state.json"),
            images_dir: PathBuf::from("target/taritd-main-test/images"),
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
            warm_pool: config::WarmPoolConfig::default(),
            admission_timeout_ms: 1,
            reap_on_shutdown: true,
            readopt_max_wait: None,
            verified_files: Default::default(),
            region: "local".into(),
            zone: "local".into(),
            cloud: "onprem".into(),
            autoscale: config::AutoscaleConfig::default(),
            ssh_gateway_enabled: false,
            ssh_gateway_addr: "127.0.0.1:0".parse().unwrap(),
            ssh_gateway_host_key_path: PathBuf::from("target/taritd-main-test/ssh_host"),
            share_listen: Some("127.0.0.1:0".parse().unwrap()),
            share_domain: Some("shares.example.com".into()),
            share_token_key: Some([7; 32]),
            share_token_ttl_secs: 300,
            share_connect_timeout_ms: 1_000,
            share_idle_timeout_secs: 1,
            share_private_forward_headers: None,
        }
    }

    /// Neither on the thread that asks, nor while a VM is started.
    #[test]
    fn images_are_read_in_the_background_when_no_vm_is_started() {
        use sha2::Digest as _;
        const SETTLED: Duration = Duration::from_millis(3200);
        let dir = std::env::temp_dir().join(format!("tarit-background-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = test_state();
        let bytes = vec![7u8; 1024 * 1024];
        let path = dir.join("operator.ext4");
        std::fs::write(&path, &bytes).unwrap();
        let source = format!("sha256:{}", "a".repeat(64));
        let image = tarit_store::ImageRecord {
            name: "operator".into(),
            tag: "latest".into(),
            rootfs_path: path.display().to_string(),
            created_at: tarit_types::Timestamp::now(),
            size_bytes: bytes.len() as u64,
            source_ref: format!("docker://example.com/operator@{source}"),
            source_digest: Some(source),
            rootfs_digest: Some(format!("sha256:{:x}", sha2::Sha256::digest(&bytes))),
            agent_digest: Some(format!("sha256:{}", "b".repeat(64))),
            provenance_key_digest: None,
            provenance_verified_at: None,
            operator_base: true,
            golden_snapshot_path: None,
            prewarm: None,
        };
        state.store.lock().unwrap().upsert_image(&image).unwrap();
        let (_shutdown, shutdown_rx) = watch::channel(None);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for seeder in [false, true] {
            // Another inode, so that it is not known.
            let copy = dir.join("copy.ext4");
            std::fs::copy(&path, &copy).unwrap();
            std::fs::rename(&copy, &path).unwrap();
            std::thread::sleep(SETTLED);
            let id = Uuid::new_v4();
            let start = state
                .supervisor
                .begin_owned_task(id, supervisor::SpawnPurpose::Live)
                .unwrap();
            let reading = background_reading(&state.config, &state.supervisor);
            runtime.block_on(async {
                let seeding = if seeder {
                    warmpool::spawn_image_seeder(
                        Arc::clone(&state.supervisor),
                        state.config.clone(),
                        Arc::clone(&state.store),
                        reading,
                        shutdown_rx.clone(),
                    )
                } else {
                    prewarm_file_digests(&state, reading);
                    None
                };
                assert_eq!(seeding.is_some(), seeder);
                let asked = Instant::now();
                tokio::time::sleep(Duration::from_millis(300)).await;
                assert!(asked.elapsed() < Duration::from_secs(5), "{seeder}");
                assert!(!image::has_digest(&path), "{seeder}");
                state.supervisor.finish_owned_task(&start, Ok(()));
                tokio::time::timeout(Duration::from_secs(20), async {
                    while !image::has_digest(&path) {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await
                .unwrap();
            });
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn test_state() -> AppState {
        let config = test_config();
        let store = Arc::new(Mutex::new(Store::open(":memory:").unwrap()));
        let shares = shares::ShareRepository::new(Arc::clone(&store), None);
        let (store_tx, _store_rx) = tokio::sync::mpsc::channel(128);
        AppState {
            config: config.clone(),
            audit_outbox: Arc::new(audit::LocalAuditOutbox::new(Arc::clone(&store))),
            store,
            exec_cache: Arc::new(RwLock::new(HashMap::new())),
            vm_cache: Arc::new(RwLock::new(HashMap::new())),
            store_tx,
            lifecycle: Arc::new(Mutex::new(HashMap::new())),
            activation_gates: Arc::new(Mutex::new(HashMap::new())),
            lifecycle_faults: Arc::new(Mutex::new(Vec::new())),
            lifecycle_pauses: Arc::new(Mutex::new(HashMap::new())),
            terminal_transition_gate: Arc::new(tokio::sync::Mutex::new(())),
            pty_registry: Arc::new(pty::PtyRegistry::default()),
            activity: Default::default(),
            agent_limits: Default::default(),
            egress_names: Default::default(),
            vault: Default::default(),
            egress_proxy: Default::default(),
            events: Default::default(),
            supervisor: Arc::new(VmmSupervisor::new(config.clone())),
            scheduler: Arc::new(Scheduler::new(config)),
            peer: Arc::new(PeerClient::new("peer-secret".into())),
            shares,
            fleet: None,
            metrics: Arc::new(metrics::Metrics::default()),
            share_runtime: Arc::new(share_gateway::ShareRuntime::default()),
        }
    }
}
